use std::{collections::HashMap, sync::Mutex as StdMutex, time::Duration};

use anyhow::{bail, ensure, Context, Result};
use reqwest::Method;
use serde_json::{json, Value};

use super::AgentBox;

/// Ready templates by provider URL, key fingerprint, image and instance type.
pub(super) type TemplateCache = StdMutex<HashMap<(String, String, String, String), String>>;

impl AgentBox {
    /// Returns the slug of a ready template for `image`, reusing a warm one when the
    /// provider already has it. Templates are never deleted, so later runs skip the build.
    pub(super) async fn template(&self, image: &str) -> Result<String> {
        let key = self.template_key(image);
        if let Some(slug) = self.cached_templates().get(&key).cloned() {
            return Ok(slug);
        }
        let slug = self.resolve_template(image).await?;
        self.cached_templates().insert(key, slug.clone());
        Ok(slug)
    }

    fn cached_templates(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<(String, String, String, String), String>> {
        self.templates
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn template_key(&self, image: &str) -> (String, String, String, String) {
        // Different keys can belong to different GMI accounts with different templates.
        let account = crate::receipt::fingerprint(&self.config.agentbox_key).unwrap_or_default();
        (
            self.config.agentbox_base_url.clone(),
            account,
            image.to_owned(),
            self.config.instance_type.clone(),
        )
    }

    /// Drops `slug` from the cache; true when it was the cached template for `image`.
    pub(super) fn forget_template(&self, image: &str, slug: &str) -> bool {
        let key = self.template_key(image);
        let mut cache = self.cached_templates();
        if cache.get(&key).is_some_and(|cached| cached == slug) {
            cache.remove(&key);
            return true;
        }
        false
    }

    async fn resolve_template(&self, image: &str) -> Result<String> {
        // Serialize template lookup and creation so concurrent cold runs do not race
        // to create duplicate permanent templates on GMI Cloud.
        let _guard = self.template_lock.lock().await;
        let title = template_title(image, &self.config.instance_type);
        // Discovery is an optimization; a failed listing falls back to creating a template.
        if let Ok(listing) = self.request(Method::GET, "/deployments", None).await {
            if let Some(slug) = ready_template(&listing, &title, image) {
                return Ok(slug);
            }
            // Live GMI `GET /deployments` omits `template_build_status` from list items;
            // verify every matching deployment via `GET /deployments/{slug}` before creating a duplicate.
            for slug in unlisted_status_templates(&listing, &title, image) {
                if let Ok(detail) = self
                    .request(Method::GET, &format!("/deployments/{slug}"), None)
                    .await
                {
                    if detail.get("template_build_status").and_then(Value::as_str) == Some("ready")
                    {
                        return Ok(slug);
                    }
                }
            }
        }
        let agent = self.request(Method::POST, "/deployments", Some(json!({
            "title": title,
            "image_url": image, "idc": self.config.idc, "instance_type": self.config.instance_type,
            "runtime": "sandbox", "deployment_type": "gmi-ce", "start_cmd": "sleep infinity",
            "env": [], "ports": []
        }))).await?;
        let agent_slug = identifier(&agent, &["slug"])?;
        let mut state = agent;
        loop {
            match state.get("template_build_status").and_then(Value::as_str) {
                Some("ready") => return Ok(agent_slug),
                Some("error" | "deleted" | "delete_failed") => {
                    bail!("AgentBox template build failed")
                }
                _ => {}
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            state = self
                .request(Method::GET, &format!("/deployments/{agent_slug}"), None)
                .await?;
        }
    }
}

/// Deterministic template title, so every run with the same image and instance type
/// finds the same warm template.
pub fn template_title(image: &str, instance_type: &str) -> String {
    let safe_image = image
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    format!("airgap-{safe_image}-{instance_type}")
}

/// Finds a ready template named `title` in a `GET /deployments` response, which may be a
/// bare array or an object wrapping the array.
fn ready_template(listing: &Value, title: &str, image: &str) -> Option<String> {
    let deployments = listing.as_array().or_else(|| {
        ["deployments", "data", "items", "results"]
            .iter()
            .find_map(|key| listing.get(*key).and_then(Value::as_array))
    })?;
    deployments.iter().find_map(|deployment| {
        let matches = deployment.get("title").and_then(Value::as_str) == Some(title)
            && deployment.get("template_build_status").and_then(Value::as_str) == Some("ready")
            // Distinct images can sanitize to the same title.
            && deployment
                .get("image_url")
                .and_then(Value::as_str)
                .is_none_or(|url| url == image);
        if matches {
            identifier(deployment, &["slug"]).ok()
        } else {
            None
        }
    })
}

/// Finds all matching deployments in `GET /deployments` whose list items omit
/// `template_build_status` (the real GMI list schema), so `template()` can confirm
/// readiness via `GET /deployments/{slug}` without stopping at a stale/failed match.
fn unlisted_status_templates(listing: &Value, title: &str, image: &str) -> Vec<String> {
    let Some(deployments) = listing.as_array().or_else(|| {
        ["deployments", "data", "items", "results"]
            .iter()
            .find_map(|key| listing.get(*key).and_then(Value::as_array))
    }) else {
        return Vec::new();
    };
    deployments
        .iter()
        .filter_map(|deployment| {
            let matches = deployment.get("title").and_then(Value::as_str) == Some(title)
                && deployment.get("template_build_status").is_none()
                && deployment
                    .get("image_url")
                    .and_then(Value::as_str)
                    .is_none_or(|url| url == image);
            matches
                .then(|| identifier(deployment, &["slug"]).ok())
                .flatten()
        })
        .collect()
}

pub(super) fn identifier(value: &Value, keys: &[&str]) -> Result<String> {
    let id = keys
        .iter()
        .find_map(|key| value.get(*key).and_then(Value::as_str))
        .context("provider response missing resource identifier")?;
    ensure!(
        !id.is_empty()
            && id.len() <= 200
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "invalid provider resource identifier"
    );
    Ok(id.into())
}
