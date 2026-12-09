pub mod agentbox;
pub mod maas;

use anyhow::{bail, Context, Result};
use reqwest::{Client, Response};
use serde_json::Value;
use std::time::Duration;

pub fn http_client() -> Result<Client> {
    Ok(Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent(concat!("airgap/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

/// Reads a JSON response. `operation` names the provider and a sanitized endpoint, such as
/// `GMI MaaS POST /chat/completions`, so an HTTP status is never mistaken for another
/// service's (a provider 404 is not a missing GitHub PR).
pub async fn response_json(mut response: Response, operation: &str) -> Result<Value> {
    let status = response.status();
    if !status.is_success() {
        let detail = error_detail(response).await;
        bail!("{operation} returned HTTP {}{detail}", status.as_u16());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .with_context(|| format!("{operation}: response interrupted"))?
    {
        anyhow::ensure!(
            body.len() + chunk.len() <= 3 * 1024 * 1024,
            "{operation}: response exceeds 3 MiB limit"
        );
        body.extend_from_slice(&chunk);
    }
    if body.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&body).with_context(|| format!("{operation}: invalid JSON response"))
}

/// Support identifiers from a failed provider response. Remote prose is never echoed
/// because it may contain credentials or attacker-controlled text.
async fn error_detail(mut response: Response) -> String {
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let ray = header("cf-ray");
    let html = header("content-type").is_some_and(|value| value.starts_with("text/html"));
    let cloudflare = header("server").is_some_and(|value| value.eq_ignore_ascii_case("cloudflare"));
    let mut body = Vec::new();
    while let Ok(Some(chunk)) = response.chunk().await {
        body.extend_from_slice(&chunk);
        if body.len() > 64 * 1024 {
            break;
        }
    }
    let json = serde_json::from_slice::<Value>(&body).ok();
    let mut parts = Vec::new();
    if html && cloudflare {
        parts.push(
            "blocked by the provider's Cloudflare gateway before reaching the sandbox".to_owned(),
        );
    }
    for key in ["code", "request_id", "trace_id"] {
        if let Some(value) = json
            .as_ref()
            .and_then(|json| json.get(key))
            .and_then(Value::as_str)
            .filter(|value| support_id(value))
        {
            parts.push(format!("{key}={value}"));
        }
    }
    if let Some(ray) = ray.filter(|value| support_id(value)) {
        parts.push(format!("cf-ray={ray}"));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

/// HTTP status of an error message built by `response_json`. Reads only the leading digits,
/// because support IDs or provider prose can follow the status.
pub fn http_status(message: &str) -> Option<u16> {
    let (_, rest) = message.rsplit_once(" returned HTTP ")?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

fn support_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 100
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}
