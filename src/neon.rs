//! Temporary Neon Postgres databases for sandboxes. Each one is a separate empty project: in
//! the user's account when `NEON_API_KEY` is set, otherwise an anonymous Claimable Neon project
//! that expires by itself. Only the connection string enters the sandbox.

use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context, Result};
use reqwest::{Client, RequestBuilder};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{config::Config, gmi::response_json};

pub const DEFAULT_NEON_API_URL: &str = "https://console.neon.tech/api/v2";
pub const DEFAULT_NEON_CLAIM_URL: &str = "https://claimable.neon.tech";

pub(crate) const NOTE: &str =
    "DATABASE_URL points to a temporary Neon Postgres database that is deleted with this sandbox";

const READY_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum DatabaseProvider {
    Neon,
}

/// A created project. Do not derive Debug: `url` and `assertion` are credentials.
pub struct Database {
    pub project_id: String,
    pub(crate) url: String,
    /// Identity of a claimable project; `None` for a project in the user's account.
    assertion: Option<String>,
}

async fn send(request: RequestBuilder, operation: &str) -> Result<Value> {
    let response = request
        .send()
        .await
        .map_err(|_| anyhow!("{operation}: network request failed"))?;
    response_json(response, operation).await
}

fn text(value: &Value, pointer: &str) -> Result<String> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
        .with_context(|| format!("Neon response is missing {pointer}"))
}

fn project_id(response: &Value) -> Result<String> {
    let id = text(response, "/project/id")?;
    ensure!(
        id.len() <= 100 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "Neon returned an invalid project ID"
    );
    Ok(id)
}

fn connection_url(value: String) -> Result<String> {
    let valid = reqwest::Url::parse(&value).is_ok_and(|url| {
        matches!(url.scheme(), "postgres" | "postgresql")
            && url.host_str().is_some()
            && url.password().is_some()
    });
    ensure!(
        valid && !value.chars().any(char::is_control),
        "Neon returned an invalid connection string"
    );
    Ok(value)
}

async fn access_token(client: &Client, config: &Config, assertion: &str) -> Result<String> {
    let resource = format!("{}/", config.neon_claim_url);
    let response = send(
        client
            .post(format!("{}/v1/oauth2/token", config.neon_claim_url))
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion),
                ("resource", resource.as_str()),
            ]),
        "Claimable Neon POST /v1/oauth2/token",
    )
    .await?;
    text(&response, "/access_token")
}

/// Creates a project and returns its connection string. A project whose connection string
/// cannot be read is deleted before the error returns.
pub(crate) async fn create(client: &Client, config: &Config) -> Result<Database> {
    let (created, assertion) = match &config.neon_key {
        Some(key) => {
            let name = uuid::Uuid::new_v4().simple().to_string();
            let mut project = json!({"name": format!("airgap-sandbox-{}", &name[..12])});
            if let Some(org) = &config.neon_org_id {
                project["org_id"] = org.clone().into();
            }
            let created = send(
                client
                    .post(format!("{}/projects", config.neon_api_url))
                    .bearer_auth(key)
                    .json(&json!({"project": project})),
                "Neon POST /projects",
            )
            .await
            .map_err(|error| {
                anyhow!(
                    "{error}; check NEON_API_KEY, and set NEON_ORG_ID when it is a personal API key"
                )
            })?;
            (created, None)
        }
        None => {
            let created = send(
                client
                    .post(format!("{}/v1/agent/identity", config.neon_claim_url))
                    .json(&json!({
                        "type": "anonymous", "capabilities": ["postgres"], "source": "airgap"
                    })),
                "Claimable Neon POST /v1/agent/identity",
            )
            .await?;
            let assertion = text(&created, "/identity_assertion")?;
            (created, Some(assertion))
        }
    };
    let mut database = Database {
        project_id: project_id(&created)?,
        url: String::new(),
        assertion,
    };
    let url = match &database.assertion {
        None => text(&created, "/connection_uris/0/connection_uri"),
        Some(assertion) => claimable_url(client, config, assertion, &database.project_id).await,
    };
    match url.and_then(connection_url) {
        Ok(url) => {
            database.url = url;
            Ok(database)
        }
        Err(error) => match delete(client, config, &database).await {
            Ok(()) => Err(error),
            Err(_) => Err(anyhow!("{error}; {}", leftover(&database))),
        },
    }
}

async fn claimable_url(
    client: &Client,
    config: &Config,
    assertion: &str,
    project_id: &str,
) -> Result<String> {
    let token = access_token(client, config, assertion).await?;
    let response = send(
        client
            .get(format!(
                "{}/v1/projects/{project_id}/credentials",
                config.neon_claim_url
            ))
            .bearer_auth(token),
        "Claimable Neon GET /v1/projects/.../credentials",
    )
    .await?;
    text(&response, "/database_url")
}

/// Waits for an account project to finish starting. Claimable projects are ready once they
/// have credentials.
pub(crate) async fn wait_ready(
    client: &Client,
    config: &Config,
    database: &Database,
) -> Result<()> {
    if database.assertion.is_some() {
        return Ok(());
    }
    let key = config.neon_key.as_deref().context("missing NEON_API_KEY")?;
    let poll = async {
        loop {
            let response = send(
                client
                    .get(format!(
                        "{}/projects/{}/operations",
                        config.neon_api_url, database.project_id
                    ))
                    .bearer_auth(key),
                "Neon GET /projects/.../operations",
            )
            .await?;
            let operations = response["operations"]
                .as_array()
                .context("Neon response is missing /operations")?;
            let has = |states: &[&str]| {
                operations
                    .iter()
                    .filter_map(|operation| operation["status"].as_str())
                    .any(|status| states.contains(&status))
            };
            ensure!(
                !has(&["failed", "error"]),
                "the temporary Neon database failed to start"
            );
            if !has(&["scheduling", "running", "cancelling"]) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    tokio::time::timeout(READY_TIMEOUT, poll)
        .await
        .context("the temporary Neon database did not start in time")?
}

pub(crate) async fn delete(client: &Client, config: &Config, database: &Database) -> Result<()> {
    let (url, token) = match &database.assertion {
        Some(assertion) => (
            format!(
                "{}/v1/projects/{}",
                config.neon_claim_url, database.project_id
            ),
            access_token(client, config, assertion).await?,
        ),
        None => (
            format!("{}/projects/{}", config.neon_api_url, database.project_id),
            config.neon_key.clone().context("missing NEON_API_KEY")?,
        ),
    };
    for attempt in 1..=5 {
        if let Ok(response) = client.delete(&url).bearer_auth(&token).send().await {
            match response.status().as_u16() {
                200..=299 | 404 => return Ok(()),
                // 423: Neon is still running an earlier operation on the project.
                423 | 429 | 500..=599 => {}
                status => bail!("Neon DELETE /projects/... returned HTTP {status}"),
            }
        }
        tokio::time::sleep(Duration::from_millis(400 * attempt)).await;
    }
    bail!("Neon DELETE /projects/...: retries exhausted")
}

/// What to tell the user when a database may not have been deleted.
pub(crate) fn leftover(database: &Database) -> String {
    if database.assertion.is_some() {
        format!(
            "Claimable Neon project {} may still exist; it expires within 72 hours",
            database.project_id
        )
    } else {
        format!(
            "Neon project {} may still exist; delete it in the Neon console",
            database.project_id
        )
    }
}
