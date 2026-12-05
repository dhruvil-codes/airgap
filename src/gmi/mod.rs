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
        // Provider errors may echo credentials or arbitrary remote text.
        bail!("{operation} returned HTTP {}", status.as_u16());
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
