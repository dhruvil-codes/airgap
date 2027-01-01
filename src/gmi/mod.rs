pub mod agentbox;
pub mod maas;

use anyhow::{bail, Context, Result};
use reqwest::{Client, NoProxy, Proxy, Response, StatusCode};
use serde_json::Value;
use std::{sync::Once, time::Duration};

pub fn http_client() -> Result<Client> {
    client(Duration::from_secs(10), Duration::from_secs(30))
}

/// Builds the client for every outgoing request. Only HTTPS goes through a proxy: it is
/// tunnelled, so the proxy cannot read API keys unless this computer trusts its certificate.
pub(crate) fn client(connect_timeout: Duration, timeout: Duration) -> Result<Client> {
    let proxy = proxy_from_env();
    let build = |system_certificates: bool| {
        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("airgap/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .tls_built_in_native_certs(system_certificates)
            .no_proxy();
        if let Some(proxy) = &proxy {
            builder = builder.proxy(proxy.clone());
        }
        builder.build()
    };
    // reqwest refuses a certificate store in which every certificate is unusable.
    build(true).or_else(|_| {
        static WARNED: Once = Once::new();
        WARNED.call_once(|| {
            eprintln!("airgap: warning: this computer's certificates, or the file in SSL_CERT_FILE, could not be used; only the built-in public certificates are trusted");
        });
        Ok(build(false)?)
    })
}

/// A proxy that cannot be used must not stop local backends and scanners, and must not send
/// requests around the proxy either. It is replaced by an address that refuses connections.
fn proxy_from_env() -> Option<Proxy> {
    let (name, url) = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
        .into_iter()
        .find_map(|name| Some((name, std::env::var(name).ok().filter(|v| !v.is_empty())?)))?;
    // reqwest accepts any scheme and then connects directly when it does not know it.
    let known = url.split_once("://").is_none_or(|(scheme, _)| {
        ["http", "https", "socks4", "socks4a", "socks5", "socks5h"]
            .contains(&scheme.to_ascii_lowercase().as_str())
    });
    let proxy = known.then(|| Proxy::https(url).ok()).flatten().or_else(|| {
        static WARNED: Once = Once::new();
        // The URL may hold a password, so only the variable is named.
        WARNED.call_once(|| {
            eprintln!("airgap: warning: {name} is not a valid proxy URL, such as http://host:8080; internet requests will fail until you fix or unset it");
        });
        Proxy::https("http://127.0.0.1:0").ok()
    })?;
    Some(proxy.no_proxy(NoProxy::from_env()))
}

/// Reads a JSON response. `operation` names the provider and a sanitized endpoint, such as
/// `GMI MaaS POST /chat/completions`, so an HTTP status is never mistaken for another
/// service's (a provider 404 is not a missing GitHub PR).
pub async fn response_json(mut response: Response, operation: &str) -> Result<Value> {
    let status = response.status();
    if !status.is_success() {
        let mut detail = error_detail(response).await;
        if status == StatusCode::PAYMENT_REQUIRED || names_missing_credit(&detail) {
            detail.push_str(": the provider account is out of credit, so add some and try again");
        }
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
    for key in ["error", "code", "upstream_code", "request_id", "trace_id"] {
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

/// GMI answers HTTP 422 with `Billing.InsufficientBalance` instead of HTTP 402.
fn names_missing_credit(detail: &str) -> bool {
    let words: String = detail
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    [
        "insufficientbalance",
        "insufficientcredit",
        "insufficientfunds",
    ]
    .iter()
    .any(|code| words.contains(code))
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
