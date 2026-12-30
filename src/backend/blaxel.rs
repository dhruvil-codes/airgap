//! Blaxel sandboxes: the control plane (`/v0/sandboxes`) creates, polls and deletes
//! sandboxes, and each sandbox's runtime URL (`/filesystem/...`, `/process`) receives
//! files and runs commands.

use std::{
    net::IpAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, ensure, Context, Result};
use reqwest::{multipart, Client, RequestBuilder, StatusCode, Url};
use serde_json::{json, Value};

use super::{push_capped, RawOutput, SandboxHandle};
use crate::{
    config::Config,
    gmi::response_json,
    network::{NetworkMode, NetworkPolicy},
};

static SANDBOX_COUNTER: AtomicU64 = AtomicU64::new(0);

fn api_key(config: &Config) -> Result<&str> {
    config
        .blaxel_key
        .as_deref()
        .context("set BL_API_KEY (or BLAXEL_API_KEY) for AIRGAP_SANDBOX_BACKEND=blaxel")
}

fn authed(request: RequestBuilder, config: &Config) -> Result<RequestBuilder> {
    let request = request.bearer_auth(api_key(config)?);
    Ok(match &config.blaxel_workspace {
        Some(workspace) => request.header("X-Blaxel-Workspace", workspace),
        None => request,
    })
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 200
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn unique_name() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let seq = SANDBOX_COUNTER.fetch_add(1, Ordering::Relaxed);
    // DNS-label friendly lowercase name (<= 63 chars).
    format!("airgap-{millis:x}-{seq}")
}

fn is_loopback_http(url: &Url) -> bool {
    url.scheme() == "http"
        && matches!(
            url.host_str(),
            Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
        )
}

fn validate_endpoint(raw: &str, configured_api_url: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let url = Url::parse(trimmed).context("invalid Blaxel sandbox URL")?;
    let api_is_loopback = Url::parse(configured_api_url)
        .ok()
        .is_some_and(|u| is_loopback_http(&u));
    let scheme_ok = url.scheme() == "https" || (api_is_loopback && is_loopback_http(&url));
    ensure!(
        scheme_ok
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "Blaxel sandbox URL must use HTTPS without userinfo, query, or fragment"
    );
    Ok(trimmed.to_owned())
}

fn extract_endpoint(payload: &Value, configured_api_url: &str) -> Result<Option<String>> {
    let raw = payload
        .get("metadata")
        .and_then(|meta| meta.get("url"))
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty());
    match raw {
        Some(url) => Ok(Some(validate_endpoint(url, configured_api_url)?)),
        None => Ok(None),
    }
}

fn is_ip_or_cidr(entry: &str) -> bool {
    if let Some((ip_part, _)) = entry.split_once('/') {
        return ip_part.parse::<IpAddr>().is_ok();
    }
    entry.parse::<IpAddr>().is_ok()
}

/// Builds `spec.network` for Blaxel sandboxes, enforcing egress at the network layer via
/// Blaxel's proxy firewall ruleset. Fails closed on IP/CIDR allowlist entries, which
/// Blaxel's domain filter does not match.
pub fn network_spec(network: &NetworkPolicy) -> Result<Option<Value>> {
    match network {
        NetworkPolicy::Mode(NetworkMode::Open) => Ok(None),
        NetworkPolicy::Mode(NetworkMode::None) => Ok(Some(json!({
            "firewall": {"rulesets": ["proxy"]},
            "forbiddenDomains": ["*"],
            "proxy": {"routing": []},
        }))),
        NetworkPolicy::Allow(list) => {
            let destinations = list.destinations()?;
            for entry in &destinations {
                ensure!(
                    !is_ip_or_cidr(entry),
                    "Blaxel domain filtering supports hostnames and wildcard domains only, so IP/CIDR destination {entry} was refused; use e2b, daytona, runloop or vercel for IP/CIDR allowlists"
                );
            }
            Ok(Some(json!({
                "firewall": {"rulesets": ["proxy"]},
                "allowedDomains": destinations,
                "proxy": {"routing": []},
            })))
        }
    }
}

pub async fn create(
    client: &Client,
    config: &Config,
    lifetime_secs: u64,
    network: &NetworkPolicy,
) -> Result<SandboxHandle> {
    let name = unique_name();
    let mut spec = json!({
        "enabled": true,
        "runtime": {
            "image": config.blaxel_image,
            "memory": 4096,
            "ttl": format!("{lifetime_secs}s"),
        },
    });
    if let Some(region) = &config.blaxel_region {
        spec["region"] = json!(region);
    }
    if let Some(net) = network_spec(network)? {
        spec["network"] = net;
    }

    let body = json!({
        "metadata": {
            "name": name,
            "labels": {"application": "airgap"},
        },
        "spec": spec,
    });
    let response = authed(
        client.post(format!("{}/sandboxes", config.blaxel_api_url)),
        config,
    )?
    .json(&body)
    .timeout(Duration::from_secs(120))
    .send()
    .await
    .map_err(|_| anyhow!("Blaxel POST /sandboxes: network request failed"))?;
    let created = response_json(response, "Blaxel POST /sandboxes").await?;
    let id = created
        .get("metadata")
        .and_then(|meta| meta.get("name"))
        .and_then(Value::as_str)
        .unwrap_or(&name);
    ensure!(valid_id(id), "invalid Blaxel sandbox identifier");
    let endpoint = extract_endpoint(&created, &config.blaxel_api_url)?;
    Ok(SandboxHandle {
        id: id.into(),
        token: None,
        endpoint,
        database: None,
    })
}

fn poll_delay(elapsed: Duration) -> Duration {
    if elapsed < Duration::from_secs(5) {
        Duration::from_millis(250)
    } else if elapsed < Duration::from_secs(20) {
        Duration::from_millis(500)
    } else {
        Duration::from_secs(2)
    }
}

pub async fn wait_ready(
    client: &Client,
    config: &Config,
    sandbox: &mut SandboxHandle,
) -> Result<()> {
    let start = tokio::time::Instant::now();
    loop {
        let response = authed(
            client.get(format!(
                "{}/sandboxes/{}",
                config.blaxel_api_url, sandbox.id
            )),
            config,
        )?
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|_| anyhow!("Blaxel GET /sandboxes/...: network request failed"))?;
        let state = response_json(response, "Blaxel GET /sandboxes/...").await?;
        if let Some(url) = extract_endpoint(&state, &config.blaxel_api_url)? {
            sandbox.endpoint = Some(url);
        }
        let status = state
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_uppercase();
        match status.as_str() {
            "DEPLOYED" if sandbox.endpoint.is_some() => return Ok(()),
            "FAILED" | "DELETING" | "DELETED" | "TERMINATED" => {
                bail!("Blaxel sandbox failed to start (status: {status})")
            }
            _ => tokio::time::sleep(poll_delay(start.elapsed())).await,
        }
    }
}

fn sandbox_url(sandbox: &SandboxHandle) -> Result<&str> {
    sandbox
        .endpoint
        .as_deref()
        .context("Blaxel sandbox missing runtime URL")
}

pub async fn upload(
    client: &Client,
    config: &Config,
    sandbox: &SandboxHandle,
    remote_path: &str,
    file_name: &str,
    mime: &str,
    bytes: Vec<u8>,
) -> Result<()> {
    let endpoint = sandbox_url(sandbox)?;
    let trimmed = remote_path.trim_start_matches('/');
    ensure!(!trimmed.is_empty(), "Blaxel upload path cannot be empty");
    let form = multipart::Form::new().part(
        "file",
        multipart::Part::bytes(bytes)
            .file_name(file_name.to_owned())
            .mime_str(mime)?,
    );
    let response = authed(
        client.put(format!("{endpoint}/filesystem/{trimmed}")),
        config,
    )?
    .multipart(form)
    .timeout(Duration::from_secs(120))
    .send()
    .await
    .map_err(|_| anyhow!("Blaxel PUT /filesystem/...: network request failed"))?;
    ensure!(
        response.status().is_success(),
        "Blaxel PUT /filesystem/... returned HTTP {}",
        response.status().as_u16()
    );
    Ok(())
}

fn parse_process(body: &Value) -> Result<RawOutput> {
    let exit_code = body
        .get("exitCode")
        .or_else(|| body.get("exit_code"))
        .and_then(Value::as_i64)
        .context("Blaxel process response missing exitCode")?;
    let mut output = RawOutput {
        exit_code: i32::try_from(exit_code).unwrap_or(-1),
        ..RawOutput::default()
    };
    let stdout = body.get("stdout").and_then(Value::as_str).unwrap_or("");
    let stderr = body.get("stderr").and_then(Value::as_str).unwrap_or("");
    if stdout.is_empty() && stderr.is_empty() {
        if let Some(logs) = body.get("logs").and_then(Value::as_str) {
            push_capped(
                &mut output.stdout,
                &mut output.stdout_truncated,
                logs.as_bytes(),
            );
        }
    } else {
        if !stdout.is_empty() {
            push_capped(
                &mut output.stdout,
                &mut output.stdout_truncated,
                stdout.as_bytes(),
            );
        }
        if !stderr.is_empty() {
            push_capped(
                &mut output.stderr,
                &mut output.stderr_truncated,
                stderr.as_bytes(),
            );
        }
    }
    Ok(output)
}

async fn stop_process(client: &Client, config: &Config, endpoint: &str, identifier: &str) {
    if let Ok(req) = authed(
        client.delete(format!("{endpoint}/process/{identifier}")),
        config,
    ) {
        let _ = req.timeout(Duration::from_secs(10)).send().await;
    }
}

pub async fn execute(
    client: &Client,
    config: &Config,
    sandbox: &SandboxHandle,
    command: String,
    seconds: u64,
) -> Result<RawOutput> {
    let endpoint = sandbox_url(sandbox)?;
    let start_req = authed(client.post(format!("{endpoint}/process")), config)?
        .json(&json!({
            "command": command,
            "workingDir": "/",
            "waitForCompletion": true,
            "timeout": seconds,
            "keepAlive": false,
            "stdin": false,
        }))
        .timeout(Duration::from_secs(seconds + 30))
        .send();

    let response = match tokio::time::timeout(Duration::from_secs(seconds + 30), start_req).await {
        Ok(Ok(response)) => response,
        Ok(Err(_)) => bail!("Blaxel POST /process: network request failed"),
        Err(_) => bail!("remote command exceeded {seconds} second deadline"),
    };
    if response.status() == StatusCode::REQUEST_TIMEOUT {
        bail!("remote command exceeded {seconds} second deadline");
    }
    let body = response_json(response, "Blaxel POST /process").await?;
    let status = body
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if status == "completed" || status == "failed" || body.get("exitCode").is_some() {
        return parse_process(&body);
    }

    let identifier = body
        .get("name")
        .or_else(|| body.get("pid"))
        .and_then(Value::as_str)
        .context("Blaxel process response missing identifier")?
        .to_owned();
    ensure!(valid_id(&identifier), "invalid Blaxel process identifier");

    let poll = async {
        let start = tokio::time::Instant::now();
        loop {
            tokio::time::sleep(poll_delay(start.elapsed())).await;
            let resp = authed(
                client.get(format!("{endpoint}/process/{identifier}")),
                config,
            )?
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|_| anyhow!("Blaxel GET /process/...: network request failed"))?;
            let state = response_json(resp, "Blaxel GET /process/...").await?;
            match state
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase()
                .as_str()
            {
                "completed" | "failed" => return parse_process(&state),
                "running" | "queued" | "starting" => continue,
                other => bail!("Blaxel process ended unexpectedly (status: {other})"),
            }
        }
    };

    match tokio::time::timeout(Duration::from_secs(seconds), poll).await {
        Ok(result) => result,
        Err(_) => {
            stop_process(client, config, endpoint, &identifier).await;
            bail!("remote command exceeded {seconds} second deadline")
        }
    }
}

pub async fn delete(client: &Client, config: &Config, sandbox: &SandboxHandle) -> Result<()> {
    for attempt in 0..5 {
        let response = authed(
            client.delete(format!(
                "{}/sandboxes/{}",
                config.blaxel_api_url, sandbox.id
            )),
            config,
        )?
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|_| anyhow!("Blaxel cleanup network error"))?;
        let status = response.status();
        if status.is_success() || status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        if !matches!(status.as_u16(), 409 | 429 | 500..=599) {
            bail!("Blaxel cleanup rejected");
        }
        tokio::time::sleep(Duration::from_millis(250 * (attempt + 1))).await;
    }
    bail!("Blaxel cleanup retries exhausted")
}

/// True when the Blaxel API accepts the configured credentials.
pub async fn reachable(client: &Client, config: &Config) -> bool {
    let Ok(request) = authed(
        client.get(format!("{}/sandboxes", config.blaxel_api_url)),
        config,
    ) else {
        return false;
    };
    request
        .timeout(Duration::from_secs(3))
        .send()
        .await
        .is_ok_and(|response| response.status().is_success())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::NetworkAllowlist;

    #[test]
    fn network_spec_maps_open_none_and_domains_and_refuses_ips() {
        assert!(network_spec(&NetworkPolicy::Mode(NetworkMode::Open))
            .unwrap()
            .is_none());

        let none = network_spec(&NetworkPolicy::Mode(NetworkMode::None))
            .unwrap()
            .unwrap();
        assert_eq!(none["firewall"]["rulesets"], json!(["proxy"]));
        assert_eq!(none["forbiddenDomains"], json!(["*"]));

        let allow = network_spec(&NetworkPolicy::Allow(NetworkAllowlist {
            allow: vec!["preset:npm".into(), "*.github.com".into()],
        }))
        .unwrap()
        .unwrap();
        assert_eq!(allow["firewall"]["rulesets"], json!(["proxy"]));
        assert_eq!(
            allow["allowedDomains"],
            json!(["registry.npmjs.org", "registry.yarnpkg.com", "*.github.com"])
        );

        let err = network_spec(&NetworkPolicy::Allow(NetworkAllowlist {
            allow: vec!["1.1.1.1".into()],
        }))
        .unwrap_err()
        .to_string();
        assert!(err.contains("IP/CIDR"), "{err}");
    }

    #[test]
    fn endpoint_validation_rejects_plain_http_against_https_api() {
        assert!(validate_endpoint("http://evil.example", "https://api.blaxel.ai/v0").is_err());
        assert_eq!(
            validate_endpoint("https://sbx-1.us-pdx-1.bl.run/", "https://api.blaxel.ai/v0")
                .unwrap(),
            "https://sbx-1.us-pdx-1.bl.run"
        );
        assert_eq!(
            validate_endpoint("http://127.0.0.1:8080/sbx/", "http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080/sbx"
        );
    }
}
