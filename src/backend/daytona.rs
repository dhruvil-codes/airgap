//! Daytona sandboxes: the control plane creates, polls and deletes sandboxes, and each
//! sandbox's toolbox proxy receives files and runs commands.

use std::{net::IpAddr, time::Duration};

use anyhow::{anyhow, bail, ensure, Context, Result};
use reqwest::{multipart, Client, StatusCode, Url};
use serde_json::{json, Value};

use super::{push_capped, RawOutput, SandboxHandle};
use crate::{
    config::Config,
    gmi::response_json,
    network::{NetworkMode, NetworkPolicy},
};

fn api_key(config: &Config) -> Result<&str> {
    config
        .daytona_key
        .as_deref()
        .context("set DAYTONA_API_KEY for AIRGAP_SANDBOX_BACKEND=daytona")
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 200
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_loopback_http(url: &Url) -> bool {
    url.scheme() == "http"
        && matches!(
            url.host_str(),
            Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
        )
}

/// Validates a per-sandbox `toolboxProxyUrl` returned by the API so a response cannot
/// redirect file uploads or bearer tokens to an arbitrary host or plain HTTP endpoint.
fn validate_toolbox_url(raw: &str, configured_api_url: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let url = Url::parse(trimmed).context("invalid Daytona toolboxProxyUrl")?;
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
        "Daytona toolboxProxyUrl must use HTTPS without userinfo, query, or fragment"
    );
    Ok(trimmed.to_owned())
}

fn extract_toolbox_url(payload: &Value, configured_api_url: &str) -> Result<Option<String>> {
    let raw = payload
        .get("toolboxProxyUrl")
        .or_else(|| payload.get("toolbox_proxy_url"))
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty());
    match raw {
        Some(url) => Ok(Some(validate_toolbox_url(url, configured_api_url)?)),
        None => Ok(None),
    }
}

fn toolbox_endpoint(base: &str, sandbox_id: &str, suffix: &str) -> String {
    let base = base.trim_end_matches('/');
    let id_suffix = format!("/{sandbox_id}");
    if base.ends_with(&id_suffix) {
        format!("{base}{suffix}")
    } else {
        format!("{base}/{sandbox_id}{suffix}")
    }
}

fn toolbox_base<'a>(config: &'a Config, sandbox: &'a SandboxHandle) -> &'a str {
    sandbox
        .endpoint
        .as_deref()
        .unwrap_or(&config.daytona_toolbox_url)
}

/// Parses an entry from `NetworkAllowlist::destinations` into an IPv4 CIDR if it is an IPv4
/// address or IPv4 CIDR block, returning an error for IPv6 (unsupported by Daytona).
fn classify_allow_entry(entry: &str) -> Result<Option<String>> {
    if let Some((ip_part, prefix_part)) = entry.split_once('/') {
        let ip: IpAddr = ip_part
            .parse()
            .with_context(|| format!("invalid CIDR address {entry}"))?;
        let IpAddr::V4(_) = ip else {
            bail!(
                "Daytona networkAllowList supports only IPv4 CIDRs, so IPv6 destination {entry} was refused"
            );
        };
        let prefix: u8 = prefix_part
            .parse()
            .ok()
            .filter(|p| *p <= 32)
            .with_context(|| format!("invalid IPv4 CIDR prefix {entry}"))?;
        return Ok(Some(format!("{ip}/{prefix}")));
    }
    if let Ok(ip) = entry.parse::<IpAddr>() {
        let IpAddr::V4(_) = ip else {
            bail!(
                "Daytona networkAllowList supports only IPv4 CIDRs, so IPv6 destination {entry} was refused"
            );
        };
        return Ok(Some(format!("{ip}/32")));
    }
    Ok(None)
}

/// Daytona's `networkBlockAll`, `domainAllowList` and `networkAllowList` are mutually
/// exclusive per sandbox: send at most one, and fail closed when destinations mix domains
/// and IPv4 CIDRs.
pub fn apply_network(body: &mut Value, network: &NetworkPolicy) -> Result<()> {
    match network {
        NetworkPolicy::Mode(NetworkMode::Open) => Ok(()),
        NetworkPolicy::Mode(NetworkMode::None) => {
            body["networkBlockAll"] = json!(true);
            Ok(())
        }
        NetworkPolicy::Allow(list) => {
            let destinations = list.destinations()?;
            let mut domains = Vec::new();
            let mut cidrs = Vec::new();
            for entry in destinations {
                match classify_allow_entry(&entry)? {
                    Some(cidr) => cidrs.push(cidr),
                    None => domains.push(entry),
                }
            }
            match (domains.is_empty(), cidrs.is_empty()) {
                (false, true) => {
                    body["domainAllowList"] = json!(domains.join(","));
                    Ok(())
                }
                (true, false) => {
                    body["networkAllowList"] = json!(cidrs.join(","));
                    Ok(())
                }
                _ => bail!(
                    "Daytona accepts either domainAllowList (hostnames/wildcards) or networkAllowList (IPv4 CIDRs) per sandbox, not both; split the allowlist or use E2B"
                ),
            }
        }
    }
}

pub async fn create(
    client: &Client,
    config: &Config,
    lifetime_secs: u64,
    network: &NetworkPolicy,
) -> Result<SandboxHandle> {
    let ttl_minutes = lifetime_secs.div_ceil(60).max(1);
    let mut body = json!({
        "user": "root",
        "autoDeleteInterval": 0,
        "autoStopInterval": ttl_minutes,
        "ttlMinutes": ttl_minutes,
        "labels": {"application": "airgap"},
    });
    if let Some(snapshot) = &config.daytona_snapshot {
        body["snapshot"] = json!(snapshot);
    }
    apply_network(&mut body, network)?;

    let response = client
        .post(format!("{}/sandbox", config.daytona_api_url))
        .bearer_auth(api_key(config)?)
        .json(&body)
        .timeout(Duration::from_secs(120))
        .send()
        .await
        .map_err(|_| anyhow!("Daytona POST /sandbox: network request failed"))?;
    let created = response_json(response, "Daytona POST /sandbox").await?;
    let id = created
        .get("id")
        .and_then(Value::as_str)
        .context("Daytona response missing sandbox id")?;
    ensure!(valid_id(id), "invalid Daytona sandbox identifier");
    let endpoint = extract_toolbox_url(&created, &config.daytona_api_url)?;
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
        let response = client
            .get(format!("{}/sandbox/{}", config.daytona_api_url, sandbox.id))
            .bearer_auth(api_key(config)?)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|_| anyhow!("Daytona GET /sandbox/...: network request failed"))?;
        let state = response_json(response, "Daytona GET /sandbox/...").await?;
        if let Some(url) = extract_toolbox_url(&state, &config.daytona_api_url)? {
            sandbox.endpoint = Some(url);
        }
        let status = state
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        match status.as_str() {
            "started" => return Ok(()),
            "error" | "build_failed" | "deleted" | "deleting" | "stopped" | "stopping"
            | "archived" | "destroyed" => {
                bail!("Daytona sandbox failed to start (state: {status})")
            }
            _ => tokio::time::sleep(poll_delay(start.elapsed())).await,
        }
    }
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
    let form = multipart::Form::new().part(
        "file",
        multipart::Part::bytes(bytes)
            .file_name(file_name.to_owned())
            .mime_str(mime)?,
    );
    let url = toolbox_endpoint(
        toolbox_base(config, sandbox),
        &sandbox.id,
        "/files/upload-v2",
    );
    let response = client
        .post(url)
        .bearer_auth(api_key(config)?)
        .query(&[("path", remote_path)])
        .multipart(form)
        .timeout(Duration::from_secs(120))
        .send()
        .await
        .map_err(|_| anyhow!("Daytona POST /files/upload-v2: network request failed"))?;
    ensure!(
        response.status().is_success(),
        "Daytona POST /files/upload-v2 returned HTTP {}",
        response.status().as_u16()
    );
    Ok(())
}

pub async fn execute(
    client: &Client,
    config: &Config,
    sandbox: &SandboxHandle,
    command: String,
    seconds: u64,
) -> Result<RawOutput> {
    let url = toolbox_endpoint(
        toolbox_base(config, sandbox),
        &sandbox.id,
        "/process/execute",
    );
    let request = client
        .post(url)
        .bearer_auth(api_key(config)?)
        .json(&json!({
            "command": command,
            "cwd": "/",
            "timeout": seconds,
        }))
        .timeout(Duration::from_secs(seconds + 30))
        .send();

    let response = match tokio::time::timeout(Duration::from_secs(seconds + 30), request).await {
        Ok(Ok(response)) => response,
        Ok(Err(_)) => bail!("Daytona POST /process/execute: network request failed"),
        Err(_) => bail!("remote command exceeded {seconds} second deadline"),
    };
    if response.status() == StatusCode::REQUEST_TIMEOUT {
        bail!("remote command exceeded {seconds} second deadline");
    }
    let body = response_json(response, "Daytona POST /process/execute").await?;
    let exit_code = body
        .get("exitCode")
        .or_else(|| body.get("exit_code"))
        .and_then(Value::as_i64)
        .context("Daytona /process/execute response missing exitCode")?;
    let mut output = RawOutput {
        exit_code: i32::try_from(exit_code).unwrap_or(-1),
        ..RawOutput::default()
    };
    if let Some(text) = body.get("result").and_then(Value::as_str) {
        push_capped(
            &mut output.stdout,
            &mut output.stdout_truncated,
            text.as_bytes(),
        );
    }
    Ok(output)
}

/// Updates a running Daytona sandbox's firewall to block all outbound internet access.
pub async fn lock_network(client: &Client, config: &Config, sandbox: &SandboxHandle) -> Result<()> {
    let response = client
        .post(format!(
            "{}/sandbox/{}/network-settings",
            config.daytona_api_url, sandbox.id
        ))
        .bearer_auth(api_key(config)?)
        .json(&json!({"networkBlockAll": true}))
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|_| {
            anyhow!("Daytona POST /sandbox/.../network-settings: network request failed")
        })?;
    if response.status().is_success() {
        return Ok(());
    }
    let _ = response_json(response, "Daytona POST /sandbox/.../network-settings").await?;
    bail!("Daytona POST /sandbox/.../network-settings failed")
}

pub async fn delete(client: &Client, config: &Config, sandbox: &SandboxHandle) -> Result<()> {
    for attempt in 0..5 {
        let response = client
            .delete(format!("{}/sandbox/{}", config.daytona_api_url, sandbox.id))
            .bearer_auth(api_key(config)?)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|_| anyhow!("Daytona cleanup network error"))?;
        let status = response.status();
        if status.is_success() || status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        if !matches!(status.as_u16(), 409 | 429 | 500..=599) {
            bail!("Daytona cleanup rejected");
        }
        tokio::time::sleep(Duration::from_millis(250 * (attempt + 1))).await;
    }
    bail!("Daytona cleanup retries exhausted")
}

/// True when the Daytona API accepts the configured API key.
pub async fn reachable(client: &Client, config: &Config) -> bool {
    let Ok(key) = api_key(config) else {
        return false;
    };
    client
        .get(format!("{}/sandbox", config.daytona_api_url))
        .bearer_auth(key)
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
    fn apply_network_maps_open_none_domains_and_ipv4_cidrs() {
        let mut open = json!({});
        apply_network(&mut open, &NetworkPolicy::Mode(NetworkMode::Open)).unwrap();
        assert_eq!(open, json!({}));

        let mut none = json!({});
        apply_network(&mut none, &NetworkPolicy::Mode(NetworkMode::None)).unwrap();
        assert_eq!(none, json!({"networkBlockAll": true}));

        let mut domains = json!({});
        apply_network(
            &mut domains,
            &NetworkPolicy::Allow(NetworkAllowlist {
                allow: vec!["preset:npm".into(), "*.github.com".into()],
            }),
        )
        .unwrap();
        assert_eq!(
            domains,
            json!({"domainAllowList": "registry.npmjs.org,registry.yarnpkg.com,*.github.com"})
        );

        let mut cidrs = json!({});
        apply_network(
            &mut cidrs,
            &NetworkPolicy::Allow(NetworkAllowlist {
                allow: vec!["1.1.1.1".into(), "208.80.154.0/24".into()],
            }),
        )
        .unwrap();
        assert_eq!(
            cidrs,
            json!({"networkAllowList": "1.1.1.1/32,208.80.154.0/24"})
        );
    }

    #[test]
    fn apply_network_fails_closed_on_mixed_or_ipv6_allowlists() {
        let mut mixed = json!({});
        let err = apply_network(
            &mut mixed,
            &NetworkPolicy::Allow(NetworkAllowlist {
                allow: vec!["registry.npmjs.org".into(), "1.1.1.1".into()],
            }),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("domainAllowList"), "{err}");

        let mut v6 = json!({});
        let err = apply_network(
            &mut v6,
            &NetworkPolicy::Allow(NetworkAllowlist {
                allow: vec!["2606:4700:4700::1111".into()],
            }),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("IPv6"), "{err}");
    }

    #[test]
    fn toolbox_url_validation_and_path_joining_prevent_double_id_and_ssrf() {
        assert_eq!(
            toolbox_endpoint(
                "https://proxy.app.daytona.io/toolbox",
                "sb-1",
                "/process/execute"
            ),
            "https://proxy.app.daytona.io/toolbox/sb-1/process/execute"
        );
        assert_eq!(
            toolbox_endpoint(
                "https://proxy.app.daytona.io/toolbox/sb-1/",
                "sb-1",
                "/files/upload-v2"
            ),
            "https://proxy.app.daytona.io/toolbox/sb-1/files/upload-v2"
        );
        assert!(
            validate_toolbox_url("http://evil.example/toolbox", "https://app.daytona.io/api")
                .is_err()
        );
        assert!(validate_toolbox_url(
            "https://user:pass@proxy.app.daytona.io/toolbox",
            "https://app.daytona.io/api"
        )
        .is_err());
        assert_eq!(
            validate_toolbox_url("http://127.0.0.1:9999/toolbox/", "http://127.0.0.1:9999")
                .unwrap(),
            "http://127.0.0.1:9999/toolbox"
        );
    }
}
