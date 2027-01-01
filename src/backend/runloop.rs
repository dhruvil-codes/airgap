//! Runloop Devboxes: `/v1/devboxes` creates, polls, uploads, executes asynchronously and
//! shuts down devboxes, and `/v1/network-policies` enforces per-run egress policies.

use std::{
    net::IpAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, ensure, Context, Result};
use reqwest::{multipart, Client, StatusCode};
use serde_json::{json, Value};

use super::{push_capped, RawOutput, SandboxHandle};
use crate::{
    config::Config,
    gmi::response_json,
    network::{NetworkMode, NetworkPolicy},
};

static POLICY_COUNTER: AtomicU64 = AtomicU64::new(0);

fn api_key(config: &Config) -> Result<&str> {
    config
        .runloop_key
        .as_deref()
        .context("set RUNLOOP_API_KEY for AIRGAP_SANDBOX_BACKEND=runloop")
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 200
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn unique_policy_name() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = POLICY_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("airgap-{nanos}-{seq}")
}

fn classify_cidr(entry: &str) -> Option<String> {
    if let Some((ip_part, prefix_part)) = entry.split_once('/') {
        let ip: IpAddr = ip_part.parse().ok()?;
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix: u8 = prefix_part.parse().ok().filter(|p| *p <= max_prefix)?;
        return Some(format!("{ip}/{prefix}"));
    }
    let ip: IpAddr = entry.parse().ok()?;
    let prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    Some(format!("{ip}/{prefix}"))
}

/// Builds the JSON payload for `POST /v1/network-policies` for `none` or `allow` policies.
/// Returns `None` for open egress, where no network policy object is needed.
pub fn network_policy_body(network: &NetworkPolicy) -> Result<Option<Value>> {
    match network {
        NetworkPolicy::Mode(NetworkMode::Open) => Ok(None),
        NetworkPolicy::Mode(NetworkMode::None) => Ok(Some(json!({
            "name": unique_policy_name(),
            "allow_all": false,
            "allow_devbox_to_devbox": false,
            "allowed_hostnames": [],
        }))),
        NetworkPolicy::Allow(list) => {
            let mut hostnames = Vec::new();
            let mut cidrs = Vec::new();
            for entry in list.destinations()? {
                match classify_cidr(&entry) {
                    Some(cidr) => cidrs.push(json!({"cidr": cidr})),
                    None => hostnames.push(entry),
                }
            }
            let mut body = json!({
                "name": unique_policy_name(),
                "allow_all": false,
                "allow_devbox_to_devbox": false,
                "allowed_hostnames": hostnames,
            });
            if !cidrs.is_empty() {
                body["allowed_cidrs"] = Value::Array(cidrs);
            }
            Ok(Some(body))
        }
    }
}

async fn create_network_policy(client: &Client, config: &Config, body: Value) -> Result<String> {
    let response = client
        .post(format!("{}/v1/network-policies", config.runloop_api_url))
        .bearer_auth(api_key(config)?)
        .json(&body)
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|_| anyhow!("Runloop POST /v1/network-policies: network request failed"))?;
    let created = response_json(response, "Runloop POST /v1/network-policies").await?;
    let id = created
        .get("id")
        .and_then(Value::as_str)
        .context("Runloop network policy response missing id")?;
    ensure!(valid_id(id), "invalid Runloop network policy identifier");
    Ok(id.to_owned())
}

async fn delete_network_policy(client: &Client, config: &Config, policy_id: &str) {
    let Ok(key) = api_key(config) else {
        return;
    };
    let _ = client
        .post(format!(
            "{}/v1/network-policies/{policy_id}/delete",
            config.runloop_api_url
        ))
        .bearer_auth(key)
        .json(&json!({}))
        .timeout(Duration::from_secs(15))
        .send()
        .await;
}

pub async fn create(
    client: &Client,
    config: &Config,
    lifetime_secs: u64,
    network: &NetworkPolicy,
) -> Result<SandboxHandle> {
    let policy_id = match network_policy_body(network)? {
        Some(body) => Some(create_network_policy(client, config, body).await?),
        None => None,
    };

    let mut launch_params = json!({
        "keep_alive_time_seconds": lifetime_secs,
        "user_parameters": {"username": "root", "uid": 0},
    });
    if let Some(id) = &policy_id {
        launch_params["network_policy_id"] = json!(id);
    }

    let mut body = json!({
        "metadata": {"application": "airgap"},
        "launch_parameters": launch_params,
    });
    if let Some(blueprint) = &config.runloop_blueprint {
        if blueprint.starts_with("bpt_") {
            body["blueprint_id"] = json!(blueprint);
        } else {
            body["blueprint_name"] = json!(blueprint);
        }
    }

    let result = async {
        let response = client
            .post(format!("{}/v1/devboxes", config.runloop_api_url))
            .bearer_auth(api_key(config)?)
            .json(&body)
            .timeout(Duration::from_secs(120))
            .send()
            .await
            .map_err(|_| anyhow!("Runloop POST /v1/devboxes: network request failed"))?;
        let created = response_json(response, "Runloop POST /v1/devboxes").await?;
        let id = created
            .get("id")
            .and_then(Value::as_str)
            .context("Runloop response missing devbox id")?;
        ensure!(valid_id(id), "invalid Runloop devbox identifier");
        Ok::<String, anyhow::Error>(id.to_owned())
    }
    .await;

    match result {
        Ok(id) => Ok(SandboxHandle {
            id,
            token: None,
            // Track any ephemeral network policy ID for cleanup in `delete`.
            endpoint: policy_id,
            database: None,
        }),
        Err(error) => {
            if let Some(id) = &policy_id {
                delete_network_policy(client, config, id).await;
            }
            Err(error)
        }
    }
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

pub async fn wait_ready(client: &Client, config: &Config, sandbox: &SandboxHandle) -> Result<()> {
    let start = tokio::time::Instant::now();
    loop {
        let response = client
            .get(format!(
                "{}/v1/devboxes/{}",
                config.runloop_api_url, sandbox.id
            ))
            .bearer_auth(api_key(config)?)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|_| anyhow!("Runloop GET /v1/devboxes/...: network request failed"))?;
        let state = response_json(response, "Runloop GET /v1/devboxes/...").await?;
        let status = state
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        match status.as_str() {
            "running" => return Ok(()),
            "failure" | "shutdown" | "suspended" | "suspending" => {
                bail!("Runloop devbox failed to start (status: {status})")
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
    let form = multipart::Form::new()
        .text("path", remote_path.to_owned())
        .part(
            "file",
            multipart::Part::bytes(bytes)
                .file_name(file_name.to_owned())
                .mime_str(mime)?,
        );
    let response = client
        .post(format!(
            "{}/v1/devboxes/{}/upload_file",
            config.runloop_api_url, sandbox.id
        ))
        .bearer_auth(api_key(config)?)
        .multipart(form)
        .timeout(Duration::from_secs(120))
        .send()
        .await
        .map_err(|_| anyhow!("Runloop POST /upload_file: network request failed"))?;
    ensure!(
        response.status().is_success(),
        "Runloop POST /upload_file returned HTTP {}",
        response.status().as_u16()
    );
    Ok(())
}

fn parse_execution(body: &Value) -> Result<RawOutput> {
    let exit_code = body
        .get("exit_status")
        .and_then(Value::as_i64)
        .context("Runloop execution response missing exit_status")?;
    let mut output = RawOutput {
        exit_code: i32::try_from(exit_code).unwrap_or(-1),
        stdout_truncated: body
            .get("stdout_truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        stderr_truncated: body
            .get("stderr_truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        ..RawOutput::default()
    };
    if let Some(stdout) = body.get("stdout").and_then(Value::as_str) {
        push_capped(
            &mut output.stdout,
            &mut output.stdout_truncated,
            stdout.as_bytes(),
        );
    }
    if let Some(stderr) = body.get("stderr").and_then(Value::as_str) {
        push_capped(
            &mut output.stderr,
            &mut output.stderr_truncated,
            stderr.as_bytes(),
        );
    }
    Ok(output)
}

async fn kill_execution(client: &Client, config: &Config, sandbox_id: &str, execution_id: &str) {
    let Ok(key) = api_key(config) else {
        return;
    };
    let _ = client
        .post(format!(
            "{}/v1/devboxes/{sandbox_id}/executions/{execution_id}/kill",
            config.runloop_api_url
        ))
        .bearer_auth(key)
        .json(&json!({"kill_process_group": true}))
        .timeout(Duration::from_secs(10))
        .send()
        .await;
}

pub async fn execute(
    client: &Client,
    config: &Config,
    sandbox: &SandboxHandle,
    command: String,
    seconds: u64,
) -> Result<RawOutput> {
    let key = api_key(config)?;
    let started = client
        .post(format!(
            "{}/v1/devboxes/{}/execute_async",
            config.runloop_api_url, sandbox.id
        ))
        .bearer_auth(key)
        .json(&json!({"command": command, "attach_stdin": false}))
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|_| anyhow!("Runloop POST /execute_async: network request failed"))?;
    let initial = response_json(started, "Runloop POST /execute_async").await?;
    if initial
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("completed"))
    {
        return parse_execution(&initial);
    }
    let execution_id = initial
        .get("execution_id")
        .and_then(Value::as_str)
        .context("Runloop execute_async response missing execution_id")?
        .to_owned();
    ensure!(
        valid_id(&execution_id),
        "invalid Runloop execution identifier"
    );

    let poll = async {
        let start = tokio::time::Instant::now();
        loop {
            tokio::time::sleep(poll_delay(start.elapsed())).await;
            let response = client
                .get(format!(
                    "{}/v1/devboxes/{}/executions/{execution_id}",
                    config.runloop_api_url, sandbox.id
                ))
                .bearer_auth(key)
                .timeout(Duration::from_secs(30))
                .send()
                .await
                .map_err(|_| anyhow!("Runloop GET /executions/...: network request failed"))?;
            let state = response_json(response, "Runloop GET /executions/...").await?;
            match state
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase()
                .as_str()
            {
                "completed" => return parse_execution(&state),
                "queued" | "running" => continue,
                other => bail!("Runloop execution ended unexpectedly (status: {other})"),
            }
        }
    };

    match tokio::time::timeout(Duration::from_secs(seconds), poll).await {
        Ok(result) => result,
        Err(_) => {
            kill_execution(client, config, &sandbox.id, &execution_id).await;
            bail!("remote command exceeded {seconds} second deadline")
        }
    }
}

pub async fn delete(client: &Client, config: &Config, sandbox: &SandboxHandle) -> Result<()> {
    let mut shutdown_result = Err(anyhow!("Runloop cleanup retries exhausted"));
    for attempt in 0..5 {
        let response = client
            .post(format!(
                "{}/v1/devboxes/{}/shutdown",
                config.runloop_api_url, sandbox.id
            ))
            .bearer_auth(api_key(config)?)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|_| anyhow!("Runloop cleanup network error"))?;
        let status = response.status();
        if status.is_success() || status == StatusCode::NOT_FOUND {
            shutdown_result = Ok(());
            break;
        }
        if !matches!(status.as_u16(), 409 | 429 | 500..=599) {
            shutdown_result = Err(anyhow!("Runloop cleanup rejected"));
            break;
        }
        tokio::time::sleep(Duration::from_millis(250 * (attempt + 1))).await;
    }
    if let Some(policy_id) = &sandbox.endpoint {
        delete_network_policy(client, config, policy_id).await;
    }
    shutdown_result
}

/// True when the Runloop API accepts the configured API key.
pub async fn reachable(client: &Client, config: &Config) -> bool {
    let Ok(key) = api_key(config) else {
        return false;
    };
    client
        .get(format!("{}/v1/devboxes", config.runloop_api_url))
        .query(&[("limit", "1")])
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
    fn network_policy_body_handles_open_none_and_mixed_hostnames_and_cidrs() {
        assert!(network_policy_body(&NetworkPolicy::Mode(NetworkMode::Open))
            .unwrap()
            .is_none());

        let none = network_policy_body(&NetworkPolicy::Mode(NetworkMode::None))
            .unwrap()
            .unwrap();
        assert_eq!(none["allow_all"], false);
        assert_eq!(none["allow_devbox_to_devbox"], false);
        assert_eq!(none["allowed_hostnames"], json!([]));
        assert!(none.get("allowed_cidrs").is_none());

        let allow = network_policy_body(&NetworkPolicy::Allow(NetworkAllowlist {
            allow: vec![
                "preset:pypi".into(),
                "1.1.1.1".into(),
                "208.80.154.0/24".into(),
                "2606:4700:4700::1111".into(),
            ],
        }))
        .unwrap()
        .unwrap();
        assert_eq!(allow["allow_all"], false);
        assert_eq!(
            allow["allowed_hostnames"],
            json!(["pypi.org", "files.pythonhosted.org"])
        );
        assert_eq!(
            allow["allowed_cidrs"],
            json!([
                {"cidr": "1.1.1.1/32"},
                {"cidr": "208.80.154.0/24"},
                {"cidr": "2606:4700:4700::1111/128"}
            ])
        );
    }
}
