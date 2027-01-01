//! E2B sandboxes: the platform API creates and deletes them, and each sandbox's envd
//! (reached through the shared sandbox host) receives files and runs processes.

use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::{multipart, Client, RequestBuilder, StatusCode};
use serde_json::{json, Value};

use super::{push_capped, RawOutput, SandboxHandle};
use crate::{
    config::Config,
    gmi::response_json,
    network::{private_egress_allowed, NetworkMode, NetworkPolicy, PRIVATE_IPV4},
};

const ENVD_PORT: &str = "49983";
const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

fn api_key(config: &Config) -> Result<&str> {
    config
        .e2b_key
        .as_deref()
        .context("set E2B_API_KEY for AIRGAP_SANDBOX_BACKEND=e2b")
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 200
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// envd runs commands and writes files as this user; the workspace lives under /.
fn root_auth() -> String {
    format!("Basic {}", STANDARD.encode("root:"))
}

fn envd(client: &Client, config: &Config, sandbox: &SandboxHandle, path: &str) -> RequestBuilder {
    let request = client
        .post(format!("{}{path}", config.e2b_sandbox_url))
        .header("E2b-Sandbox-Id", &sandbox.id)
        .header("E2b-Sandbox-Port", ENVD_PORT);
    match &sandbox.token {
        Some(token) => request.header("X-Access-Token", token),
        None => request,
    }
}

/// Connect protocol envelope: flags byte, big-endian length, JSON payload.
pub fn frame(message: &Value) -> Vec<u8> {
    let payload = message.to_string().into_bytes();
    let mut framed = Vec::with_capacity(payload.len() + 5);
    framed.push(0);
    framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    framed.extend_from_slice(&payload);
    framed
}

/// E2B denyOut takes only IPv4 addresses and CIDR blocks, and allowOut wins over denyOut.
fn apply_network(body: &mut Value, network: &NetworkPolicy, allow_private: bool) -> Result<()> {
    match network {
        NetworkPolicy::Mode(NetworkMode::Open) => {
            if !allow_private {
                body["network"] = json!({"denyOut": PRIVATE_IPV4});
            }
        }
        NetworkPolicy::Mode(NetworkMode::None) => body["allow_internet_access"] = json!(false),
        // 0.0.0.0/0 already denies the private ranges, and validation keeps them out of allowOut.
        NetworkPolicy::Allow(list) => {
            body["network"] = json!({
                "allowOut": list.destinations()?,
                "denyOut": ["0.0.0.0/0"],
            });
        }
    }
    Ok(())
}

pub async fn create(
    client: &Client,
    config: &Config,
    lifetime_secs: u64,
    network: &NetworkPolicy,
) -> Result<SandboxHandle> {
    let mut body = json!({
        "templateID": config.e2b_template,
        "timeout": lifetime_secs,
        "metadata": {"application": "airgap"}
    });
    apply_network(&mut body, network, private_egress_allowed())?;
    let response = client
        .post(format!("{}/v2/sandboxes", config.e2b_api_url))
        .header("X-API-Key", api_key(config)?)
        .json(&body)
        .timeout(Duration::from_secs(120))
        .send()
        .await
        .map_err(|_| anyhow!("E2B POST /v2/sandboxes: network request failed"))?;
    let created = response_json(response, "E2B POST /v2/sandboxes")
        .await
        .map_err(|error| {
            if crate::gmi::http_status(&error.to_string()) == Some(404) {
                anyhow!(
                    "E2B POST /v2/sandboxes: template {} not found; set AIRGAP_E2B_TEMPLATE",
                    config.e2b_template
                )
            } else {
                error
            }
        })?;
    let id = created
        .get("sandboxID")
        .and_then(Value::as_str)
        .context("E2B response missing sandboxID")?;
    ensure!(valid_id(id), "invalid E2B sandbox identifier");
    Ok(SandboxHandle {
        id: id.into(),
        token: created
            .get("envdAccessToken")
            .and_then(Value::as_str)
            .map(str::to_owned),
        endpoint: None,
        database: None,
    })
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
    let response = envd(client, config, sandbox, "/files")
        .query(&[("path", remote_path), ("username", "root")])
        .multipart(form)
        .timeout(Duration::from_secs(120))
        .send()
        .await
        .map_err(|_| anyhow!("E2B POST /files: network request failed"))?;
    ensure!(
        response.status().is_success(),
        "E2B POST /files returned HTTP {}",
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
    let mut pid = None;
    let run = run_process(client, config, sandbox, command, seconds, &mut pid);
    match tokio::time::timeout(Duration::from_secs(seconds), run).await {
        Ok(result) => result,
        Err(_) => {
            if let Some(pid) = pid {
                let _ = envd(client, config, sandbox, "/process.Process/SendSignal")
                    .header("Connect-Protocol-Version", "1")
                    .header("Authorization", root_auth())
                    .json(&json!({"process": {"pid": pid}, "signal": "SIGNAL_SIGKILL"}))
                    .timeout(Duration::from_secs(10))
                    .send()
                    .await;
            }
            bail!("remote command exceeded {seconds} second deadline")
        }
    }
}

async fn run_process(
    client: &Client,
    config: &Config,
    sandbox: &SandboxHandle,
    command: String,
    seconds: u64,
    pid: &mut Option<u64>,
) -> Result<RawOutput> {
    let start = json!({
        "process": {"cmd": "/bin/sh", "args": ["-c", command], "envs": {}, "cwd": "/"},
        "stdin": false
    });
    let mut response = envd(client, config, sandbox, "/process.Process/Start")
        .header("Content-Type", "application/connect+json")
        .header("Connect-Protocol-Version", "1")
        .header("Connect-Timeout-Ms", (seconds * 1000).to_string())
        .header("Authorization", root_auth())
        .timeout(Duration::from_secs(seconds + 30))
        .body(frame(&start))
        .send()
        .await
        .map_err(|_| anyhow!("E2B POST /process.Process/Start: network request failed"))?;
    ensure!(
        response.status().is_success(),
        "E2B POST /process.Process/Start returned HTTP {}",
        response.status().as_u16()
    );
    let mut output = RawOutput::default();
    let mut exit_code = None;
    let mut buffer = Vec::new();
    loop {
        while buffer.len() >= 5 {
            let length = u32::from_be_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]) as usize;
            ensure!(length <= MAX_FRAME_BYTES, "E2B process frame too large");
            if buffer.len() < 5 + length {
                break;
            }
            let flags = buffer[0];
            let message: Value = serde_json::from_slice(&buffer[5..5 + length])
                .context("invalid E2B process frame")?;
            buffer.drain(..5 + length);
            if flags & 2 != 0 {
                if let Some(error) = message.get("error") {
                    // Only the code: the message can echo remote text.
                    match error
                        .get("code")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                    {
                        "deadline_exceeded" => {
                            bail!("remote command exceeded {seconds} second deadline")
                        }
                        code => bail!("E2B process failed ({code})"),
                    }
                }
                output.exit_code =
                    exit_code.context("E2B process stream ended without an exit status")?;
                return Ok(output);
            }
            let event = &message["event"];
            if let Some(started) = event["start"]["pid"].as_u64() {
                *pid = Some(started);
            }
            for (stream, buffer, truncated) in [
                ("stdout", &mut output.stdout, &mut output.stdout_truncated),
                ("stderr", &mut output.stderr, &mut output.stderr_truncated),
            ] {
                if let Some(chunk) = event["data"][stream].as_str() {
                    let bytes = STANDARD
                        .decode(chunk)
                        .context("invalid E2B output encoding")?;
                    push_capped(buffer, truncated, &bytes);
                }
            }
            if let Some(end) = event.get("end") {
                // Protobuf JSON omits a zero exit code.
                exit_code = Some(
                    end.get("exitCode")
                        .and_then(Value::as_i64)
                        .map_or(0, |code| i32::try_from(code).unwrap_or(-1)),
                );
            }
        }
        match response
            .chunk()
            .await
            .map_err(|_| anyhow!("E2B process stream interrupted"))?
        {
            Some(chunk) => buffer.extend_from_slice(&chunk),
            None => {
                output.exit_code =
                    exit_code.context("E2B process stream ended without an exit status")?;
                return Ok(output);
            }
        }
    }
}

/// Atomically replaces a running E2B sandbox's network configuration to block all egress.
pub async fn lock_network(client: &Client, config: &Config, sandbox: &SandboxHandle) -> Result<()> {
    let response = client
        .put(format!(
            "{}/sandboxes/{}/network",
            config.e2b_api_url, sandbox.id
        ))
        .header("X-API-Key", api_key(config)?)
        .json(&json!({
            "allow_internet_access": false,
            "denyOut": ["0.0.0.0/0"],
        }))
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|_| anyhow!("E2B PUT /sandboxes/.../network: network request failed"))?;
    if response.status().is_success() {
        return Ok(());
    }
    let _ = response_json(response, "E2B PUT /sandboxes/.../network").await?;
    bail!("E2B PUT /sandboxes/.../network failed")
}

pub async fn delete(client: &Client, config: &Config, sandbox: &SandboxHandle) -> Result<()> {
    for attempt in 0..5 {
        let response = client
            .delete(format!("{}/sandboxes/{}", config.e2b_api_url, sandbox.id))
            .header("X-API-Key", api_key(config)?)
            .send()
            .await
            .map_err(|_| anyhow!("E2B cleanup network error"))?;
        let status = response.status();
        if status.is_success() || status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        if !matches!(status.as_u16(), 409 | 429 | 500..=599) {
            bail!("E2B cleanup rejected");
        }
        tokio::time::sleep(Duration::from_millis(250 * (attempt + 1))).await;
    }
    bail!("E2B cleanup retries exhausted")
}

/// True when the API accepts the key.
pub async fn reachable(client: &Client, config: &Config) -> bool {
    let Ok(key) = api_key(config) else {
        return false;
    };
    client
        .get(format!("{}/v2/sandboxes?limit=1", config.e2b_api_url))
        .header("X-API-Key", key)
        .timeout(Duration::from_secs(3))
        .send()
        .await
        .is_ok_and(|response| response.status().is_success())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::NetworkAllowlist;

    fn fields(network: &NetworkPolicy, allow_private: bool) -> Value {
        let mut body = json!({});
        apply_network(&mut body, network, allow_private).unwrap();
        body
    }

    #[test]
    fn open_mode_denies_private_and_metadata_ranges() {
        let body = fields(&NetworkPolicy::default(), false);
        assert_eq!(body["network"]["denyOut"], json!(PRIVATE_IPV4));
        for range in [
            "169.254.0.0/16",
            "100.100.100.200/32",
            "10.0.0.0/8",
            "127.0.0.0/8",
        ] {
            assert!(PRIVATE_IPV4.contains(&range), "{range}");
        }
        assert!(body["network"].get("allowOut").is_none());
        assert!(body.get("allow_internet_access").is_none());
        assert_eq!(fields(&NetworkPolicy::default(), true), json!({}));
    }

    #[test]
    fn none_and_allowlist_modes_keep_their_request_shape() {
        assert_eq!(
            fields(&NetworkPolicy::Mode(NetworkMode::None), false),
            json!({"allow_internet_access": false})
        );
        let allow = NetworkPolicy::Allow(NetworkAllowlist {
            allow: vec!["preset:pypi".into(), "example.com".into()],
        });
        assert_eq!(
            fields(&allow, false),
            json!({"network": {
                "allowOut": ["pypi.org", "files.pythonhosted.org", "example.com"],
                "denyOut": ["0.0.0.0/0"],
            }})
        );
    }

    #[test]
    fn allowlist_with_private_destination_fails_before_any_request() {
        let allow = NetworkPolicy::Allow(NetworkAllowlist {
            allow: vec!["169.254.169.254".into()],
        });
        let mut body = json!({});
        let error = apply_network(&mut body, &allow, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("AIRGAP_ALLOW_PRIVATE_EGRESS"), "{error}");
        assert_eq!(body, json!({}));
    }
}
