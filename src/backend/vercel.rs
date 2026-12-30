//! Vercel Sandbox: `/v3/sandboxes` creates isolated Linux microVMs, `/v2/sandboxes/sessions/...`
//! polls readiness, writes tar.gz file archives, streams NDJSON command output and stops sessions.

use std::{io::Write, net::IpAddr, time::Duration};

use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::Engine;
use flate2::{write::GzEncoder, Compression};
use reqwest::{Client, RequestBuilder, StatusCode, Url};
use serde_json::{json, Map, Value};

use super::{push_capped, RawOutput, SandboxHandle};
use crate::{
    config::Config,
    gmi::response_json,
    network::{NetworkMode, NetworkPolicy},
};

const MAX_STREAM_LINE_BYTES: usize = 16 * 1024 * 1024;

struct Credentials<'a> {
    api: Url,
    token: &'a str,
    team_id: String,
    project_id: String,
}

impl Credentials<'_> {
    fn endpoint(&self, segments: &[&str]) -> Url {
        let mut url = self.api.clone();
        url.path_segments_mut()
            .expect("HTTP URLs support path segments")
            .pop_if_empty()
            .extend(segments);
        url
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 200
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn decode_oidc_claims(token: &str) -> Option<(Option<String>, Option<String>)> {
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let json: Value = serde_json::from_slice(&decoded).ok()?;
    let owner_id = json
        .get("owner_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let project_id = json
        .get("project_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Some((owner_id, project_id))
}

fn resolve_credentials(config: &Config) -> Result<Credentials<'_>> {
    let token = config.vercel_token.as_deref().context(
        "set VERCEL_TOKEN (with VERCEL_TEAM_ID and VERCEL_PROJECT_ID) or VERCEL_OIDC_TOKEN for AIRGAP_SANDBOX_BACKEND=vercel",
    )?;
    let (oidc_team, oidc_project) =
        if config.vercel_team_id.is_none() || config.vercel_project_id.is_none() {
            decode_oidc_claims(token).unwrap_or((None, None))
        } else {
            (None, None)
        };
    let team_id = config
        .vercel_team_id
        .clone()
        .or(oidc_team)
        .context("set VERCEL_TEAM_ID (or VERCEL_ORG_ID) for AIRGAP_SANDBOX_BACKEND=vercel, or use a VERCEL_OIDC_TOKEN")?;
    let project_id = config.vercel_project_id.clone().or(oidc_project).context(
        "set VERCEL_PROJECT_ID for AIRGAP_SANDBOX_BACKEND=vercel, or use a VERCEL_OIDC_TOKEN",
    )?;
    ensure!(valid_id(&team_id), "invalid VERCEL_TEAM_ID");
    ensure!(valid_id(&project_id), "invalid VERCEL_PROJECT_ID");
    let api = Url::parse(&config.vercel_api_url).context("invalid Vercel API URL")?;
    // Only directly constructed configs can point at a loopback HTTP test server.
    let loopback = api.scheme() == "http" && matches!(api.host_str(), Some("127.0.0.1" | "[::1]"));
    ensure!(
        (api.scheme() == "https" || loopback)
            && api.host_str().is_some()
            && api.username().is_empty()
            && api.password().is_none()
            && api.query().is_none()
            && api.fragment().is_none(),
        "Vercel API URL must use HTTPS without userinfo, query, or fragment"
    );
    Ok(Credentials {
        api,
        token,
        team_id,
        project_id,
    })
}

/// Checks whether Vercel Sandbox credentials (token + team + project, or OIDC JWT) are present.
pub fn ready(config: &Config) -> Result<()> {
    resolve_credentials(config).map(|_| ())
}

fn authed(request: RequestBuilder, creds: &Credentials<'_>) -> RequestBuilder {
    request
        .bearer_auth(creds.token)
        .query(&[("teamId", creds.team_id.as_str())])
}

fn normalize_cidr(entry: &str) -> Option<String> {
    if let Some((ip_part, prefix)) = entry.split_once('/') {
        if ip_part.parse::<IpAddr>().is_ok() && prefix.parse::<u8>().is_ok() {
            return Some(entry.to_owned());
        }
        return None;
    }
    match entry.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => Some(format!("{entry}/32")),
        Ok(IpAddr::V6(_)) => Some(format!("{entry}/128")),
        Err(_) => None,
    }
}

/// Builds the Vercel Sandbox v2 `networkPolicy` payload (`deny-all` or domain + CIDR allowlist).
pub fn network_policy(network: &NetworkPolicy) -> Result<Option<Value>> {
    match network {
        NetworkPolicy::Mode(NetworkMode::Open) => Ok(None),
        NetworkPolicy::Mode(NetworkMode::None) => Ok(Some(json!({"mode": "deny-all"}))),
        NetworkPolicy::Allow(list) => {
            let destinations = list.destinations()?;
            let mut domains = Vec::new();
            let mut cidrs = Vec::new();
            for entry in destinations {
                if let Some(cidr) = normalize_cidr(&entry) {
                    cidrs.push(cidr);
                } else {
                    domains.push(entry);
                }
            }
            let mut policy = Map::new();
            if !domains.is_empty() {
                policy.insert("allow".into(), json!(domains));
            }
            if !cidrs.is_empty() {
                policy.insert("subnets".into(), json!({"allow": cidrs}));
            }
            Ok(Some(Value::Object(policy)))
        }
    }
}

pub async fn create(
    client: &Client,
    config: &Config,
    lifetime_secs: u64,
    network: &NetworkPolicy,
) -> Result<SandboxHandle> {
    let creds = resolve_credentials(config)?;
    let mut body = json!({
        "projectId": creds.project_id,
        "timeout": lifetime_secs.saturating_mul(1000),
        "resources": {"vcpus": 2},
        "persistent": false,
        "tags": {"application": "airgap"},
    });
    if let Some(image) = &config.vercel_image {
        body["image"] = json!(image);
    }
    if let Some(region) = &config.vercel_region {
        body["region"] = json!(region);
    }
    if let Some(policy) = network_policy(network)? {
        body["networkPolicy"] = policy;
    }

    let response = authed(client.post(creds.endpoint(&["v3", "sandboxes"])), &creds)
        .json(&body)
        .timeout(Duration::from_secs(120))
        .send()
        .await
        .map_err(|_| anyhow!("Vercel POST /v3/sandboxes: network request failed"))?;
    let created = response_json(response, "Vercel POST /v3/sandboxes").await?;
    let session = created.get("session");
    let id = session
        .and_then(|s| s.get("id"))
        .and_then(Value::as_str)
        .or_else(|| {
            created
                .get("sandbox")
                .and_then(|s| s.get("currentSessionId"))
                .and_then(Value::as_str)
        })
        .context("Vercel sandbox response missing session.id")?;
    ensure!(valid_id(id), "invalid Vercel sandbox session identifier");
    let already_running = session
        .and_then(|s| s.get("status"))
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("running"));
    Ok(SandboxHandle {
        id: id.into(),
        token: None,
        endpoint: already_running.then(|| "running".into()),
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
    if sandbox.endpoint.as_deref() == Some("running") {
        return Ok(());
    }
    let creds = resolve_credentials(config)?;
    let start = tokio::time::Instant::now();
    loop {
        let response = authed(
            client.get(creds.endpoint(&["v2", "sandboxes", "sessions", &sandbox.id])),
            &creds,
        )
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|_| anyhow!("Vercel GET /v2/sandboxes/sessions/...: network request failed"))?;
        let state = response_json(response, "Vercel GET /v2/sandboxes/sessions/...").await?;
        let status = state
            .get("session")
            .and_then(|s| s.get("status"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        match status.as_str() {
            "running" => {
                sandbox.endpoint = Some("running".into());
                return Ok(());
            }
            "pending" | "" => tokio::time::sleep(poll_delay(start.elapsed())).await,
            other => bail!("Vercel sandbox failed to start (status: {other})"),
        }
    }
}

fn pack_single_file(entry_path: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    let encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut builder = tar::Builder::new(encoder);
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, entry_path, bytes)
        .context("failed to pack file for Vercel upload")?;
    let mut encoder = builder
        .into_inner()
        .context("failed to finish Vercel upload archive")?;
    encoder.flush()?;
    encoder
        .finish()
        .context("failed to compress Vercel upload archive")
}

pub async fn upload(
    client: &Client,
    config: &Config,
    sandbox: &SandboxHandle,
    remote_path: &str,
    _file_name: &str,
    _mime: &str,
    bytes: Vec<u8>,
) -> Result<()> {
    let creds = resolve_credentials(config)?;
    let trimmed = remote_path.trim_start_matches('/');
    ensure!(
        !trimmed.is_empty() && !trimmed.split('/').any(|seg| seg == ".."),
        "invalid Vercel upload path"
    );
    let archive = pack_single_file(trimmed, &bytes)?;
    let response = authed(
        client.post(creds.endpoint(&["v2", "sandboxes", "sessions", &sandbox.id, "fs", "write"])),
        &creds,
    )
    .header("content-type", "application/gzip")
    .header("x-cwd", "/")
    .body(archive)
    .timeout(Duration::from_secs(120))
    .send()
    .await
    .map_err(|_| anyhow!("Vercel POST /fs/write: network request failed"))?;
    ensure!(
        response.status().is_success(),
        "Vercel POST /fs/write returned HTTP {}",
        response.status().as_u16()
    );
    Ok(())
}

fn process_ndjson_line(
    line: &[u8],
    output: &mut RawOutput,
    cmd_id: &mut Option<String>,
    exit_code: &mut Option<i32>,
) -> Result<()> {
    let trimmed = std::str::from_utf8(line)
        .context("Vercel command stream contained invalid UTF-8")?
        .trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let value: Value =
        serde_json::from_str(trimmed).context("Vercel command stream returned invalid JSON")?;
    if let Some(cmd) = value.get("command") {
        if cmd_id.is_none() {
            if let Some(id) = cmd.get("id").and_then(Value::as_str) {
                if valid_id(id) {
                    *cmd_id = Some(id.to_owned());
                }
            }
        }
        if let Some(code) = cmd.get("exitCode").and_then(Value::as_i64) {
            *exit_code = Some(i32::try_from(code).unwrap_or(-1));
        }
        return Ok(());
    }
    match value.get("stream").and_then(Value::as_str) {
        Some("stdout") => {
            if let Some(data) = value.get("data").and_then(Value::as_str) {
                push_capped(
                    &mut output.stdout,
                    &mut output.stdout_truncated,
                    data.as_bytes(),
                );
            }
        }
        Some("stderr") => {
            if let Some(data) = value.get("data").and_then(Value::as_str) {
                push_capped(
                    &mut output.stderr,
                    &mut output.stderr_truncated,
                    data.as_bytes(),
                );
            }
        }
        Some("error") => {
            let code = value
                .get("data")
                .and_then(|d| d.get("code"))
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let msg = value
                .get("data")
                .and_then(|d| d.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("command failed");
            let short: String = msg.chars().take(200).collect();
            bail!("Vercel command error ({code}): {short}");
        }
        _ => {}
    }
    Ok(())
}

async fn kill_command(client: &Client, creds: &Credentials<'_>, session_id: &str, cmd_id: &str) {
    let _ = authed(
        client.post(creds.endpoint(&[
            "v2",
            "sandboxes",
            "sessions",
            session_id,
            "cmd",
            cmd_id,
            "kill",
        ])),
        creds,
    )
    .json(&json!({"signal": 9}))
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
    let creds = resolve_credentials(config)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds + 30);
    let mut response = match tokio::time::timeout_at(
        deadline,
        authed(
            client.post(creds.endpoint(&["v2", "sandboxes", "sessions", &sandbox.id, "cmd"])),
            &creds,
        )
        .json(&json!({
            "command": "sh",
            "args": ["-c", command],
            "cwd": "/",
            "env": {},
            "sudo": true,
            "wait": true,
            "logs": true,
            "timeout": seconds.saturating_mul(1000),
        }))
        .timeout(Duration::from_secs(seconds + 30))
        .send(),
    )
    .await
    {
        Ok(Ok(response)) => response,
        Ok(Err(_)) => bail!("Vercel POST /cmd: network request failed"),
        Err(_) => bail!("remote command exceeded {seconds} second deadline"),
    };

    if !response.status().is_success() {
        let _ = response_json(response, "Vercel POST /cmd").await?;
        bail!("Vercel POST /cmd failed");
    }

    let mut output = RawOutput::default();
    let mut cmd_id: Option<String> = None;
    let mut exit_code: Option<i32> = None;
    let mut buf = Vec::new();

    let stream_res: Result<()> = async {
        while let Some(chunk) = match tokio::time::timeout_at(deadline, response.chunk()).await {
            Ok(Ok(chunk)) => chunk,
            Ok(Err(_)) => bail!("Vercel command stream interrupted"),
            Err(_) => bail!("TIMEOUT"),
        } {
            buf.extend_from_slice(&chunk);
            while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let line = buf.drain(..=pos).collect::<Vec<u8>>();
                process_ndjson_line(&line, &mut output, &mut cmd_id, &mut exit_code)?;
            }
            ensure!(
                buf.len() <= MAX_STREAM_LINE_BYTES,
                "Vercel command stream line exceeded safety limit"
            );
        }
        if !buf.is_empty() {
            process_ndjson_line(&buf, &mut output, &mut cmd_id, &mut exit_code)?;
        }
        Ok(())
    }
    .await;

    if let Err(err) = stream_res {
        if err.to_string() == "TIMEOUT" {
            if let Some(id) = &cmd_id {
                kill_command(client, &creds, &sandbox.id, id).await;
            }
            bail!("remote command exceeded {seconds} second deadline");
        }
        return Err(err);
    }

    if exit_code.is_none() {
        if let Some(id) = &cmd_id {
            let poll = tokio::time::timeout_at(
                deadline,
                authed(
                    client.get(creds.endpoint(&[
                        "v2",
                        "sandboxes",
                        "sessions",
                        &sandbox.id,
                        "cmd",
                        id,
                    ])),
                    &creds,
                )
                .query(&[("wait", "true")])
                .timeout(Duration::from_secs(seconds + 15))
                .send(),
            )
            .await;
            match poll {
                Ok(Ok(resp)) => {
                    let body = response_json(resp, "Vercel GET /cmd/...").await?;
                    if let Some(code) = body
                        .get("command")
                        .and_then(|c| c.get("exitCode"))
                        .and_then(Value::as_i64)
                    {
                        exit_code = Some(i32::try_from(code).unwrap_or(-1));
                    }
                }
                Ok(Err(_)) => bail!("Vercel GET /cmd/...: network request failed"),
                Err(_) => {
                    kill_command(client, &creds, &sandbox.id, id).await;
                    bail!("remote command exceeded {seconds} second deadline");
                }
            }
        }
    }

    output.exit_code = exit_code.context("Vercel command stream ended without exitCode")?;
    Ok(output)
}

/// Replaces a running Vercel Sandbox session's network policy with `deny-all`.
pub async fn lock_network(client: &Client, config: &Config, sandbox: &SandboxHandle) -> Result<()> {
    let creds = resolve_credentials(config)?;
    let response = authed(
        client.post(creds.endpoint(&[
            "v2",
            "sandboxes",
            "sessions",
            &sandbox.id,
            "network-policy",
        ])),
        &creds,
    )
    .json(&json!({"mode": "deny-all"}))
    .timeout(Duration::from_secs(30))
    .send()
    .await
    .map_err(|_| anyhow!("Vercel POST /network-policy: network request failed"))?;
    if response.status().is_success() {
        return Ok(());
    }
    let _ = response_json(response, "Vercel POST /network-policy").await?;
    bail!("Vercel POST /network-policy failed")
}

pub async fn delete(client: &Client, config: &Config, sandbox: &SandboxHandle) -> Result<()> {
    let creds = resolve_credentials(config)?;
    for attempt in 0..5 {
        let response = authed(
            client.post(creds.endpoint(&["v2", "sandboxes", "sessions", &sandbox.id, "stop"])),
            &creds,
        )
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|_| anyhow!("Vercel cleanup network error"))?;
        let status = response.status();
        if status.is_success() || matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE) {
            return Ok(());
        }
        if !matches!(status.as_u16(), 409 | 429 | 500..=599) {
            bail!("Vercel cleanup rejected");
        }
        tokio::time::sleep(Duration::from_millis(250 * (attempt + 1))).await;
    }
    bail!("Vercel cleanup retries exhausted")
}

/// True when the Vercel Sandbox API accepts the configured credentials.
pub async fn reachable(client: &Client, config: &Config) -> bool {
    let Ok(creds) = resolve_credentials(config) else {
        return false;
    };
    authed(
        client.get(creds.endpoint(&["v2", "sandboxes", "sessions"])),
        &creds,
    )
    .query(&[("project", creds.project_id.as_str()), ("limit", "1")])
    .timeout(Duration::from_secs(3))
    .send()
    .await
    .is_ok_and(|response| response.status().is_success())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::NetworkAllowlist;

    #[tokio::test]
    async fn kill_targets_the_command_under_the_configured_api_prefix() {
        let server = wiremock::MockServer::start().await;
        let creds = Credentials {
            api: Url::parse(&format!("{}/proxy/", server.uri())).unwrap(),
            token: "test-only",
            team_id: "team_test".into(),
            project_id: "prj_test".into(),
        };
        kill_command(&Client::new(), &creds, "sbx_1", "cmd_2").await;
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, reqwest::Method::POST);
        assert_eq!(
            requests[0].url.path(),
            "/proxy/v2/sandboxes/sessions/sbx_1/cmd/cmd_2/kill"
        );
        assert_eq!(requests[0].url.query(), Some("teamId=team_test"));
        assert_eq!(
            requests[0].body_json::<Value>().unwrap(),
            json!({"signal": 9})
        );
    }

    #[test]
    fn vercel_rechecks_the_endpoint_for_programmatic_configs() {
        let mut config = Config::from_values(Default::default()).unwrap();
        config.vercel_token = Some("test-only".into());
        config.vercel_team_id = Some("team_test".into());
        config.vercel_project_id = Some("prj_test".into());
        assert!(ready(&config).is_ok());
        for endpoint in [
            "http://api.vercel.com",
            "http://127.0.0.1.example.org",
            "https://user@example.org",
            "https://example.org?query",
            "https://example.org#fragment",
        ] {
            config.vercel_api_url = endpoint.into();
            assert!(ready(&config).is_err(), "{endpoint}");
        }
    }

    #[test]
    fn network_policy_maps_open_none_domains_and_cidrs() {
        assert!(network_policy(&NetworkPolicy::Mode(NetworkMode::Open))
            .unwrap()
            .is_none());
        assert_eq!(
            network_policy(&NetworkPolicy::Mode(NetworkMode::None))
                .unwrap()
                .unwrap(),
            json!({"mode": "deny-all"})
        );
        let mixed = network_policy(&NetworkPolicy::Allow(NetworkAllowlist {
            allow: vec![
                "preset:npm".into(),
                "1.1.1.1".into(),
                "1.0.0.0/24".into(),
                "2606:4700:4700::1111".into(),
            ],
        }))
        .unwrap()
        .unwrap();
        assert_eq!(
            mixed["allow"],
            json!(["registry.npmjs.org", "registry.yarnpkg.com"])
        );
        assert_eq!(
            mixed["subnets"]["allow"],
            json!(["1.1.1.1/32", "1.0.0.0/24", "2606:4700:4700::1111/128"])
        );
    }

    #[test]
    fn decodes_oidc_jwt_team_and_project_claims() {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"owner_id":"team_abc","project_id":"prj_xyz"}"#);
        let jwt = format!("eyJhbGciOiJSUzI1NiJ9.{payload}.sig");
        let (team, project) = decode_oidc_claims(&jwt).unwrap();
        assert_eq!(team.as_deref(), Some("team_abc"));
        assert_eq!(project.as_deref(), Some("prj_xyz"));
        assert!(decode_oidc_claims("opaque-token").is_none());
    }
}
