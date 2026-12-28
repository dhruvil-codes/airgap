use std::{
    collections::BTreeMap,
    net::SocketAddr,
    process::{Command, Stdio},
    time::Duration,
};

use airgap::{
    config::Config,
    serve::{serve_with_listener, ServeOptions},
    tools::Airgap,
};
use reqwest::{header, Client, StatusCode};
use serde_json::{json, Value};
use tokio::{net::TcpListener, sync::oneshot};
use wiremock::{
    matchers::{header as wiremock_header, method, path},
    Mock, MockServer, ResponseTemplate,
};

struct TestHttpServer {
    addr: SocketAddr,
    client: Client,
    shutdown: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<()>,
}

impl TestHttpServer {
    async fn start(config: Config, options: ServeOptions) -> Self {
        // Keep test tool calls out of the developer's real ~/.airgap/audit.jsonl.
        std::env::set_var("AIRGAP_AUDIT_LOG", "0");
        let server = Airgap::with_tenant_isolation(config, options.max_slots_per_tenant).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let _ = serve_with_listener(listener, server, options, async move {
                let _ = rx.await;
            })
            .await;
        });
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .no_proxy()
            .build()
            .unwrap();
        Self {
            addr,
            client,
            shutdown: Some(tx),
            handle,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    async fn initialize(
        &self,
        bearer: Option<&str>,
        extra_headers: &[(&str, &str)],
    ) -> (String, Value) {
        self.initialize_with_capabilities(bearer, extra_headers, "2025-03-26", json!({}))
            .await
    }

    async fn initialize_with_capabilities(
        &self,
        bearer: Option<&str>,
        extra_headers: &[(&str, &str)],
        protocol_version: &str,
        capabilities: Value,
    ) -> (String, Value) {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": protocol_version,
                "capabilities": capabilities,
                "clientInfo": {"name": "airgap-http-test", "version": "1.0"}
            }
        });
        let mut req = self
            .client
            .post(self.url("/mcp"))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .json(&body);
        if let Some(tok) = bearer {
            req = req.bearer_auth(tok);
        }
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let session_id = resp
            .headers()
            .get("mcp-session-id")
            .expect("initialize must return mcp-session-id")
            .to_str()
            .unwrap()
            .to_owned();
        let payload = parse_mcp_response(resp).await;

        let mut init_notif = self
            .client
            .post(self.url("/mcp"))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("mcp-session-id", &session_id)
            .json(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }));
        if let Some(tok) = bearer {
            init_notif = init_notif.bearer_auth(tok);
        }
        for (k, v) in extra_headers {
            init_notif = init_notif.header(*k, *v);
        }
        let notif_resp = init_notif.send().await.unwrap();
        assert_eq!(notif_resp.status(), StatusCode::ACCEPTED);
        (session_id, payload)
    }

    async fn rpc(
        &self,
        session_id: &str,
        bearer: Option<&str>,
        extra_headers: &[(&str, &str)],
        id: u64,
        method: &str,
        params: Value,
    ) -> Value {
        let mut req = self
            .client
            .post(self.url("/mcp"))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("mcp-session-id", session_id)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params
            }));
        if let Some(tok) = bearer {
            req = req.bearer_auth(tok);
        }
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        parse_mcp_response(resp).await
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), self.handle).await;
    }
}

async fn parse_mcp_response(resp: reqwest::Response) -> Value {
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let text = resp.text().await.unwrap();
    if content_type.contains("application/json") {
        return serde_json::from_str(&text).expect("valid JSON-RPC response");
    }
    // Extract last JSON-RPC `data:` frame from SSE stream.
    let mut last_json = None;
    for line in text.lines() {
        if let Some(data) = line.strip_prefix("data:") {
            let trimmed = data.trim();
            if trimmed.starts_with('{') {
                last_json = Some(serde_json::from_str::<Value>(trimmed).unwrap());
            }
        }
    }
    last_json.unwrap_or_else(|| panic!("expected JSON-RPC frame in SSE body: {text:?}"))
}

fn test_config() -> Config {
    Config::from_values(BTreeMap::from([(
        "AIRGAP_SANDBOX_BACKEND".into(),
        "agentbox".into(),
    )]))
    .unwrap()
}

fn maas_clean_body() -> Value {
    json!({
        "choices": [{
            "finish_reason": "stop",
            "message": {
                "content": "{\"is_safe\":true,\"threat_level\":\"clean\",\"findings\":[]}"
            }
        }]
    })
}

#[test]
fn serve_cli_option_parsing_and_fail_closed_security() {
    // Non-loopback without auth key must fail closed.
    let env = BTreeMap::new();
    let err = ServeOptions::parse_args(
        &[
            "--host".into(),
            "0.0.0.0".into(),
            "--port".into(),
            "8080".into(),
        ],
        &env,
    )
    .err()
    .expect("non-loopback without auth must fail");
    assert!(err.to_string().contains("refusing to bind"));

    // Explicit --allow-unauthenticated opts in.
    let opts = ServeOptions::parse_args(
        &[
            "--host".into(),
            "0.0.0.0".into(),
            "--allow-unauthenticated".into(),
        ],
        &env,
    )
    .unwrap()
    .unwrap();
    assert!(opts.allow_unauthenticated);

    // `--auth-key ENV_VAR` resolves from env when that variable is set.
    let mut env = BTreeMap::new();
    env.insert("MY_SECRET_VAR".into(), "super-secret-token".into());
    env.insert("FLY_APP_NAME".into(), "airgap-mcp".into());
    env.insert(
        "RAILWAY_PUBLIC_DOMAIN".into(),
        "airgap.up.railway.app".into(),
    );
    let opts = ServeOptions::parse_args(
        &[
            "--host".into(),
            "0.0.0.0".into(),
            "--auth-key".into(),
            "MY_SECRET_VAR".into(),
        ],
        &env,
    )
    .unwrap()
    .unwrap();
    assert_eq!(opts.auth_keys, vec!["super-secret-token"]);
    let hosts = opts.allowed_hosts.unwrap();
    assert!(hosts.iter().any(|h| h == "airgap-mcp.fly.dev"));
    assert!(hosts.iter().any(|h| h == "airgap.up.railway.app"));

    // Multi-key env support via AIRGAP_AUTH_KEYS.
    let mut env = BTreeMap::new();
    env.insert("AIRGAP_AUTH_KEYS".into(), "tok-a, tok-b , tok-c".into());
    let opts = ServeOptions::parse_args(&["--host".into(), "0.0.0.0".into()], &env)
        .unwrap()
        .unwrap();
    assert_eq!(opts.auth_keys, vec!["tok-a", "tok-b", "tok-c"]);

    // `--allowed-hosts *` disables Host validation.
    let opts = ServeOptions::parse_args(&["--allowed-hosts".into(), "*".into()], &env)
        .unwrap()
        .unwrap();
    assert!(opts.allowed_hosts.is_none());

    // `--auth-key-env` fails if env var is unset.
    assert!(ServeOptions::parse_args(
        &["--auth-key-env".into(), "UNSET_VAR".into()],
        &BTreeMap::new()
    )
    .is_err());

    // Invalid slot count fails.
    assert!(ServeOptions::parse_args(
        &["--max-slots-per-tenant".into(), "0".into()],
        &BTreeMap::new()
    )
    .is_err());

    // `airgap serve --help` prints help and exits 0.
    let output = Command::new(env!("CARGO_BIN_EXE_airgap"))
        .args(["serve", "--help"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("airgap serve"));
    assert!(stdout.contains("--require-byok"));
}

#[tokio::test]
async fn mandatory_byok_refuses_server_owned_compute() {
    for backend in ["apple", "ssh"] {
        let cfg = Config::from_values(BTreeMap::from([
            ("AIRGAP_SANDBOX_BACKEND".into(), backend.into()),
            ("AIRGAP_SSH_HOST".into(), "example.invalid".into()),
        ]))
        .unwrap();
        let server = Airgap::with_tenant_isolation(cfg, 1).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let opts = ServeOptions {
            require_byok: true,
            ..ServeOptions::default()
        };
        let err = serve_with_listener(listener, server, opts, async {})
            .await
            .unwrap_err();
        assert!(err.to_string().contains("--require-byok"), "{err}");
    }
}

#[tokio::test]
async fn streamable_http_health_auth_and_mcp_roundtrip() {
    let options = ServeOptions {
        auth_keys: vec!["secret-token-1".into()],
        ..ServeOptions::default()
    };
    let srv = TestHttpServer::start(test_config(), options).await;

    // Health endpoint is public (no auth header required).
    let health = srv.client.get(srv.url("/healthz")).send().await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let health_json: Value = health.json().await.unwrap();
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["service"], "airgap");

    // Missing or wrong bearer token -> 401 Unauthorized.
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"}
        }
    });
    let unauth = srv
        .client
        .post(srv.url("/mcp"))
        .header(header::ACCEPT, "application/json, text/event-stream")
        .json(&init_body)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert!(unauth
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("Bearer"));

    let bad_auth = srv
        .client
        .post(srv.url("/mcp"))
        .bearer_auth("wrong-token")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .json(&init_body)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_auth.status(), StatusCode::UNAUTHORIZED);

    // Valid token -> full initialize, tools/list, and tools/call over Streamable HTTP.
    let (session_id, init_resp) = srv.initialize(Some("secret-token-1"), &[]).await;
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "airgap");

    let list_resp = srv
        .rpc(
            &session_id,
            Some("secret-token-1"),
            &[],
            2,
            "tools/list",
            json!({}),
        )
        .await;
    assert_eq!(list_resp["result"]["tools"].as_array().unwrap().len(), 12);

    let call_resp = srv
        .rpc(
            &session_id,
            Some("secret-token-1"),
            &[],
            3,
            "tools/call",
            json!({
                "name": "airgap_redact_secrets",
                "arguments": {"raw_text": "API_KEY=example-secret"}
            }),
        )
        .await;
    assert_eq!(
        call_resp["result"]["structuredContent"]["sanitized_text"],
        "API_KEY=[REDACTED]"
    );

    // Clean session termination via DELETE /mcp.
    let del = srv
        .client
        .delete(srv.url("/mcp"))
        .bearer_auth("secret-token-1")
        .header("mcp-session-id", &session_id)
        .send()
        .await
        .unwrap();
    assert!(del.status().is_success());

    srv.stop().await;
}

#[tokio::test]
async fn cors_and_origin_protection_enforced() {
    // 1. Default (empty allowlist): reject any Origin header, allow non-browser requests.
    let default_srv = TestHttpServer::start(
        test_config(),
        ServeOptions {
            auth_keys: vec!["tok".into()],
            ..ServeOptions::default()
        },
    )
    .await;

    let blocked = default_srv
        .client
        .post(default_srv.url("/mcp"))
        .bearer_auth("tok")
        .header(header::ORIGIN, "https://evil.example")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    default_srv.stop().await;

    // 2. Explicit allowlist: allow matching origins and preflight, block others.
    let cors_srv = TestHttpServer::start(
        test_config(),
        ServeOptions {
            auth_keys: vec!["tok".into()],
            allowed_origins: vec![
                "https://app.example.com".into(),
                "http://localhost:*".into(),
            ],
            ..ServeOptions::default()
        },
    )
    .await;

    let preflight_ok = cors_srv
        .client
        .request(reqwest::Method::OPTIONS, cors_srv.url("/mcp"))
        .header(header::ORIGIN, "https://app.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight_ok.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        preflight_ok
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "https://app.example.com"
    );
    assert!(preflight_ok
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("X-GMI-AgentBox-Key"));

    let preflight_denied = cors_srv
        .client
        .request(reqwest::Method::OPTIONS, cors_srv.url("/mcp"))
        .header(header::ORIGIN, "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight_denied.status(), StatusCode::FORBIDDEN);

    let (_sid, _init) = cors_srv
        .initialize(Some("tok"), &[("origin", "http://localhost:5173")])
        .await;

    cors_srv.stop().await;
}

#[tokio::test]
async fn remote_tenants_cannot_read_local_snapshot_sources() {
    let options = ServeOptions {
        auth_keys: vec!["tenant-token".into()],
        ..ServeOptions::default()
    };
    let srv = TestHttpServer::start(test_config(), options).await;
    let (sid, _) = srv.initialize(Some("tenant-token"), &[]).await;
    for (id, name, arguments) in [
        (
            2,
            "airgap_sandbox_run",
            json!({"command": "true", "dir": "."}),
        ),
        (
            3,
            "airgap_sandbox_run",
            json!({"command": "true", "git_ref": "HEAD"}),
        ),
        (
            4,
            "airgap_verify_patch",
            json!({"diff": "diff --git a/x b/x", "test_command": "true", "dir": "."}),
        ),
        (
            5,
            "airgap_verify_patch",
            json!({"diff": "diff --git a/x b/x", "test_command": "true", "git_ref": "HEAD"}),
        ),
    ] {
        let response = srv
            .rpc(
                &sid,
                Some("tenant-token"),
                &[],
                id,
                "tools/call",
                json!({"name": name, "arguments": arguments}),
            )
            .await;
        assert_eq!(response["result"]["isError"], true);
        assert!(response["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("only to local stdio callers"));
    }
    srv.stop().await;
}

#[tokio::test]
async fn multi_tenant_runtime_config_byok_and_slot_isolation() {
    let mock_gmi = MockServer::start().await;

    // Tenant A's BYOK key hits a slow endpoint so Tenant A holds its single concurrency slot.
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .and(wiremock_header("authorization", "Bearer byok-key-tenant-a"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(600))
                .set_body_json(maas_clean_body()),
        )
        .mount(&mock_gmi)
        .await;

    // Tenant B's BYOK key responds immediately.
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .and(wiremock_header("authorization", "Bearer byok-key-tenant-b"))
        .respond_with(ResponseTemplate::new(200).set_body_json(maas_clean_body()))
        .mount(&mock_gmi)
        .await;

    let mut cfg = test_config();
    cfg.maas_base_url = mock_gmi.uri();
    cfg.agentbox_base_url = mock_gmi.uri();
    // Server has managed keys, but require_byok=true must prevent falling back to them.
    cfg.maas_key = Some("server-managed-key-must-not-be-used".into());
    cfg.agentbox_key = Some("server-managed-compute-key".into());

    let options = ServeOptions {
        auth_keys: vec!["tenant-a-bearer".into(), "tenant-b-bearer".into()],
        require_byok: true,
        allow_byok: true,
        max_slots_per_tenant: 1,
        ..ServeOptions::default()
    };
    let srv = TestHttpServer::start(cfg, options).await;

    let (sid_a, _) = srv.initialize(Some("tenant-a-bearer"), &[]).await;
    let (sid_b, _) = srv.initialize(Some("tenant-b-bearer"), &[]).await;

    // 1. Runtime config isolation: Tenant A changes model/timeout; Tenant B keeps defaults.
    let cfg_a = srv
        .rpc(
            &sid_a,
            Some("tenant-a-bearer"),
            &[],
            2,
            "tools/call",
            json!({
                "name": "airgap_configure",
                "arguments": {"model": "custom/tenant-a-model", "timeout_seconds": 42}
            }),
        )
        .await;
    assert_eq!(
        cfg_a["result"]["structuredContent"]["active_model"],
        "custom/tenant-a-model"
    );
    assert_eq!(cfg_a["result"]["structuredContent"]["timeout_seconds"], 42);

    let cfg_b = srv
        .rpc(
            &sid_b,
            Some("tenant-b-bearer"),
            &[],
            2,
            "tools/call",
            json!({"name": "airgap_configure", "arguments": {}}),
        )
        .await;
    assert_ne!(
        cfg_b["result"]["structuredContent"]["active_model"],
        "custom/tenant-a-model"
    );
    assert_eq!(cfg_b["result"]["structuredContent"]["timeout_seconds"], 120);

    // 2. Strict BYOK enforcement: without X-GMI-MaaS-Key / X-GMI-API-Key the server's own keys are
    //    never used; only the local heuristics run.
    let missing_byok = srv
        .rpc(
            &sid_b,
            Some("tenant-b-bearer"),
            &[],
            3,
            "tools/call",
            json!({
                "name": "airgap_scan_injection",
                "arguments": {"source_label": "issue", "text_content": "hello world"}
            }),
        )
        .await;
    assert_ne!(missing_byok["result"]["isError"], true);
    let local = &missing_byok["result"]["structuredContent"];
    assert_eq!(local["model_scanned"], false);
    assert_eq!(local["threat_level"], "unknown");
    assert!(missing_byok["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("GMI_MAAS_API_KEY is not set"));

    // 3. Per-tenant slot isolation: Tenant A occupies its 1 slot with a 600ms request.
    //    - A second concurrent request for Tenant A must fail immediately (slot saturated).
    //    - A concurrent request for Tenant B must succeed immediately (independent semaphore).
    let a_slow = srv.rpc(
        &sid_a,
        Some("tenant-a-bearer"),
        &[("x-gmi-maas-key", "byok-key-tenant-a")],
        10,
        "tools/call",
        json!({
            "name": "airgap_scan_injection",
            "arguments": {"source_label": "issue", "text_content": "slow tenant a"}
        }),
    );

    let concurrent_check = async {
        tokio::time::sleep(Duration::from_millis(120)).await;
        // Second concurrent call for Tenant A hits Tenant A's 1-slot limit.
        let a_second = srv
            .rpc(
                &sid_a,
                Some("tenant-a-bearer"),
                &[("x-gmi-maas-key", "byok-key-tenant-a")],
                11,
                "tools/call",
                json!({
                    "name": "airgap_scan_injection",
                    "arguments": {"source_label": "issue", "text_content": "overflow tenant a"}
                }),
            )
            .await;
        assert_eq!(a_second["result"]["isError"], true);
        assert!(a_second["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("already running"));

        // Meanwhile Tenant B succeeds immediately with its own BYOK key and its own semaphore!
        let b_call = srv
            .rpc(
                &sid_b,
                Some("tenant-b-bearer"),
                &[("x-gmi-maas-key", "byok-key-tenant-b")],
                12,
                "tools/call",
                json!({
                    "name": "airgap_scan_injection",
                    "arguments": {"source_label": "issue", "text_content": "fast tenant b"}
                }),
            )
            .await;
        assert_ne!(b_call["result"]["isError"], true);
        assert_eq!(
            b_call["result"]["structuredContent"]["threat_level"],
            "clean"
        );
    };

    let (a_first, ()) = tokio::join!(a_slow, concurrent_check);
    assert_ne!(a_first["result"]["isError"], true);
    assert_eq!(
        a_first["result"]["structuredContent"]["threat_level"],
        "clean"
    );

    srv.stop().await;
}

#[tokio::test]
async fn server_card_is_unauthenticated_and_lists_themed_icons() {
    let options = ServeOptions {
        auth_keys: vec!["secret-token".into()],
        ..ServeOptions::default()
    };
    let srv = TestHttpServer::start(test_config(), options).await;

    for endpoint in ["/mcp/server-card", "/.well-known/mcp/server-card.json"] {
        let resp = srv.client.get(srv.url(endpoint)).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "GET {endpoint}");
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap(),
            "application/mcp-server-card+json"
        );
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap()
                .to_str()
                .unwrap(),
            "*"
        );
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["name"], "dev.useairgap/airgap");
        assert_eq!(body["title"], "airgap");
        assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
        let icons = body["icons"].as_array().unwrap();
        assert!(icons
            .iter()
            .any(|i| i["theme"] == "dark" && i["mimeType"] == "image/svg+xml"));
        assert!(icons
            .iter()
            .any(|i| i["theme"] == "dark" && i["mimeType"] == "image/png"));
        assert!(icons
            .iter()
            .any(|i| i["theme"] == "light" && i["mimeType"] == "image/png"));
    }

    srv.stop().await;
}

#[tokio::test]
async fn http_resources_hide_local_audit_log_and_expose_prompts() {
    let options = ServeOptions {
        auth_keys: vec!["tenant-token".into()],
        ..ServeOptions::default()
    };
    let srv = TestHttpServer::start(test_config(), options).await;
    let (sid, init) = srv.initialize(Some("tenant-token"), &[]).await;
    assert!(init["result"]["capabilities"].get("resources").is_some());
    assert!(init["result"]["capabilities"].get("prompts").is_some());

    let listed = srv
        .rpc(
            &sid,
            Some("tenant-token"),
            &[],
            2,
            "resources/list",
            json!({}),
        )
        .await;
    let uris: Vec<&str> = listed["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["uri"].as_str().unwrap())
        .collect();
    assert_eq!(
        uris,
        vec!["airgap://status", "airgap://sandboxes", "airgap://policy"]
    );

    let audit_denied = srv
        .rpc(
            &sid,
            Some("tenant-token"),
            &[],
            3,
            "resources/read",
            json!({"uri": "airgap://audit/recent"}),
        )
        .await;
    assert_eq!(audit_denied["error"]["code"], -32602, "{audit_denied}");

    let policy = srv
        .rpc(
            &sid,
            Some("tenant-token"),
            &[],
            4,
            "resources/read",
            json!({"uri": "airgap://policy"}),
        )
        .await;
    let parsed: Value =
        serde_json::from_str(policy["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert!(
        parsed.get("sources").is_none(),
        "remote policy leaked sources: {parsed}"
    );

    let prompts = srv
        .rpc(
            &sid,
            Some("tenant-token"),
            &[],
            5,
            "prompts/list",
            json!({}),
        )
        .await;
    assert_eq!(prompts["result"]["prompts"].as_array().unwrap().len(), 4);

    srv.stop().await;
}

#[tokio::test]
async fn http_cloud_byok_headers_switch_backends_and_configure_all_providers() {
    let mut cfg = test_config();
    cfg.agentbox_key = Some("server-agentbox-key".into());
    cfg.e2b_key = Some("server-e2b-key".into());
    cfg.daytona_key = Some("server-daytona-key".into());
    cfg.runloop_key = Some("server-runloop-key".into());
    cfg.blaxel_key = Some("server-blaxel-key".into());
    cfg.blaxel_workspace = Some("server-ws".into());
    cfg.vercel_token = Some("server-vercel-token".into());
    cfg.vercel_team_id = Some("server-team".into());
    cfg.vercel_project_id = Some("server-project".into());
    cfg.instabox_key = Some("server-instabox-key".into());

    let options = ServeOptions {
        auth_keys: vec!["shared-token".into()],
        allow_byok: true,
        require_byok: false,
        ..ServeOptions::default()
    };
    let srv = TestHttpServer::start(cfg, options).await;

    type ByokCase<'a> = (&'a [(&'a str, &'a str)], &'a str, bool, &'a str);
    let cases: &[ByokCase<'_>] = &[
        (
            &[("X-Airgap-Backend", "e2b"), ("X-E2B-API-Key", "byok-e2b")],
            "e2b",
            true,
            "e2b",
        ),
        (
            // Single provider key without X-Airgap-Backend auto-infers Daytona.
            &[("X-Daytona-API-Key", "byok-daytona")],
            "daytona",
            true,
            "daytona",
        ),
        (
            &[
                ("X-Airgap-Backend", "runloop"),
                ("X-Runloop-API-Key", "byok-runloop"),
            ],
            "runloop",
            true,
            "runloop",
        ),
        (
            &[
                ("X-Airgap-Backend", "blaxel"),
                ("X-Blaxel-API-Key", "byok-blaxel"),
                ("X-Blaxel-Workspace", "tenant-ws"),
            ],
            "blaxel",
            true,
            "blaxel",
        ),
        (
            &[
                ("X-Airgap-Backend", "vercel"),
                ("X-Vercel-Token", "byok-vercel"),
                ("X-Vercel-Team-Id", "team_tenant"),
                ("X-Vercel-Project-Id", "prj_tenant"),
            ],
            "vercel",
            true,
            "vercel",
        ),
        (
            &[("X-InstaBox-API-Key", "byok-instabox")],
            "instabox",
            true,
            "instabox",
        ),
        (&[("X-Airgap-Backend", "instabox")], "instabox", false, ""),
        (
            // Switching backend without supplying that backend's BYOK key must NOT fall back
            // to the server's managed E2B key.
            &[("X-Airgap-Backend", "e2b")],
            "e2b",
            false,
            "",
        ),
    ];

    for (idx, (headers, expected_backend, expected_ready, expected_key)) in cases.iter().enumerate()
    {
        let (sid, _) = srv.initialize(Some("shared-token"), headers).await;
        let resp = srv
            .rpc(
                &sid,
                Some("shared-token"),
                headers,
                (idx + 2) as u64,
                "tools/call",
                json!({"name": "airgap_config_check", "arguments": {}}),
            )
            .await;
        let check: Value = serde_json::from_str(
            resp["result"]["content"][0]["text"]
                .as_str()
                .expect("config_check text"),
        )
        .unwrap();
        assert_eq!(check["active_backend"], *expected_backend, "{check}");
        assert_eq!(check["sandbox_ready"], *expected_ready, "{check}");
        // Server's managed AgentBox key must always be cleared when switching backends.
        assert_eq!(check["keys_present"]["agentbox"], false, "{check}");
        for key in ["e2b", "daytona", "runloop", "blaxel", "vercel", "instabox"] {
            assert_eq!(
                check["keys_present"][key],
                key == *expected_key,
                "case {idx} key {key}: {check}"
            );
        }
    }

    srv.stop().await;
}

#[tokio::test]
async fn server_without_a_backend_uses_the_one_the_caller_brings() {
    let cfg = Config::from_values(BTreeMap::new()).unwrap();
    let options = ServeOptions {
        auth_keys: vec!["tok".into()],
        require_byok: true,
        ..ServeOptions::default()
    };
    let srv = TestHttpServer::start(cfg, options).await;
    type Case<'a> = (&'a [(&'a str, &'a str)], &'a str);
    let cases: [Case<'_>; 5] = [
        (&[], "none"),
        (&[("X-GMI-MaaS-Key", "k")], "none"),
        (&[("X-GMI-API-Key", "k")], "agentbox"),
        (&[("X-E2B-API-Key", "k")], "e2b"),
        (&[("X-GMI-API-Key", "k"), ("X-E2B-API-Key", "k")], "e2b"),
    ];
    for (headers, backend) in cases {
        let (sid, _) = srv.initialize(Some("tok"), headers).await;
        let resp = srv
            .rpc(
                &sid,
                Some("tok"),
                headers,
                2,
                "tools/call",
                json!({"name": "airgap_config_check", "arguments": {}}),
            )
            .await;
        let check = &resp["result"]["structuredContent"];
        assert_eq!(check["active_backend"], backend, "{check}");
        assert_eq!(check["sandbox_ready"], backend != "none", "{check}");
    }
    srv.stop().await;
}

#[tokio::test]
async fn http_cloud_byok_header_validation_and_policy_enforcement() {
    let mut cfg = test_config();
    let policy = airgap::policy::Policy::parse(
        "allowed_backends = [\"agentbox\", \"e2b\"]",
        std::path::Path::new("policy.toml"),
    )
    .unwrap();
    cfg.apply_policy(policy, None).unwrap();

    let options = ServeOptions {
        auth_keys: vec!["tok".into()],
        allow_byok: true,
        allowed_origins: vec!["https://app.example".into()],
        ..ServeOptions::default()
    };
    let srv = TestHttpServer::start(cfg, options).await;

    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1.0"}
        }
    });

    // Keyless local backend rejected with 400.
    let resp = srv
        .client
        .post(srv.url("/mcp"))
        .bearer_auth("tok")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("X-Airgap-Backend", "docker")
        .json(&init_body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Unknown backend rejected with 400.
    let resp = srv
        .client
        .post(srv.url("/mcp"))
        .bearer_auth("tok")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("X-Airgap-Backend", "notabackend")
        .json(&init_body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Multiple provider compute keys without X-Airgap-Backend rejected with 400.
    let resp = srv
        .client
        .post(srv.url("/mcp"))
        .bearer_auth("tok")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("X-E2B-API-Key", "k1")
        .header("X-Daytona-API-Key", "k2")
        .json(&init_body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Policy-disallowed backend rejected with 403 (both explicit and inferred).
    for headers in [
        vec![("X-Airgap-Backend", "daytona"), ("X-Daytona-API-Key", "k")],
        vec![("X-Daytona-API-Key", "k")],
    ] {
        let mut req = srv
            .client
            .post(srv.url("/mcp"))
            .bearer_auth("tok")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .json(&init_body);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    // Policy-allowed backend succeeds.
    let (_sid, _) = srv
        .initialize(
            Some("tok"),
            &[("X-Airgap-Backend", "e2b"), ("X-E2B-API-Key", "k")],
        )
        .await;

    // CORS preflight advertises all cloud BYOK headers.
    let preflight = srv
        .client
        .request(reqwest::Method::OPTIONS, srv.url("/mcp"))
        .header(header::ORIGIN, "https://app.example")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
    let allow_headers = preflight
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
        .unwrap()
        .to_str()
        .unwrap();
    for expected in [
        "Mcp-Method",
        "Mcp-Name",
        "X-Airgap-Backend",
        "X-E2B-API-Key",
        "X-Daytona-API-Key",
        "X-Runloop-API-Key",
        "X-Blaxel-API-Key",
        "X-Blaxel-Workspace",
        "X-Vercel-Token",
        "X-Vercel-Team-Id",
        "X-Vercel-Project-Id",
        "X-InstaBox-API-Key",
    ] {
        assert!(
            allow_headers.contains(expected),
            "CORS missing {expected}: {allow_headers}"
        );
    }

    srv.stop().await;
}

#[tokio::test]
async fn http_tasks_lifecycle_tenant_isolation_and_cooperative_cancellation() {
    let mock_agentbox = MockServer::start().await;

    // Shared warm template list + creation for the mock AgentBox backend.
    Mock::given(method("GET"))
        .and(path("/deployments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&mock_agentbox)
        .await;
    Mock::given(method("POST"))
        .and(path("/deployments"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"slug": "test-agent", "template_build_status": "ready"})),
        )
        .mount(&mock_agentbox)
        .await;

    // First sandbox completes cleanly; second sandbox stays running until cancelled.
    let task_counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter_clone = task_counter.clone();
    Mock::given(method("POST"))
        .and(path("/deployments/test-agent/tasks"))
        .respond_with(move |_req: &wiremock::Request| {
            let n = counter_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let id = if n == 0 { "box-fast" } else { "box-slow" };
            ResponseTemplate::new(200).set_body_json(json!({"task_id": id}))
        })
        .mount(&mock_agentbox)
        .await;

    for id in ["box-fast", "box-slow"] {
        Mock::given(method("GET"))
            .and(path(format!("/tasks/{id}")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"task_status": "running"})),
            )
            .mount(&mock_agentbox)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/tasks/{id}/files")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .mount(&mock_agentbox)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/tasks/{id}/executions")))
            .respond_with(|req: &wiremock::Request| {
                let body: Value = req.body_json().unwrap();
                let exec_id = if body["command"]
                    .as_str()
                    .unwrap_or("")
                    .starts_with("mkdir -p")
                {
                    "setup"
                } else {
                    "run"
                };
                ResponseTemplate::new(202)
                    .set_body_json(json!({"execution_id": exec_id, "status": "running"}))
            })
            .mount(&mock_agentbox)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/tasks/{id}/executions/setup")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"status": "completed", "exit_code": 0})),
            )
            .mount(&mock_agentbox)
            .await;
    }

    Mock::given(method("GET"))
        .and(path("/tasks/box-fast/executions/run"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(80))
                .set_body_json(json!({
                    "status": "completed",
                    "exit_code": 0,
                    "stdout": "task-ok\n",
                    "stderr": ""
                })),
        )
        .mount(&mock_agentbox)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/tasks/box-fast"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&mock_agentbox)
        .await;

    Mock::given(method("GET"))
        .and(path("/tasks/box-slow/executions/run"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "running"})))
        .mount(&mock_agentbox)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/tasks/box-slow"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&mock_agentbox)
        .await;

    let mut cfg = test_config();
    cfg.agentbox_base_url = mock_agentbox.uri();
    cfg.agentbox_key = Some("test-compute-key".into());

    let options = ServeOptions {
        auth_keys: vec!["tenant-a".into(), "tenant-b".into()],
        ..ServeOptions::default()
    };
    let srv = TestHttpServer::start(cfg, options).await;

    let task_caps = json!({
        "extensions": {
            "io.modelcontextprotocol/tasks": {}
        }
    });
    let (sid_a, init_a) = srv
        .initialize_with_capabilities(Some("tenant-a"), &[], "2026-07-28", task_caps.clone())
        .await;
    let (sid_b, _) = srv
        .initialize_with_capabilities(Some("tenant-b"), &[], "2026-07-28", task_caps)
        .await;
    assert_eq!(
        init_a["result"]["capabilities"]["extensions"]["io.modelcontextprotocol/tasks"],
        json!({})
    );

    // 1. Successful async airgap_sandbox_run task over HTTP.
    let created = srv
        .rpc(
            &sid_a,
            Some("tenant-a"),
            &[],
            2,
            "tools/call",
            json!({
                "name": "airgap_sandbox_run",
                "arguments": {
                    "command": "echo task-ok",
                    "image": "docker.io/library/rust:1-bookworm",
                    "files": {"hello.txt": "hi"}
                }
            }),
        )
        .await;
    assert_eq!(created["result"]["resultType"], "task", "{created}");
    let fast_id = created["result"]["taskId"].as_str().unwrap().to_owned();

    let mut completed = Value::Null;
    for poll in 0..80u64 {
        let got = srv
            .rpc(
                &sid_a,
                Some("tenant-a"),
                &[],
                10 + poll,
                "tasks/get",
                json!({"taskId": &fast_id}),
            )
            .await;
        if got["result"]["status"] != "working" {
            completed = got;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(completed["result"]["status"], "completed", "{completed}");
    assert_eq!(
        completed["result"]["result"]["isError"], false,
        "{completed}"
    );
    assert_eq!(
        completed["result"]["result"]["structuredContent"]["stdout"],
        "task-ok\n"
    );

    // 2. Slow task: verify multi-tenant isolation + cooperative cancellation + VM cleanup.
    let slow = srv
        .rpc(
            &sid_a,
            Some("tenant-a"),
            &[],
            100,
            "tools/call",
            json!({
                "name": "airgap_sandbox_run",
                "arguments": {
                    "command": "sleep 60",
                    "image": "docker.io/library/rust:1-bookworm",
                    "files": {"hello.txt": "hi"}
                }
            }),
        )
        .await;
    assert_eq!(slow["result"]["resultType"], "task", "{slow}");
    let slow_id = slow["result"]["taskId"].as_str().unwrap().to_owned();

    // Wait until the background task advances to running the command inside box-slow.
    for poll in 0..60u64 {
        let got = srv
            .rpc(
                &sid_a,
                Some("tenant-a"),
                &[],
                110 + poll,
                "tasks/get",
                json!({"taskId": &slow_id}),
            )
            .await;
        assert_eq!(got["result"]["status"], "working", "{got}");
        if got["result"]["statusMessage"]
            .as_str()
            .is_some_and(|m| m.contains("Running command"))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Tenant B must NOT be able to inspect, update, or cancel Tenant A's task.
    let b_get = srv
        .rpc(
            &sid_b,
            Some("tenant-b"),
            &[],
            200,
            "tasks/get",
            json!({"taskId": &slow_id}),
        )
        .await;
    assert_eq!(b_get["error"]["code"], -32602, "{b_get}");

    let b_cancel = srv
        .rpc(
            &sid_b,
            Some("tenant-b"),
            &[],
            201,
            "tasks/cancel",
            json!({"taskId": &slow_id}),
        )
        .await;
    assert_eq!(b_cancel["error"]["code"], -32602, "{b_cancel}");

    // Tenant A cancels its own task and sees it settle as "cancelled" cleanly.
    let a_cancel = srv
        .rpc(
            &sid_a,
            Some("tenant-a"),
            &[],
            202,
            "tasks/cancel",
            json!({"taskId": &slow_id}),
        )
        .await;
    assert!(a_cancel.get("error").is_none(), "{a_cancel}");

    let mut cancelled = Value::Null;
    for poll in 0..80u64 {
        let got = srv
            .rpc(
                &sid_a,
                Some("tenant-a"),
                &[],
                210 + poll,
                "tasks/get",
                json!({"taskId": &slow_id}),
            )
            .await;
        if got["result"]["status"] != "working" {
            cancelled = got;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(cancelled["result"]["status"], "cancelled", "{cancelled}");

    srv.stop().await;
    // Dropping mock_agentbox verifies DELETE /tasks/box-fast and DELETE /tasks/box-slow ran.
}

#[tokio::test]
async fn http_require_byok_clears_all_managed_cloud_keys() {
    let mut cfg = Config::from_values(BTreeMap::from([(
        "AIRGAP_SANDBOX_BACKEND".into(),
        "e2b".into(),
    )]))
    .unwrap();
    cfg.agentbox_key = Some("managed-ab".into());
    cfg.e2b_key = Some("managed-e2b".into());
    cfg.daytona_key = Some("managed-daytona".into());
    cfg.runloop_key = Some("managed-runloop".into());
    cfg.blaxel_key = Some("managed-blaxel".into());
    cfg.vercel_token = Some("managed-vercel".into());
    cfg.instabox_key = Some("managed-instabox".into());
    cfg.maas_key = Some("managed-maas".into());
    cfg.github_token = Some("managed-gh".into());

    let options = ServeOptions {
        auth_keys: vec!["tok".into()],
        allow_byok: true,
        require_byok: true,
        ..ServeOptions::default()
    };
    let srv = TestHttpServer::start(cfg, options).await;

    // Without BYOK headers, every managed server credential is cleared.
    let (sid, _) = srv.initialize(Some("tok"), &[]).await;
    let resp = srv
        .rpc(
            &sid,
            Some("tok"),
            &[],
            2,
            "tools/call",
            json!({"name": "airgap_config_check", "arguments": {}}),
        )
        .await;
    let check: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(check["active_backend"], "e2b");
    assert_eq!(check["sandbox_ready"], false);
    for key in [
        "agentbox", "maas", "e2b", "daytona", "runloop", "blaxel", "vercel", "instabox", "github",
    ] {
        assert_eq!(check["keys_present"][key], false, "leaked {key}: {check}");
    }

    // Supplying caller E2B key makes only E2B ready.
    let headers = [("X-E2B-API-Key", "caller-e2b")];
    let (sid2, _) = srv.initialize(Some("tok"), &headers).await;
    let resp2 = srv
        .rpc(
            &sid2,
            Some("tok"),
            &headers,
            3,
            "tools/call",
            json!({"name": "airgap_config_check", "arguments": {}}),
        )
        .await;
    let check2: Value =
        serde_json::from_str(resp2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(check2["active_backend"], "e2b");
    assert_eq!(check2["sandbox_ready"], true);
    assert_eq!(check2["keys_present"]["e2b"], true);
    assert_eq!(check2["keys_present"]["daytona"], false);

    srv.stop().await;
}

#[tokio::test]
async fn http_cloud_byok_executes_against_mock_runloop_with_caller_key() {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/devboxes"))
        .and(wiremock_header(
            "authorization",
            "Bearer caller-runloop-secret",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "dbx-byok",
            "status": "running",
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/devboxes/dbx-byok"))
        .and(wiremock_header(
            "authorization",
            "Bearer caller-runloop-secret",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "dbx-byok",
            "status": "running",
        })))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/devboxes/dbx-byok/upload_file"))
        .and(wiremock_header(
            "authorization",
            "Bearer caller-runloop-secret",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/devboxes/dbx-byok/execute_async"))
        .and(wiremock_header(
            "authorization",
            "Bearer caller-runloop-secret",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "devbox_id": "dbx-byok",
            "execution_id": "exec-byok",
            "status": "completed",
            "stdout": "runloop-byok-ok\n",
            "stderr": "",
            "exit_status": 0,
        })))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/devboxes/dbx-byok/shutdown"))
        .and(wiremock_header(
            "authorization",
            "Bearer caller-runloop-secret",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "dbx-byok",
            "status": "shutdown",
        })))
        .mount(&mock)
        .await;

    // Server defaults to agentbox and has NO Runloop key configured.
    let mut cfg = test_config();
    cfg.runloop_api_url = mock.uri();
    cfg.runloop_key = None;

    let options = ServeOptions {
        auth_keys: vec!["tok".into()],
        allow_byok: true,
        ..ServeOptions::default()
    };
    let srv = TestHttpServer::start(cfg, options).await;

    let headers = [
        ("X-Airgap-Backend", "runloop"),
        ("X-Runloop-API-Key", "caller-runloop-secret"),
    ];
    let (sid, _) = srv.initialize(Some("tok"), &headers).await;
    let resp = srv
        .rpc(
            &sid,
            Some("tok"),
            &headers,
            2,
            "tools/call",
            json!({
                "name": "airgap_sandbox_run",
                "arguments": {
                    "command": "echo hi",
                    "files": {"main.py": "print('hi')\n"}
                }
            }),
        )
        .await;
    assert_eq!(resp["result"]["isError"], json!(false), "{resp}");
    let structured = &resp["result"]["structuredContent"];
    assert_eq!(structured["passed"], true, "{structured}");
    assert_eq!(structured["exit_code"], 0, "{structured}");
    assert!(
        structured["stdout"]
            .as_str()
            .unwrap_or_default()
            .contains("runloop-byok-ok"),
        "{structured}"
    );

    srv.stop().await;
}
