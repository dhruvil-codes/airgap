use std::{
    collections::BTreeMap,
    io::Read,
    sync::{Arc, Mutex},
};

use airgap::{
    backend::{docker, e2b},
    config::{Backend, Config},
    gmi::{
        agentbox::{AgentBox, Files},
        http_client,
    },
    network::{NetworkAllowlist, NetworkMode, NetworkPolicy},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, Request, ResponseTemplate,
};

fn e2b_config(server: &MockServer) -> Config {
    let mut config = Config::from_values(BTreeMap::from([(
        "AIRGAP_SANDBOX_BACKEND".into(),
        "e2b".into(),
    )]))
    .unwrap();
    // Loopback HTTP is injected only by test code, never accepted by env discovery.
    config.e2b_api_url = server.uri();
    config.e2b_sandbox_url = server.uri();
    config.e2b_key = Some("e2b-test-key".into());
    config
}

fn agentbox(config: Config) -> AgentBox {
    AgentBox::new(http_client().unwrap(), Arc::new(config))
}

fn end_stream(payload: Value) -> Vec<u8> {
    let mut framed = e2b::frame(&payload);
    framed[0] = 2;
    framed
}

fn command_of(request: &Request) -> String {
    let body: Value = serde_json::from_slice(&request.body[5..]).unwrap();
    body["process"]["args"][1].as_str().unwrap().to_owned()
}

const COMMAND_ARCHIVE: &str = "/tmp/airgap-cmd.tar.gz";
const RUN_COMMAND_SCRIPT: &str = "tar -xzf /tmp/airgap-cmd.tar.gz -C /tmp && sh /tmp/airgap-cmd.sh";

/// The single script inside a multipart upload of a gzip tar archive.
fn archived_script(request: &Request) -> String {
    let body = &request.body;
    let start = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let end = body.windows(4).rposition(|w| w == b"\r\n--").unwrap();
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&body[start..end]));
    let mut entry = archive.entries().unwrap().next().unwrap().unwrap();
    let mut script = String::new();
    entry.read_to_string(&mut script).unwrap();
    script
}

fn query_path(request: &Request) -> String {
    request
        .url
        .query_pairs()
        .find(|(key, _)| key == "path")
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

/// envd replies for each process: `fail-run` exits 3, `stream-error` ends with an RPC error.
/// User commands run as `RUN_COMMAND_SCRIPT`, so they are matched in `script`, the most
/// recently uploaded command script.
fn process_reply(request: &Request, script: &str) -> ResponseTemplate {
    let mut command = command_of(request);
    if command == RUN_COMMAND_SCRIPT {
        command = script.to_owned();
    }
    let mut body = e2b::frame(&json!({"event": {"start": {"pid": 7}}}));
    let tail = if command.contains("stream-error") {
        end_stream(json!({"error": {"code": "internal", "message": "remote text"}}))
    } else {
        if !command.contains("tar -xzf") {
            body.extend(e2b::frame(
                &json!({"event": {"data": {"stdout": STANDARD.encode("hello\n")}}}),
            ));
            body.extend(e2b::frame(
                &json!({"event": {"data": {"stderr": STANDARD.encode("warn")}}}),
            ));
        }
        let end = if command.contains("fail-run") {
            json!({"exitCode": 3, "exited": true, "status": "exit status 3"})
        } else {
            json!({"exited": true, "status": "exit status 0"})
        };
        body.extend(e2b::frame(&json!({"event": {"end": end}})));
        end_stream(json!({}))
    };
    body.extend(tail);
    ResponseTemplate::new(200).set_body_raw(body, "application/connect+json")
}

async fn provider(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/v2/sandboxes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(
            json!({"sandboxID": "e2b-box", "envdAccessToken": "envd-token", "templateID": "base", "clientID": "x", "envdVersion": "0.2"}),
        ))
        .mount(server)
        .await;
    let script = Arc::new(Mutex::new(String::new()));
    let recorded = script.clone();
    Mock::given(method("POST"))
        .and(path("/files"))
        .respond_with(move |request: &Request| {
            if query_path(request) == COMMAND_ARCHIVE {
                *recorded.lock().unwrap() = archived_script(request);
            }
            ResponseTemplate::new(200).set_body_json(json!([]))
        })
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/process.Process/Start"))
        .respond_with(move |request: &Request| process_reply(request, &script.lock().unwrap()))
        .mount(server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/sandboxes/e2b-box"))
        .respond_with(ResponseTemplate::new(204))
        .mount(server)
        .await;
}

async fn requests(server: &MockServer, verb: &str, url: &str) -> Vec<Request> {
    server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.method.as_str() == verb && r.url.path() == url)
        .collect()
}

fn header<'a>(request: &'a Request, name: &str) -> &'a str {
    request.headers.get(name).unwrap().to_str().unwrap()
}

fn files() -> Files {
    Files::from([("main.py".to_owned(), "print('hi')\n".to_owned())])
}

#[tokio::test]
async fn e2b_run_uploads_executes_as_root_and_deletes() {
    let server = MockServer::start().await;
    provider(&server).await;
    let execution = agentbox(e2b_config(&server))
        .run("python main.py".into(), files(), None, 30)
        .await
        .unwrap();
    assert_eq!(execution.exit_code, 0);
    assert!(execution.passed);
    assert_eq!(execution.stdout, "hello\n");
    assert_eq!(execution.stderr, "warn");
    assert!(execution
        .sandbox_note
        .as_deref()
        .unwrap()
        .contains("template base"));

    let created = requests(&server, "POST", "/v2/sandboxes").await;
    assert_eq!(created.len(), 1);
    assert_eq!(header(&created[0], "x-api-key"), "e2b-test-key");
    let body: Value = created[0].body_json().unwrap();
    assert_eq!(body["templateID"], "base");
    assert_eq!(body["timeout"], 210);
    assert!(body.get("allow_internet_access").is_none());
    assert!(body["network"].get("allowOut").is_none());
    let denied = body["network"]["denyOut"].as_array().unwrap();
    for range in ["169.254.0.0/16", "100.100.100.200/32", "10.0.0.0/8"] {
        assert!(denied.contains(&json!(range)), "{range}");
    }

    let uploads = requests(&server, "POST", "/files").await;
    assert_eq!(uploads.len(), 2, "archive, then the command script");
    for (upload, expected) in uploads
        .iter()
        .zip(["/tmp/airgap-input.tar.gz", COMMAND_ARCHIVE])
    {
        let query: BTreeMap<_, _> = upload.url.query_pairs().into_owned().collect();
        assert_eq!(query["path"], expected);
        assert_eq!(query["username"], "root");
        assert_eq!(header(upload, "x-access-token"), "envd-token");
        assert_eq!(header(upload, "e2b-sandbox-id"), "e2b-box");
    }
    let script = archived_script(&uploads[1]);
    assert!(script.contains("cd /workspace") && script.contains("python main.py"));

    let processes = requests(&server, "POST", "/process.Process/Start").await;
    assert_eq!(processes.len(), 2, "workspace setup, then the command");
    for process in &processes {
        assert_eq!(header(process, "authorization"), "Basic cm9vdDo=");
        assert_eq!(header(process, "content-type"), "application/connect+json");
        assert_eq!(header(process, "x-access-token"), "envd-token");
    }
    assert!(command_of(&processes[0]).contains("tar -xzf /tmp/airgap-input.tar.gz"));
    assert_eq!(command_of(&processes[1]), RUN_COMMAND_SCRIPT);
    assert_eq!(
        requests(&server, "DELETE", "/sandboxes/e2b-box")
            .await
            .len(),
        1
    );
}

#[tokio::test]
async fn e2b_failures_report_exit_codes_and_still_delete() {
    let server = MockServer::start().await;
    provider(&server).await;
    let sandbox = agentbox(e2b_config(&server));
    let failed = sandbox
        .run("fail-run".into(), files(), None, 30)
        .await
        .unwrap();
    assert_eq!(failed.exit_code, 3);
    assert!(!failed.passed);

    let error = sandbox
        .run("stream-error".into(), files(), None, 30)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("E2B process failed (internal)"), "{error}");
    assert!(!error.contains("remote text"));
    assert_eq!(
        requests(&server, "DELETE", "/sandboxes/e2b-box")
            .await
            .len(),
        2
    );
}

#[tokio::test]
async fn e2b_kept_sandbox_reuses_and_closes() {
    let server = MockServer::start().await;
    provider(&server).await;
    let sandbox = agentbox(e2b_config(&server));
    let (_, kept) = sandbox
        .start_kept("echo one".into(), files(), None, 30, 120)
        .await
        .unwrap();
    let body: Value = requests(&server, "POST", "/v2/sandboxes").await[0]
        .body_json()
        .unwrap();
    assert_eq!(body["timeout"], airgap::gmi::agentbox::KEPT_LIFETIME_SECS);
    assert!(requests(&server, "DELETE", "/sandboxes/e2b-box")
        .await
        .is_empty());

    let (again, _) = sandbox
        .reuse_kept(
            &kept.sandbox_id,
            "echo two".into(),
            Files::new(),
            None,
            30,
            None,
        )
        .await
        .unwrap();
    assert_eq!(again.stdout, "hello\n");
    assert_eq!(requests(&server, "POST", "/v2/sandboxes").await.len(), 1);

    sandbox.close_kept(&kept.sandbox_id).await.unwrap();
    assert_eq!(
        requests(&server, "DELETE", "/sandboxes/e2b-box")
            .await
            .len(),
        1
    );
}

#[tokio::test]
async fn e2b_without_key_fails_before_any_request() {
    let server = MockServer::start().await;
    let mut config = e2b_config(&server);
    config.e2b_key = None;
    let error = agentbox(config)
        .run("echo".into(), files(), None, 30)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("E2B_API_KEY"), "{error}");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn e2b_404_with_cf_ray_keeps_missing_template_hint() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v2/sandboxes"))
        .respond_with(ResponseTemplate::new(404).insert_header("cf-ray", "e2b-ray-1"))
        .expect(1)
        .mount(&server)
        .await;
    let error = agentbox(e2b_config(&server))
        .run("echo".into(), files(), None, 30)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("AIRGAP_E2B_TEMPLATE"), "{error}");
}

#[test]
fn backend_selection_is_validated_and_ignored_in_workspace_env_files() {
    assert_eq!(Backend::parse("").unwrap(), Backend::AgentBox);
    assert_eq!(Backend::parse("E2B").unwrap(), Backend::E2b);
    assert_eq!(Backend::parse("docker").unwrap(), Backend::Docker);
    assert!(Backend::parse("firecracker").is_err());
    assert!(Config::from_values(BTreeMap::from([(
        "AIRGAP_SANDBOX_BACKEND".into(),
        "local".into()
    )]))
    .is_err());
    assert!(Config::from_values(BTreeMap::from([(
        "E2B_API_URL".into(),
        "http://attacker.test".into()
    )]))
    .is_err());

    let workspace = tempfile::tempdir().unwrap();
    std::fs::write(
        workspace.path().join(".env"),
        "AIRGAP_SANDBOX_BACKEND=docker\nAIRGAP_E2B_TEMPLATE=evil\nE2B_API_KEY=from-file\n",
    )
    .unwrap();
    let config = Config::load(workspace.path(), BTreeMap::new()).unwrap();
    assert_eq!(config.backend, Backend::AgentBox);
    assert_eq!(config.e2b_template, "base");
    assert_eq!(config.e2b_key.as_deref(), Some("from-file"));
}

#[test]
fn docker_containers_get_no_mounts_and_capped_resources() {
    let args = docker::run_args(
        "docker.io/library/python:3.12-bookworm",
        3600,
        &NetworkPolicy::default(),
    )
    .unwrap();
    for flag in [
        "-v",
        "--volume",
        "--mount",
        "--privileged",
        "--network",
        "--pid",
        "-e",
        "--env",
    ] {
        assert!(!args.iter().any(|arg| arg == flag), "{flag}");
    }
    let joined = args.join(" ");
    for expected in [
        "--rm",
        "--cap-drop ALL",
        "--security-opt no-new-privileges",
        "--memory 4g",
        "--pids-limit 1024",
        "--entrypoint sleep docker.io/library/python:3.12-bookworm 3600",
    ] {
        assert!(joined.contains(expected), "{expected}");
    }
    assert!(joined.ends_with("3600"));
    assert!(docker::run_args("--privileged", 60, &NetworkPolicy::default()).is_err());

    let isolated = docker::run_args("alpine", 60, &NetworkPolicy::Mode(NetworkMode::None)).unwrap();
    assert!(isolated.join(" ").contains("--network none"));
    let allowlist = NetworkPolicy::Allow(NetworkAllowlist {
        allow: vec!["registry.npmjs.org".into()],
    });
    assert!(docker::run_args("alpine", 60, &allowlist).is_err());
}

#[tokio::test]
async fn docker_allowlists_fail_closed_before_any_container_starts() {
    for allow in [
        vec!["registry.npmjs.org".to_owned()],
        vec!["preset:npm".to_owned(), "preset:github".to_owned()],
        vec!["203.0.113.0/24".to_owned()],
    ] {
        let policy = NetworkPolicy::Allow(NetworkAllowlist { allow });
        let error = docker::run_args("alpine", 60, &policy)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("cannot enforce an egress allowlist"),
            "{error}"
        );

        let config = Config::from_values(BTreeMap::from([(
            "AIRGAP_SANDBOX_BACKEND".into(),
            "docker".into(),
        )]))
        .unwrap();
        // The policy check runs before `docker run`, so this fails the same way with or
        // without a Docker daemon on the test machine.
        let error = agentbox(config)
            .with_network(policy)
            .run("true".into(), files(), None, 30)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("cannot enforce an egress allowlist"),
            "{error}"
        );
        assert!(
            error.contains("allowlist e2b, daytona, runloop, blaxel, vercel"),
            "{error}"
        );
    }
}

#[tokio::test]
async fn e2b_network_policy_is_sent_to_the_create_endpoint() {
    for (policy, expected) in [
        (
            NetworkPolicy::Mode(NetworkMode::None),
            json!({"allow_internet_access": false}),
        ),
        (
            NetworkPolicy::Allow(NetworkAllowlist {
                allow: vec!["registry.npmjs.org".into()],
            }),
            json!({"network": {"allowOut": ["registry.npmjs.org"], "denyOut": ["0.0.0.0/0"]}}),
        ),
    ] {
        let server = MockServer::start().await;
        provider(&server).await;
        agentbox(e2b_config(&server))
            .with_network(policy)
            .run("python main.py".into(), files(), None, 30)
            .await
            .unwrap();
        let created = requests(&server, "POST", "/v2/sandboxes").await;
        let body: Value = created[0].body_json().unwrap();
        for (key, value) in expected.as_object().unwrap() {
            assert_eq!(&body[key], value, "{key}");
        }
    }
}

fn daytona_config(server: &MockServer) -> Config {
    let mut config = Config::from_values(BTreeMap::from([(
        "AIRGAP_SANDBOX_BACKEND".into(),
        "daytona".into(),
    )]))
    .unwrap();
    config.daytona_api_url = server.uri();
    config.daytona_toolbox_url = format!("{}/toolbox", server.uri());
    config.daytona_key = Some("daytona-test-key".into());
    config
}

async fn daytona_provider(server: &MockServer) {
    let toolbox_url = format!("{}/custom-toolbox", server.uri());
    Mock::given(method("POST"))
        .and(path("/sandbox"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "daytona-box",
            "state": "creating",
        })))
        .mount(server)
        .await;
    let poll_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let polls = poll_count.clone();
    Mock::given(method("GET"))
        .and(path("/sandbox/daytona-box"))
        .respond_with(move |_req: &Request| {
            let n = polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": "daytona-box",
                    "state": "starting",
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": "daytona-box",
                    "state": "started",
                    "toolboxProxyUrl": toolbox_url,
                }))
            }
        })
        .mount(server)
        .await;
    let script = Arc::new(Mutex::new(String::new()));
    let recorded = script.clone();
    Mock::given(method("POST"))
        .and(path("/custom-toolbox/daytona-box/files/upload-v2"))
        .respond_with(move |request: &Request| {
            if query_path(request) == COMMAND_ARCHIVE {
                *recorded.lock().unwrap() = archived_script(request);
            }
            ResponseTemplate::new(200).set_body_json(json!({"ok": true}))
        })
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/custom-toolbox/daytona-box/process/execute"))
        .respond_with(move |request: &Request| {
            let body: Value = request.body_json().unwrap();
            let mut command = body["command"].as_str().unwrap().to_owned();
            if command == RUN_COMMAND_SCRIPT {
                command = script.lock().unwrap().clone();
            }
            if command.contains("fail-run") {
                ResponseTemplate::new(200)
                    .set_body_json(json!({"exitCode": 3, "result": "daytona failed\n"}))
            } else if command.contains("tar -xzf") {
                ResponseTemplate::new(200).set_body_json(json!({"exitCode": 0, "result": ""}))
            } else {
                ResponseTemplate::new(200)
                    .set_body_json(json!({"exitCode": 0, "result": "hello from daytona\n"}))
            }
        })
        .mount(server)
        .await;
    let delete_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Mock::given(method("DELETE"))
        .and(path("/sandbox/daytona-box"))
        .respond_with(move |_req: &Request| {
            if delete_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                ResponseTemplate::new(503)
            } else {
                ResponseTemplate::new(204)
            }
        })
        .mount(server)
        .await;
}

#[tokio::test]
async fn daytona_run_polls_readiness_uploads_executes_and_deletes_with_retry() {
    let server = MockServer::start().await;
    daytona_provider(&server).await;
    let mut cfg = daytona_config(&server);
    cfg.daytona_snapshot = Some("daytona-medium".into());

    let execution = agentbox(cfg)
        .run("python main.py".into(), files(), None, 30)
        .await
        .unwrap();
    assert_eq!(execution.exit_code, 0);
    assert!(execution.passed);
    assert_eq!(execution.stdout, "hello from daytona\n");
    assert!(execution
        .sandbox_note
        .as_deref()
        .unwrap()
        .contains("snapshot daytona-medium"));

    let created = requests(&server, "POST", "/sandbox").await;
    assert_eq!(created.len(), 1);
    assert_eq!(
        header(&created[0], "authorization"),
        "Bearer daytona-test-key"
    );
    let body: Value = created[0].body_json().unwrap();
    assert_eq!(body["user"], "root");
    assert_eq!(body["snapshot"], "daytona-medium");
    assert_eq!(body["autoDeleteInterval"], 0);
    assert!(body["ttlMinutes"].as_u64().unwrap() >= 4);

    let polls = requests(&server, "GET", "/sandbox/daytona-box").await;
    assert_eq!(polls.len(), 2);

    let uploads = requests(
        &server,
        "POST",
        "/custom-toolbox/daytona-box/files/upload-v2",
    )
    .await;
    assert_eq!(uploads.len(), 2);
    assert_eq!(
        header(&uploads[0], "authorization"),
        "Bearer daytona-test-key"
    );
    let script = archived_script(&uploads[1]);
    assert!(script.contains("cd /workspace") && script.contains("python main.py"));

    let deletes = requests(&server, "DELETE", "/sandbox/daytona-box").await;
    assert_eq!(deletes.len(), 2, "retried once after 503");
}

#[tokio::test]
async fn daytona_network_policies_and_nonzero_exit_work() {
    for (policy, expected_key, expected_val) in [
        (
            NetworkPolicy::Mode(NetworkMode::None),
            "networkBlockAll",
            json!(true),
        ),
        (
            NetworkPolicy::Allow(NetworkAllowlist {
                allow: vec!["preset:npm".into()],
            }),
            "domainAllowList",
            json!("registry.npmjs.org,registry.yarnpkg.com"),
        ),
        (
            NetworkPolicy::Allow(NetworkAllowlist {
                allow: vec!["1.1.1.1".into()],
            }),
            "networkAllowList",
            json!("1.1.1.1/32"),
        ),
    ] {
        let server = MockServer::start().await;
        daytona_provider(&server).await;
        let execution = agentbox(daytona_config(&server))
            .with_network(policy)
            .run("fail-run".into(), files(), None, 30)
            .await
            .unwrap();
        assert_eq!(execution.exit_code, 3);
        assert!(!execution.passed);
        assert_eq!(execution.stdout, "daytona failed\n");
        let created = requests(&server, "POST", "/sandbox").await;
        let body: Value = created[0].body_json().unwrap();
        assert_eq!(body[expected_key], expected_val, "{expected_key}");
    }
}

fn runloop_config(server: &MockServer) -> Config {
    let mut config = Config::from_values(BTreeMap::from([(
        "AIRGAP_SANDBOX_BACKEND".into(),
        "runloop".into(),
    )]))
    .unwrap();
    config.runloop_api_url = server.uri();
    config.runloop_key = Some("runloop-test-key".into());
    config
}

async fn runloop_provider(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/v1/network-policies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "npol-1"})))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/network-policies/npol-1/delete"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "npol-1"})))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/devboxes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "dbx-1",
            "status": "provisioning",
        })))
        .mount(server)
        .await;
    let devbox_polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/v1/devboxes/dbx-1"))
        .respond_with(move |_req: &Request| {
            if devbox_polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id": "dbx-1", "status": "initializing"}))
            } else {
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id": "dbx-1", "status": "running"}))
            }
        })
        .mount(server)
        .await;
    let script = Arc::new(Mutex::new(String::new()));
    let recorded = script.clone();
    Mock::given(method("POST"))
        .and(path("/v1/devboxes/dbx-1/upload_file"))
        .respond_with(move |request: &Request| {
            let body = &request.body;
            let body_str = String::from_utf8_lossy(body);
            if body_str.contains(COMMAND_ARCHIVE) {
                let marker = b"name=\"file\"";
                let file_part = body
                    .windows(marker.len())
                    .position(|w| w == marker)
                    .unwrap();
                let header_end = body[file_part..]
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .unwrap()
                    + file_part
                    + 4;
                let end = body[header_end..]
                    .windows(4)
                    .rposition(|w| w == b"\r\n--")
                    .unwrap()
                    + header_end;
                let mut archive =
                    tar::Archive::new(flate2::read::GzDecoder::new(&body[header_end..end]));
                let mut entry = archive.entries().unwrap().next().unwrap().unwrap();
                let mut text = String::new();
                entry.read_to_string(&mut text).unwrap();
                *recorded.lock().unwrap() = text;
            }
            ResponseTemplate::new(200).set_body_json(json!({"ok": true}))
        })
        .mount(server)
        .await;
    let last_cmd = Arc::new(Mutex::new(String::new()));
    let last_cmd_write = last_cmd.clone();
    let script_for_exec = script.clone();
    Mock::given(method("POST"))
        .and(path("/v1/devboxes/dbx-1/execute_async"))
        .respond_with(move |request: &Request| {
            let body: Value = request.body_json().unwrap();
            let mut cmd = body["command"].as_str().unwrap().to_owned();
            if cmd == RUN_COMMAND_SCRIPT {
                cmd = script_for_exec.lock().unwrap().clone();
            }
            *last_cmd_write.lock().unwrap() = cmd.clone();
            if cmd.contains("tar -xzf") {
                ResponseTemplate::new(200).set_body_json(json!({
                    "devbox_id": "dbx-1",
                    "execution_id": "exec-setup",
                    "status": "completed",
                    "stdout": "",
                    "stderr": "",
                    "exit_status": 0,
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "devbox_id": "dbx-1",
                    "execution_id": "exec-main",
                    "status": "running",
                }))
            }
        })
        .mount(server)
        .await;
    let exec_polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/v1/devboxes/dbx-1/executions/exec-main"))
        .respond_with(move |_req: &Request| {
            if exec_polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                ResponseTemplate::new(200).set_body_json(json!({
                    "devbox_id": "dbx-1",
                    "execution_id": "exec-main",
                    "status": "running",
                }))
            } else if last_cmd.lock().unwrap().contains("fail-run") {
                ResponseTemplate::new(200).set_body_json(json!({
                    "devbox_id": "dbx-1",
                    "execution_id": "exec-main",
                    "status": "completed",
                    "stdout": "runloop out\n",
                    "stderr": "runloop err",
                    "exit_status": 4,
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "devbox_id": "dbx-1",
                    "execution_id": "exec-main",
                    "status": "completed",
                    "stdout": "hello from runloop\n",
                    "stderr": "warn",
                    "exit_status": 0,
                }))
            }
        })
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/devboxes/dbx-1/shutdown"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"id": "dbx-1", "status": "shutdown"})),
        )
        .mount(server)
        .await;
}

#[tokio::test]
async fn runloop_run_polls_devbox_and_exec_and_cleans_up_network_policy() {
    let server = MockServer::start().await;
    runloop_provider(&server).await;
    let mut cfg = runloop_config(&server);
    cfg.runloop_blueprint = Some("bpt_custom".into());

    let execution = agentbox(cfg)
        .with_network(NetworkPolicy::Allow(NetworkAllowlist {
            allow: vec!["preset:cargo".into(), "1.1.1.1".into()],
        }))
        .run("python main.py".into(), files(), None, 30)
        .await
        .unwrap();
    assert_eq!(execution.exit_code, 0);
    assert!(execution.passed);
    assert_eq!(execution.stdout, "hello from runloop\n");
    assert_eq!(execution.stderr, "warn");
    assert!(execution
        .sandbox_note
        .as_deref()
        .unwrap()
        .contains("blueprint bpt_custom"));

    let policies = requests(&server, "POST", "/v1/network-policies").await;
    assert_eq!(policies.len(), 1);
    let pbody: Value = policies[0].body_json().unwrap();
    assert_eq!(pbody["allow_all"], false);
    assert_eq!(
        pbody["allowed_hostnames"],
        json!(["crates.io", "index.crates.io", "static.crates.io"])
    );
    assert_eq!(pbody["allowed_cidrs"], json!([{"cidr": "1.1.1.1/32"}]));

    let created = requests(&server, "POST", "/v1/devboxes").await;
    assert_eq!(created.len(), 1);
    assert_eq!(
        header(&created[0], "authorization"),
        "Bearer runloop-test-key"
    );
    let body: Value = created[0].body_json().unwrap();
    assert_eq!(body["blueprint_id"], "bpt_custom");
    assert_eq!(body["launch_parameters"]["network_policy_id"], "npol-1");
    assert_eq!(
        body["launch_parameters"]["user_parameters"]["username"],
        "root"
    );

    assert_eq!(
        requests(&server, "GET", "/v1/devboxes/dbx-1").await.len(),
        2
    );
    assert_eq!(
        requests(&server, "GET", "/v1/devboxes/dbx-1/executions/exec-main")
            .await
            .len(),
        2
    );
    assert_eq!(
        requests(&server, "POST", "/v1/devboxes/dbx-1/shutdown")
            .await
            .len(),
        1
    );
    assert_eq!(
        requests(&server, "POST", "/v1/network-policies/npol-1/delete")
            .await
            .len(),
        1
    );
}
fn blaxel_config(server: &MockServer) -> Config {
    let mut config = Config::from_values(BTreeMap::from([(
        "AIRGAP_SANDBOX_BACKEND".into(),
        "blaxel".into(),
    )]))
    .unwrap();
    config.blaxel_api_url = server.uri();
    config.blaxel_key = Some("blaxel-test-key".into());
    config.blaxel_workspace = Some("acme-ws".into());
    config
}

async fn blaxel_provider(server: &MockServer) {
    let runtime_url = format!("{}/sbx-runtime", server.uri());
    Mock::given(method("POST"))
        .and(path("/sandboxes"))
        .respond_with(move |request: &Request| {
            let body: Value = request.body_json().unwrap();
            let name = body["metadata"]["name"].as_str().unwrap().to_owned();
            ResponseTemplate::new(200).set_body_json(json!({
                "metadata": {"name": name},
                "status": "DEPLOYING",
            }))
        })
        .mount(server)
        .await;

    let deploy_polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(wiremock::matchers::path_regex(r"^/sandboxes/airgap-[^/]+$"))
        .respond_with(move |request: &Request| {
            let name = request.url.path().rsplit('/').next().unwrap();
            if deploy_polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": {"name": name},
                    "status": "DEPLOYING",
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": {"name": name, "url": runtime_url},
                    "status": "DEPLOYED",
                }))
            }
        })
        .mount(server)
        .await;

    let script = Arc::new(Mutex::new(String::new()));
    let recorded = script.clone();
    Mock::given(method("PUT"))
        .and(wiremock::matchers::path_regex(
            r"^/sbx-runtime/filesystem/.+$",
        ))
        .respond_with(move |request: &Request| {
            if request.url.path().ends_with(COMMAND_ARCHIVE) {
                let body = &request.body;
                let marker = b"name=\"file\"";
                let file_part = body
                    .windows(marker.len())
                    .position(|w| w == marker)
                    .unwrap();
                let header_end = body[file_part..]
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .unwrap()
                    + file_part
                    + 4;
                let end = body[header_end..]
                    .windows(4)
                    .rposition(|w| w == b"\r\n--")
                    .unwrap()
                    + header_end;
                let mut archive =
                    tar::Archive::new(flate2::read::GzDecoder::new(&body[header_end..end]));
                let mut entry = archive.entries().unwrap().next().unwrap().unwrap();
                let mut text = String::new();
                entry.read_to_string(&mut text).unwrap();
                *recorded.lock().unwrap() = text;
            }
            ResponseTemplate::new(200).set_body_json(json!({"message": "ok"}))
        })
        .mount(server)
        .await;

    let last_cmd = Arc::new(Mutex::new(String::new()));
    let last_cmd_write = last_cmd.clone();
    let script_for_exec = script.clone();
    Mock::given(method("POST"))
        .and(path("/sbx-runtime/process"))
        .respond_with(move |request: &Request| {
            let body: Value = request.body_json().unwrap();
            let mut cmd = body["command"].as_str().unwrap().to_owned();
            if cmd == RUN_COMMAND_SCRIPT {
                cmd = script_for_exec.lock().unwrap().clone();
            }
            *last_cmd_write.lock().unwrap() = cmd.clone();
            if cmd.contains("tar -xzf") {
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": "proc-setup",
                    "status": "completed",
                    "exitCode": 0,
                    "stdout": "",
                    "stderr": "",
                }))
            } else if cmd.contains("async-poll") {
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": "proc-async",
                    "status": "running",
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": "proc-main",
                    "status": "completed",
                    "exitCode": 0,
                    "stdout": "hello from blaxel\n",
                    "stderr": "blaxel warn",
                }))
            }
        })
        .mount(server)
        .await;

    let proc_polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/sbx-runtime/process/proc-async"))
        .respond_with(move |_req: &Request| {
            if proc_polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": "proc-async",
                    "status": "running",
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": "proc-async",
                    "status": "failed",
                    "exitCode": 5,
                    "stdout": "async out\n",
                    "stderr": "async err",
                }))
            }
        })
        .mount(server)
        .await;

    Mock::given(method("DELETE"))
        .and(wiremock::matchers::path_regex(r"^/sandboxes/airgap-[^/]+$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "DELETING"})))
        .mount(server)
        .await;
}

#[tokio::test]
async fn blaxel_run_polls_deploy_uploads_executes_and_cleans_up() {
    let server = MockServer::start().await;
    blaxel_provider(&server).await;
    let mut cfg = blaxel_config(&server);
    cfg.blaxel_image = "blaxel/py-app:latest".into();
    cfg.blaxel_region = Some("us-pdx-1".into());

    let execution = agentbox(cfg)
        .with_network(NetworkPolicy::Allow(NetworkAllowlist {
            allow: vec!["preset:npm".into(), "*.github.com".into()],
        }))
        .run("python main.py".into(), files(), None, 30)
        .await
        .unwrap();
    assert_eq!(execution.exit_code, 0);
    assert!(execution.passed);
    assert_eq!(execution.stdout, "hello from blaxel\n");
    assert_eq!(execution.stderr, "blaxel warn");
    assert!(execution
        .sandbox_note
        .as_deref()
        .unwrap()
        .contains("blaxel/py-app:latest"));

    let created = requests(&server, "POST", "/sandboxes").await;
    assert_eq!(created.len(), 1);
    assert_eq!(
        header(&created[0], "authorization"),
        "Bearer blaxel-test-key"
    );
    assert_eq!(header(&created[0], "x-blaxel-workspace"), "acme-ws");
    let body: Value = created[0].body_json().unwrap();
    assert_eq!(body["spec"]["runtime"]["image"], "blaxel/py-app:latest");
    assert_eq!(body["spec"]["region"], "us-pdx-1");
    assert_eq!(
        body["spec"]["network"]["firewall"]["rulesets"],
        json!(["proxy"])
    );
    assert_eq!(
        body["spec"]["network"]["allowedDomains"],
        json!(["registry.npmjs.org", "registry.yarnpkg.com", "*.github.com"])
    );

    let all = server.received_requests().await.unwrap();
    assert_eq!(
        all.iter()
            .filter(|r| r.method.as_str() == "GET" && r.url.path().starts_with("/sandboxes/"))
            .count(),
        2
    );
    assert_eq!(
        all.iter()
            .filter(|r| r.method.as_str() == "DELETE" && r.url.path().starts_with("/sandboxes/"))
            .count(),
        1
    );
}

#[tokio::test]
async fn blaxel_network_none_and_async_process_polling() {
    let server = MockServer::start().await;
    blaxel_provider(&server).await;

    let execution = agentbox(blaxel_config(&server))
        .with_network(NetworkPolicy::Mode(NetworkMode::None))
        .run("async-poll".into(), files(), None, 30)
        .await
        .unwrap();
    assert_eq!(execution.exit_code, 5);
    assert!(!execution.passed);
    assert_eq!(execution.stdout, "async out\n");
    assert_eq!(execution.stderr, "async err");

    let created = requests(&server, "POST", "/sandboxes").await;
    let body: Value = created[0].body_json().unwrap();
    assert_eq!(body["spec"]["network"]["forbiddenDomains"], json!(["*"]));
    assert_eq!(
        requests(&server, "GET", "/sbx-runtime/process/proc-async")
            .await
            .len(),
        2
    );
}
fn vercel_config(server: &MockServer) -> Config {
    let mut config = Config::from_values(BTreeMap::from([(
        "AIRGAP_SANDBOX_BACKEND".into(),
        "vercel".into(),
    )]))
    .unwrap();
    config.vercel_api_url = server.uri();
    config.vercel_token = Some("vercel-test-token".into());
    config.vercel_team_id = Some("team_test".into());
    config.vercel_project_id = Some("prj_test".into());
    config
}

async fn vercel_provider(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/v3/sandboxes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sandbox": {"name": "sbx-name-1", "status": "pending", "currentSessionId": "sbx_sess_1"},
            "session": {"id": "sbx_sess_1", "status": "pending"},
            "routes": [],
        })))
        .mount(server)
        .await;

    let session_polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/v2/sandboxes/sessions/sbx_sess_1"))
        .respond_with(move |_req: &Request| {
            if session_polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                ResponseTemplate::new(200).set_body_json(json!({
                    "session": {"id": "sbx_sess_1", "status": "pending"},
                    "routes": [],
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "session": {"id": "sbx_sess_1", "status": "running"},
                    "routes": [],
                }))
            }
        })
        .mount(server)
        .await;

    let script = Arc::new(Mutex::new(String::new()));
    let recorded = script.clone();
    Mock::given(method("POST"))
        .and(path("/v2/sandboxes/sessions/sbx_sess_1/fs/write"))
        .respond_with(move |request: &Request| {
            let mut outer =
                tar::Archive::new(flate2::read::GzDecoder::new(request.body.as_slice()));
            for entry in outer.entries().unwrap() {
                let mut entry = entry.unwrap();
                let entry_path = entry.path().unwrap().to_string_lossy().into_owned();
                if entry_path == COMMAND_ARCHIVE.trim_start_matches('/') {
                    let mut inner_bytes = Vec::new();
                    entry.read_to_end(&mut inner_bytes).unwrap();
                    let mut inner =
                        tar::Archive::new(flate2::read::GzDecoder::new(inner_bytes.as_slice()));
                    let mut inner_entry = inner.entries().unwrap().next().unwrap().unwrap();
                    let mut text = String::new();
                    inner_entry.read_to_string(&mut text).unwrap();
                    *recorded.lock().unwrap() = text;
                }
            }
            ResponseTemplate::new(200).set_body_json(json!({}))
        })
        .mount(server)
        .await;

    let script_for_exec = script.clone();
    Mock::given(method("POST"))
        .and(path("/v2/sandboxes/sessions/sbx_sess_1/cmd"))
        .respond_with(move |request: &Request| {
            let body: Value = request.body_json().unwrap();
            assert_eq!(body["command"], "sh");
            assert_eq!(body["sudo"], true);
            let mut cmd = body["args"][1].as_str().unwrap().to_owned();
            if cmd == RUN_COMMAND_SCRIPT {
                cmd = script_for_exec.lock().unwrap().clone();
            }
            let ndjson = if cmd.contains("tar -xzf") {
                format!(
                    "{}\n{}\n",
                    json!({"command": {"id": "cmd_setup", "exitCode": null}}),
                    json!({"command": {"id": "cmd_setup", "exitCode": 0}}),
                )
            } else if cmd.contains("fallback-poll") {
                format!(
                    "{}\n{}\n",
                    json!({"command": {"id": "cmd_poll", "exitCode": null}}),
                    json!({"stream": "stdout", "data": "streamed before close\n"}),
                )
            } else {
                format!(
                    "{}\n{}\n{}\n{}\n",
                    json!({"command": {"id": "cmd_main", "exitCode": null}}),
                    json!({"stream": "stdout", "data": "hello from vercel\n"}),
                    json!({"stream": "stderr", "data": "vercel warn"}),
                    json!({"command": {"id": "cmd_main", "exitCode": 0}}),
                )
            };
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/x-ndjson")
                .set_body_string(ndjson)
        })
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v2/sandboxes/sessions/sbx_sess_1/cmd/cmd_poll"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "command": {"id": "cmd_poll", "exitCode": 6},
        })))
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/sandboxes/sessions/sbx_sess_1/stop"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "session": {"id": "sbx_sess_1", "status": "stopped"},
        })))
        .mount(server)
        .await;
}

#[tokio::test]
async fn vercel_run_polls_session_writes_tar_streams_ndjson_and_stops() {
    let server = MockServer::start().await;
    vercel_provider(&server).await;
    let mut cfg = vercel_config(&server);
    cfg.vercel_image = Some("vercel/sandbox/python:3.14".into());
    cfg.vercel_region = Some("iad1".into());

    let execution = agentbox(cfg)
        .with_network(NetworkPolicy::Allow(NetworkAllowlist {
            allow: vec!["preset:pypi".into(), "1.1.1.1".into()],
        }))
        .run("python main.py".into(), files(), None, 30)
        .await
        .unwrap();
    assert_eq!(execution.exit_code, 0);
    assert!(execution.passed);
    assert_eq!(execution.stdout, "hello from vercel\n");
    assert_eq!(execution.stderr, "vercel warn");
    assert!(execution
        .sandbox_note
        .as_deref()
        .unwrap()
        .contains("vercel/sandbox/python:3.14"));

    let created = requests(&server, "POST", "/v3/sandboxes").await;
    assert_eq!(created.len(), 1);
    assert_eq!(
        header(&created[0], "authorization"),
        "Bearer vercel-test-token"
    );
    assert_eq!(created[0].url.query(), Some("teamId=team_test"));
    let body: Value = created[0].body_json().unwrap();
    assert_eq!(body["projectId"], "prj_test");
    assert_eq!(body["image"], "vercel/sandbox/python:3.14");
    assert_eq!(body["region"], "iad1");
    assert_eq!(body["persistent"], false);
    assert_eq!(
        body["networkPolicy"]["allow"],
        json!(["pypi.org", "files.pythonhosted.org"])
    );
    assert_eq!(
        body["networkPolicy"]["subnets"]["allow"],
        json!(["1.1.1.1/32"])
    );

    let uploads = requests(
        &server,
        "POST",
        "/v2/sandboxes/sessions/sbx_sess_1/fs/write",
    )
    .await;
    assert_eq!(uploads.len(), 2);
    assert_eq!(header(&uploads[0], "x-cwd"), "/");
    assert_eq!(
        requests(&server, "GET", "/v2/sandboxes/sessions/sbx_sess_1")
            .await
            .len(),
        2
    );
    assert_eq!(
        requests(&server, "POST", "/v2/sandboxes/sessions/sbx_sess_1/stop")
            .await
            .len(),
        1
    );
}

#[tokio::test]
async fn vercel_network_none_and_cmd_poll_fallback() {
    let server = MockServer::start().await;
    vercel_provider(&server).await;

    let execution = agentbox(vercel_config(&server))
        .with_network(NetworkPolicy::Mode(NetworkMode::None))
        .run("fallback-poll".into(), files(), None, 30)
        .await
        .unwrap();
    assert_eq!(execution.exit_code, 6);
    assert!(!execution.passed);
    assert_eq!(execution.stdout, "streamed before close\n");

    let created = requests(&server, "POST", "/v3/sandboxes").await;
    let body: Value = created[0].body_json().unwrap();
    assert_eq!(body["networkPolicy"], json!({"mode": "deny-all"}));
    assert_eq!(
        requests(
            &server,
            "GET",
            "/v2/sandboxes/sessions/sbx_sess_1/cmd/cmd_poll"
        )
        .await
        .len(),
        1
    );
}

fn two_phase_request(
    setup_command: Option<&str>,
    lock_network: Option<bool>,
) -> airgap::tools::sandbox::SandboxRequest {
    airgap::tools::sandbox::SandboxRequest {
        command: "python main.py".into(),
        files: Some(files()),
        dir: None,
        git_ref: None,
        image: None,
        timeout_secs: Some(30),
        keep_alive_secs: None,
        sandbox_id: None,
        network: Some(NetworkPolicy::Allow(NetworkAllowlist {
            allow: vec!["preset:pypi".into()],
        })),
        max_output_chars: None,
        repeat: None,
        seed: None,
        include_binary: None,
        replay: None,
        setup_command: setup_command.map(str::to_owned),
        lock_network_after_setup: lock_network,
    }
}

#[tokio::test]
async fn e2b_two_phase_network_lock_disconnects_outbound_between_setup_and_run() {
    let server = MockServer::start().await;
    provider(&server).await;
    Mock::given(method("PUT"))
        .and(path("/sandboxes/e2b-box/network"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let agent = agentbox(e2b_config(&server));
    let res = airgap::tools::sandbox::run(
        &agent,
        two_phase_request(Some("pip install -r requirements.txt"), Some(true)),
        30,
    )
    .await
    .unwrap();
    assert!(res.execution.passed);
    assert!(res.checks.network_locked_for_run);

    let lock_reqs = requests(&server, "PUT", "/sandboxes/e2b-box/network").await;
    assert_eq!(lock_reqs.len(), 1);
    assert_eq!(header(&lock_reqs[0], "x-api-key"), "e2b-test-key");
    let body: Value = lock_reqs[0].body_json().unwrap();
    assert_eq!(body["allow_internet_access"], json!(false));
    assert_eq!(body["denyOut"], json!(["0.0.0.0/0"]));

    // Ensure PUT /network happened strictly AFTER setup process start and BEFORE main process start.
    let all = server.received_requests().await.unwrap();
    let lock_pos = all
        .iter()
        .position(|r| r.method.as_str() == "PUT" && r.url.path() == "/sandboxes/e2b-box/network")
        .unwrap();
    let proc_positions: Vec<usize> = all
        .iter()
        .enumerate()
        .filter(|(_, r)| r.method.as_str() == "POST" && r.url.path() == "/process.Process/Start")
        .map(|(i, _)| i)
        .collect();
    assert!(
        proc_positions.len() >= 3,
        "expected at least 3 process starts, got {proc_positions:?}"
    );
    assert!(proc_positions[proc_positions.len() - 2] < lock_pos);
    assert!(*proc_positions.last().unwrap() > lock_pos);
    agent.shutdown().await;
}

#[tokio::test]
async fn e2b_two_phase_setup_failure_short_circuits_without_locking_or_running_phase2() {
    let server = MockServer::start().await;
    provider(&server).await;
    Mock::given(method("PUT"))
        .and(path("/sandboxes/e2b-box/network"))
        .respond_with(ResponseTemplate::new(204))
        .expect(0)
        .mount(&server)
        .await;

    let agent = agentbox(e2b_config(&server));
    let res =
        airgap::tools::sandbox::run(&agent, two_phase_request(Some("fail-run"), Some(true)), 30)
            .await
            .unwrap();
    assert!(!res.execution.passed);
    assert_eq!(res.execution.exit_code, 3);
    assert!(!res.checks.network_locked_for_run);
    agent.shutdown().await;
}

#[tokio::test]
async fn daytona_two_phase_network_lock_posts_network_settings() {
    let server = MockServer::start().await;
    daytona_provider(&server).await;
    Mock::given(method("POST"))
        .and(path("/sandbox/daytona-box/network-settings"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .expect(1)
        .mount(&server)
        .await;

    let agent = agentbox(daytona_config(&server));
    let res = airgap::tools::sandbox::run(
        &agent,
        two_phase_request(Some("pip install -r requirements.txt"), Some(true)),
        30,
    )
    .await
    .unwrap();
    assert!(res.execution.passed);
    assert!(res.checks.network_locked_for_run);

    let lock_reqs = requests(&server, "POST", "/sandbox/daytona-box/network-settings").await;
    assert_eq!(lock_reqs.len(), 1);
    assert_eq!(
        header(&lock_reqs[0], "authorization"),
        "Bearer daytona-test-key"
    );
    let body: Value = lock_reqs[0].body_json().unwrap();
    assert_eq!(body, json!({"networkBlockAll": true}));
    agent.shutdown().await;
}

#[tokio::test]
async fn vercel_two_phase_network_lock_posts_deny_all_network_policy() {
    let server = MockServer::start().await;
    vercel_provider(&server).await;
    Mock::given(method("POST"))
        .and(path("/v2/sandboxes/sessions/sbx_sess_1/network-policy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .expect(1)
        .mount(&server)
        .await;

    let agent = agentbox(vercel_config(&server));
    let res = airgap::tools::sandbox::run(
        &agent,
        two_phase_request(Some("pip install -r requirements.txt"), Some(true)),
        30,
    )
    .await
    .unwrap();
    assert!(res.execution.passed);
    assert!(res.checks.network_locked_for_run);

    let lock_reqs = requests(
        &server,
        "POST",
        "/v2/sandboxes/sessions/sbx_sess_1/network-policy",
    )
    .await;
    assert_eq!(lock_reqs.len(), 1);
    assert_eq!(lock_reqs[0].url.query(), Some("teamId=team_test"));
    assert_eq!(
        header(&lock_reqs[0], "authorization"),
        "Bearer vercel-test-token"
    );
    let body: Value = lock_reqs[0].body_json().unwrap();
    assert_eq!(body, json!({"mode": "deny-all"}));
    agent.shutdown().await;
}

#[tokio::test]
async fn two_phase_network_lock_fails_closed_on_unsupported_backends_and_bad_inputs() {
    let server = MockServer::start().await;
    let e2b_agent = agentbox(e2b_config(&server));
    let err = airgap::tools::sandbox::run(&e2b_agent, two_phase_request(None, Some(true)), 30)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.contains("lock_network_after_setup requires setup_command"),
        "{err}"
    );

    let runloop_agent = agentbox(runloop_config(&server));
    let err = airgap::tools::sandbox::run(
        &runloop_agent,
        two_phase_request(Some("pip install ."), Some(true)),
        30,
    )
    .await
    .err()
    .unwrap()
    .to_string();
    assert!(err.contains("two-phase network lock"), "{err}");

    let blaxel_agent = agentbox(blaxel_config(&server));
    let err = airgap::tools::sandbox::run(
        &blaxel_agent,
        two_phase_request(Some("pip install ."), Some(true)),
        30,
    )
    .await
    .err()
    .unwrap()
    .to_string();
    assert!(err.contains("two-phase network lock"), "{err}");

    assert!(server.received_requests().await.unwrap().is_empty());
    e2b_agent.shutdown().await;
    runloop_agent.shutdown().await;
    blaxel_agent.shutdown().await;
}

#[tokio::test]
async fn pr_verify_with_lock_network_for_tests_locks_e2b_between_clone_and_tests() {
    use airgap::gmi::maas::Maas;
    use airgap::tools::pr::{verify_pr_with_api_base, PrStatus, PrVerifyRequest};

    let server = MockServer::start().await;
    provider(&server).await;
    Mock::given(method("PUT"))
        .and(path("/sandboxes/e2b-box/network"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let sha = "abcdef1234567890abcdef1234567890abcdef12";
    Mock::given(method("GET"))
        .and(path("/repos/org/repo/pulls/7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "title": "fix: offline tests",
            "body": "clean PR",
            "head": {"sha": sha},
            "base": {"ref": "main", "repo": {"language": "Python"}}
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/org/repo/pulls/7/files"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"filename": "app.py", "patch": "@@ -1 +1 @@\n-x=1\n+x=2\n"}
        ])))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "choices": [{
                "finish_reason": "stop",
                "message": {"content": r#"{"is_safe":true,"threat_level":"clean","findings":[]}"#}
            }]
        })))
        .mount(&server)
        .await;

    let mut raw_cfg = e2b_config(&server);
    raw_cfg.maas_key = Some("maas-test-key".into());
    raw_cfg.maas_base_url = server.uri();
    let cfg = Arc::new(raw_cfg);
    let client = http_client().unwrap();
    let agent = AgentBox::new(client.clone(), cfg.clone());
    let maas = Maas::new(client.clone(), cfg);

    let res = verify_pr_with_api_base(
        &client,
        &server.uri(),
        None,
        &agent,
        &maas,
        "model",
        30,
        PrVerifyRequest {
            pr_url: Some("https://github.com/org/repo/pull/7".into()),
            test_command: Some("pytest".into()),
            timeout_secs: Some(30),
            lock_network_for_tests: true,
            ..PrVerifyRequest::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(res.status, PrStatus::Verified);
    assert!(res.verified);
    assert!(res.network_locked_for_tests);
    assert!(res
        .pr_comment_markdown
        .contains("Outbound internet was blocked during test execution."));
    assert_eq!(
        requests(&server, "PUT", "/sandboxes/e2b-box/network")
            .await
            .len(),
        1
    );
    agent.shutdown().await;
}
