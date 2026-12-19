use std::{
    collections::BTreeMap,
    io::Read,
    sync::{Arc, Mutex},
};

use airgap::tools::sandbox::{run, SandboxRequest};
use airgap::{
    config::Config,
    gmi::{
        agentbox::{AgentBox, Files, KEPT_LIFETIME_SECS},
        http_client,
    },
};
use serde_json::{json, Value};
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, Request, ResponseTemplate,
};

const IMAGE: &str = "docker.io/library/rust:1-bookworm";

fn agentbox(server: &MockServer) -> AgentBox {
    let mut config = Config::from_values(BTreeMap::new()).unwrap();
    // Loopback HTTP is injected only by test code, never accepted by env discovery.
    config.agentbox_base_url = server.uri();
    config.agentbox_key = Some("test-compute-key".into());
    AgentBox::new(http_client().unwrap(), Arc::new(config))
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

fn is_command_script(request: &Request) -> bool {
    request
        .url
        .query_pairs()
        .any(|(key, value)| key == "path" && value == COMMAND_ARCHIVE)
}

/// A provider whose executions finish immediately; commands containing `fail-run` get HTTP 500.
/// User commands run as `RUN_COMMAND_SCRIPT`, so they are matched in the most recently
/// uploaded command script.
async fn provider(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/deployments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/deployments"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"slug":"test-agent","template_build_status":"ready"})),
        )
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/deployments/test-agent/tasks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_id":"test-box"})))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tasks/test-box"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_status":"running"})))
        .mount(server)
        .await;
    let script = Arc::new(Mutex::new(String::new()));
    let recorded = script.clone();
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/files"))
        .respond_with(move |request: &Request| {
            if is_command_script(request) {
                *recorded.lock().unwrap() = archived_script(request);
            }
            ResponseTemplate::new(200).set_body_json(json!([]))
        })
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/executions"))
        .respond_with(move |request: &Request| {
            let body: Value = request.body_json().unwrap();
            let mut command = body["command"].as_str().unwrap().to_owned();
            if command == RUN_COMMAND_SCRIPT {
                command = script.lock().unwrap().clone();
            }
            if command.contains("fail-run") {
                ResponseTemplate::new(500)
            } else {
                ResponseTemplate::new(200).set_body_json(
                    json!({"execution_id":"run","status":"completed","exit_code":0,"stdout":"done"}),
                )
            }
        })
        .mount(server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/tasks/test-box"))
        .respond_with(ResponseTemplate::new(204))
        .mount(server)
        .await;
}

async fn count(server: &MockServer, verb: &str, url: &str) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.method.as_str() == verb && r.url.path() == url)
        .count()
}

async fn last_command(server: &MockServer) -> String {
    let requests = server.received_requests().await.unwrap();
    let request = requests
        .iter()
        .rev()
        .find(|r| r.method.as_str() == "POST" && r.url.path() == "/tasks/test-box/executions")
        .unwrap();
    let body: Value = request.body_json().unwrap();
    body["command"].as_str().unwrap().to_owned()
}

/// (archive uploads, command-script uploads)
async fn uploads(server: &MockServer) -> (usize, usize) {
    let requests = server.received_requests().await.unwrap();
    let files: Vec<&Request> = requests
        .iter()
        .filter(|r| r.method.as_str() == "POST" && r.url.path() == "/tasks/test-box/files")
        .collect();
    let scripts = files.iter().filter(|r| is_command_script(r)).count();
    (files.len() - scripts, scripts)
}

async fn last_script(server: &MockServer) -> String {
    let requests = server.received_requests().await.unwrap();
    let request = requests
        .iter()
        .rev()
        .find(|r| is_command_script(r))
        .unwrap();
    archived_script(request)
}

#[tokio::test]
async fn cli_session_reuses_one_vm_and_deletes_it_on_eof_or_error() {
    for second in ["cargo test", "fail-run"] {
        let server = MockServer::start().await;
        provider(&server).await;
        let agent = agentbox(&server);
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.send(Ok(second.to_string())).await.unwrap();
        drop(tx);
        let result = airgap::exec::run_session(
            &agent,
            airgap::tools::snapshot::Snapshot::new(Files::new()).unwrap(),
            "cargo fetch".into(),
            IMAGE.into(),
            60,
            rx,
        )
        .await;
        assert_eq!(result.is_ok(), second == "cargo test", "{result:?}");
        assert_eq!(
            count(&server, "POST", "/deployments/test-agent/tasks").await,
            1
        );
        assert_eq!(count(&server, "DELETE", "/tasks/test-box").await, 1);
        assert!(last_script(&server).await.contains(second));
        agent.shutdown().await;
    }
}

#[tokio::test]
async fn cli_session_preserves_tripwire_error_and_exit_code_on_close_failure() {
    let canary = "0123456789abcdef0123456789abcdef";
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/deployments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/deployments"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"slug":"test-agent","template_build_status":"ready"})),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/deployments/test-agent/tasks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_id":"test-box"})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tasks/test-box"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_status":"running"})))
        .mount(&server)
        .await;
    let script = Arc::new(Mutex::new(String::new()));
    let recorded = script.clone();
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/files"))
        .respond_with(move |request: &Request| {
            if is_command_script(request) {
                *recorded.lock().unwrap() = archived_script(request);
            }
            ResponseTemplate::new(200).set_body_json(json!([]))
        })
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/executions"))
        .respond_with(move |request: &Request| {
            let body: Value = request.body_json().unwrap();
            let mut command = body["command"].as_str().unwrap().to_owned();
            if command == RUN_COMMAND_SCRIPT {
                command = script.lock().unwrap().clone();
            }
            if command.contains("leak-canary") {
                ResponseTemplate::new(200).set_body_json(
                    json!({"execution_id":"run","status":"completed","exit_code":0,"stdout":canary}),
                )
            } else {
                ResponseTemplate::new(200).set_body_json(
                    json!({"execution_id":"run","status":"completed","exit_code":0,"stdout":"ok"}),
                )
            }
        })
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/tasks/test-box"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    // 1. Follow-up honeytoken tripwire must not be replaced by "unknown or expired sandbox_id".
    let agent = agentbox(&server).with_honeytokens(Arc::new(airgap::honeypot::Honeytokens::new(
        vec![canary.into()],
        true,
    )));
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    tx.send(Ok("leak-canary".into())).await.unwrap();
    drop(tx);
    let err = airgap::exec::run_session(
        &agent,
        airgap::tools::snapshot::Snapshot::new(Files::new()).unwrap(),
        "cargo fetch".into(),
        IMAGE.into(),
        60,
        rx,
    )
    .await
    .unwrap_err();
    assert!(airgap::honeypot::is_tripwire(&err), "{err}");

    // 2. A failing DELETE must not discard a completed command's exit code.
    let (_tx, rx) = tokio::sync::mpsc::channel(1);
    drop(_tx);
    let code = airgap::exec::run_session(
        &agent,
        airgap::tools::snapshot::Snapshot::new(Files::new()).unwrap(),
        "cargo fetch".into(),
        IMAGE.into(),
        60,
        rx,
    )
    .await
    .unwrap();
    assert_eq!(code, 0);
    agent.shutdown().await;
}

fn dir_request(
    keep_alive_secs: Option<u64>,
    sandbox_id: Option<String>,
    include_binary: Option<bool>,
) -> SandboxRequest {
    SandboxRequest {
        max_output_chars: None,
        repeat: None,
        seed: None,
        command: "cargo test".into(),
        files: None,
        dir: Some(".".into()),
        git_ref: None,
        image: Some(IMAGE.into()),
        timeout_secs: Some(60),
        keep_alive_secs,
        sandbox_id,
        network: None,
        include_binary,
        replay: None,
        setup_command: None,
        lock_network_after_setup: None,
    }
}

/// Raw bytes of `name` in each workspace archive upload, in order; `None` when it is missing.
async fn uploaded_file(server: &MockServer, name: &str) -> Vec<Option<Vec<u8>>> {
    let requests = server.received_requests().await.unwrap();
    requests
        .iter()
        .filter(|r| {
            r.method.as_str() == "POST"
                && r.url.path() == "/tasks/test-box/files"
                && !is_command_script(r)
        })
        .map(|request| {
            let body = &request.body;
            let start = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let end = body.windows(4).rposition(|w| w == b"\r\n--").unwrap();
            let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&body[start..end]));
            archive.entries().unwrap().find_map(|entry| {
                let mut entry = entry.unwrap();
                let path = entry.path().unwrap().to_string_lossy().into_owned();
                path.ends_with(name).then(|| {
                    let mut bytes = Vec::new();
                    entry.read_to_end(&mut bytes).unwrap();
                    bytes
                })
            })
        })
        .collect()
}

#[tokio::test]
async fn run_uploads_directory_snapshots_with_binary_files_to_new_kept_and_reused_sandboxes() {
    const FIXTURE: [u8; 4] = [0, 159, 146, 150];
    let server = MockServer::start().await;
    provider(&server).await;
    let agentbox = agentbox(&server);
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(temp.path().join("fixture.bin"), FIXTURE).unwrap();
    let previous = std::env::current_dir().unwrap();
    std::env::set_current_dir(temp.path()).unwrap();
    let results = async {
        let kept = run(&agentbox, dir_request(Some(120), None, None), 60).await?;
        let id = kept.sandbox.as_ref().unwrap().sandbox_id.clone();
        let reused = run(&agentbox, dir_request(None, Some(id), None), 60).await?;
        let skipped = run(&agentbox, dir_request(None, None, Some(false)), 60).await?;
        anyhow::Ok((kept, reused, skipped))
    }
    .await;
    std::env::set_current_dir(previous).unwrap();
    let (kept, reused, skipped) = results.unwrap();
    assert_eq!(kept.execution.exit_code, 0);
    assert!(kept.sandbox.is_some() && reused.sandbox.is_some());
    assert_eq!(
        kept.manifest.snapshot_file_paths,
        ["fixture.bin", "main.rs"]
    );
    assert_eq!(
        kept.manifest.snapshot_total_bytes,
        20 + "fixture.bin".len() + 4
    );
    assert_eq!(kept.manifest.skipped_binary_count, 0);
    assert_eq!(reused.manifest.snapshot_file_count, 2);
    assert_eq!(skipped.manifest.snapshot_file_paths, ["main.rs"]);
    assert_eq!(skipped.manifest.snapshot_total_bytes, 20);
    assert_eq!(skipped.manifest.skipped_binary_files, ["fixture.bin"]);
    assert_eq!(
        uploaded_file(&server, "fixture.bin").await,
        [Some(FIXTURE.to_vec()), Some(FIXTURE.to_vec()), None]
    );
    assert_eq!(count(&server, "DELETE", "/tasks/test-box").await, 1);
    agentbox
        .close_kept(&kept.sandbox.unwrap().sandbox_id)
        .await
        .unwrap();
    agentbox.shutdown().await;
}

#[tokio::test]
async fn include_binary_is_rejected_for_inline_files_and_empty_runs() {
    let server = MockServer::start().await;
    let agentbox = agentbox(&server);
    for files in [Some(files("a.txt")), None] {
        let request = SandboxRequest {
            dir: None,
            files,
            ..dir_request(None, None, Some(true))
        };
        let error = run(&agentbox, request, 60).await.err().unwrap().to_string();
        assert!(
            error.contains("include_binary applies only to dir and git_ref"),
            "{error}"
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

fn files(path: &str) -> Files {
    Files::from([(path.to_owned(), "content\n".to_owned())])
}

#[tokio::test]
async fn kept_sandbox_survives_runs_is_owner_scoped_and_closes() {
    let server = MockServer::start().await;
    provider(&server).await;
    let agentbox = agentbox(&server);

    let (execution, kept) = agentbox
        .start_kept(
            "echo one".into(),
            files("a.txt"),
            Some(IMAGE.into()),
            60,
            120,
        )
        .await
        .unwrap();
    assert_eq!(execution.exit_code, 0);
    assert!(kept.sandbox_id.starts_with("sbx_") && kept.sandbox_id.len() > 20);
    assert_eq!((kept.image.as_str(), kept.keep_alive_secs), (IMAGE, 120));
    assert_eq!(count(&server, "DELETE", "/tasks/test-box").await, 0);
    let launch = server.received_requests().await.unwrap();
    let launch: Value = launch
        .iter()
        .find(|r| r.url.path() == "/deployments/test-agent/tasks")
        .unwrap()
        .body_json()
        .unwrap();
    assert_eq!(launch["timeout_seconds"], KEPT_LIFETIME_SECS);

    let id = kept.sandbox_id.clone();
    let (_, kept) = agentbox
        .reuse_kept(&id, "echo two".into(), Files::new(), None, 60, Some(300))
        .await
        .unwrap();
    assert_eq!(kept.keep_alive_secs, 300);
    assert_eq!(uploads(&server).await, (1, 2));
    assert_eq!(last_command(&server).await, RUN_COMMAND_SCRIPT);
    let script = last_script(&server).await;
    assert!(script.contains("cd /workspace") && script.contains("'echo two'"));
    agentbox
        .reuse_kept(
            &id,
            "echo three".into(),
            files("b.txt"),
            Some(IMAGE.into()),
            60,
            None,
        )
        .await
        .unwrap();
    assert_eq!(uploads(&server).await, (2, 3));
    assert_eq!(
        count(&server, "POST", "/deployments/test-agent/tasks").await,
        1
    );

    let image_change = agentbox
        .reuse_kept(
            &id,
            "ls".into(),
            Files::new(),
            Some("python:3.12".into()),
            60,
            None,
        )
        .await
        .unwrap_err();
    assert!(image_change.to_string().contains("keeps the image"));
    let owner_list = agentbox.list_kept();
    assert_eq!(owner_list.len(), 1);
    assert_eq!(owner_list[0].sandbox_id, id);
    assert_eq!(owner_list[0].image, IMAGE);
    assert!(!owner_list[0].busy);

    let stranger = agentbox.clone().with_owner("other-tenant");
    assert!(stranger.list_kept().is_empty());
    for error in [
        stranger
            .reuse_kept(&id, "ls".into(), Files::new(), None, 60, None)
            .await
            .unwrap_err(),
        stranger.close_kept(&id).await.unwrap_err(),
    ] {
        assert!(error.to_string().contains("unknown or expired"));
    }
    assert_eq!(count(&server, "DELETE", "/tasks/test-box").await, 0);

    agentbox.close_kept(&id).await.unwrap();
    assert!(agentbox.list_kept().is_empty());
    assert_eq!(count(&server, "DELETE", "/tasks/test-box").await, 1);
    assert!(agentbox
        .reuse_kept(&id, "ls".into(), Files::new(), None, 60, None)
        .await
        .is_err());
    assert!(agentbox.close_kept(&id).await.is_err());
}

#[tokio::test]
async fn kept_sandboxes_are_capped_per_owner_and_deleted_on_shutdown() {
    let server = MockServer::start().await;
    provider(&server).await;
    let agentbox = agentbox(&server);
    let start = |agentbox: AgentBox| async move {
        agentbox
            .start_kept("true".into(), Files::new(), Some(IMAGE.into()), 60, 600)
            .await
    };
    start(agentbox.clone()).await.unwrap();
    start(agentbox.clone()).await.unwrap();
    let error = start(agentbox.clone()).await.unwrap_err();
    assert!(error.to_string().contains("already open"), "{error}");
    start(agentbox.clone().with_owner("second-owner"))
        .await
        .unwrap();
    for bad in [30, 1801] {
        assert!(agentbox
            .start_kept("true".into(), Files::new(), None, 60, bad)
            .await
            .is_err());
    }
    assert_eq!(count(&server, "DELETE", "/tasks/test-box").await, 0);
    agentbox.shutdown().await;
    assert_eq!(count(&server, "DELETE", "/tasks/test-box").await, 3);
}

#[tokio::test]
async fn failed_start_deletes_the_vm_and_failed_reuse_keeps_it_open() {
    let server = MockServer::start().await;
    provider(&server).await;
    let agentbox = agentbox(&server);
    let error = agentbox
        .start_kept("fail-run".into(), Files::new(), Some(IMAGE.into()), 60, 120)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("HTTP 500"), "{error}");
    assert_eq!(count(&server, "DELETE", "/tasks/test-box").await, 1);

    let (_, kept) = agentbox
        .start_kept("true".into(), Files::new(), Some(IMAGE.into()), 60, 120)
        .await
        .unwrap();
    let error = agentbox
        .reuse_kept(
            &kept.sandbox_id,
            "fail-run".into(),
            Files::new(),
            None,
            60,
            None,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("still open"), "{error}");
    assert_eq!(count(&server, "DELETE", "/tasks/test-box").await, 1);
    agentbox.close_kept(&kept.sandbox_id).await.unwrap();
    assert_eq!(count(&server, "DELETE", "/tasks/test-box").await, 2);
}
