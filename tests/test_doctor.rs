use std::{
    collections::BTreeMap,
    io::Read,
    sync::Arc,
    time::{Duration, Instant},
};

use airgap::{config::Config, doctor, gmi::http_client};
use serde_json::{json, Value};
use wiremock::{
    matchers::{header, method, path},
    Mock, MockServer, Request, ResponseTemplate,
};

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
fn config(server: &MockServer) -> Config {
    let mut config = Config::from_values(BTreeMap::from([(
        "AIRGAP_SANDBOX_BACKEND".into(),
        "agentbox".into(),
    )]))
    .unwrap();
    config.agentbox_base_url = server.uri();
    config.maas_base_url = server.uri();
    config.agentbox_key = Some("synthetic-compute".into());
    config.maas_key = Some("synthetic-inference".into());
    config
}

#[tokio::test]
async fn doctor_checks_both_scopes_and_requested_model_without_compute_creation() {
    let server = MockServer::start().await;
    let config = config(&server);
    Mock::given(method("GET"))
        .and(path("/models"))
        .and(header("authorization", "Bearer synthetic-inference"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"data":[{"id":config.model}]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/eligibility"))
        .and(header("authorization", "Bearer synthetic-compute"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"eligible":true})))
        .expect(1)
        .mount(&server)
        .await;
    let report = doctor::check(&config, &http_client().unwrap()).await;
    assert!(report.maas_ok && report.compute_ok && report.model_available);
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn missing_keys_and_rejected_or_missing_model_access_are_not_ready() {
    let server = MockServer::start().await;
    let mut config = config(&server);
    config.maas_key = None;
    config.agentbox_key = None;
    let report = doctor::check(&config, &http_client().unwrap()).await;
    assert!(!report.maas_ok && !report.compute_ok && !report.model_available);
    assert!(server.received_requests().await.unwrap().is_empty());
    config.maas_key = Some("synthetic-inference".into());
    config.agentbox_key = Some("synthetic-compute".into());
    Mock::given(method("GET"))
        .and(path("/models"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data":[]})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/eligibility"))
        .respond_with(ResponseTemplate::new(403).set_body_string("private provider body"))
        .mount(&server)
        .await;
    let report = doctor::check(&config, &http_client().unwrap()).await;
    assert!(report.maas_ok && !report.model_available && !report.compute_ok);
    assert!(!format!("{report:?}").contains("private provider body"));
}

#[tokio::test]
async fn doctor_checks_the_instabox_key_without_starting_a_box() {
    for (status, ready) in [(200, true), (401, false)] {
        let server = MockServer::start().await;
        let mut config = Config::from_values(BTreeMap::from([(
            "AIRGAP_SANDBOX_BACKEND".into(),
            "instabox".into(),
        )]))
        .unwrap();
        config.instabox_api_url = server.uri();
        config.instabox_key = Some("synthetic-instabox".into());
        Mock::given(method("GET"))
            .and(path("/v1/machines"))
            .and(header("x-api-key", "synthetic-instabox"))
            .respond_with(ResponseTemplate::new(status).set_body_json(json!({"machines": []})))
            .expect(1)
            .mount(&server)
            .await;
        let report = doctor::check(&config, &http_client().unwrap()).await;
        assert_eq!(report.compute_ok, ready);
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn diagnostic_timeouts_run_concurrently_instead_of_waiting_twice() {
    let server = Arc::new(MockServer::start().await);
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_json(json!({})),
        )
        .expect(2)
        .mount(&server)
        .await;
    let start = Instant::now();
    let report = doctor::check(&config(&server), &http_client().unwrap()).await;
    assert!(!report.maas_ok && !report.compute_ok);
    assert!(
        start.elapsed() < Duration::from_secs(15),
        "ten-second timeouts must run concurrently"
    );
}

#[test]
fn update_check_compares_release_versions() {
    assert!(doctor::is_newer("0.3.2", "0.3.1"));
    assert!(doctor::is_newer("1.0.0", "0.9.9"));
    assert!(doctor::is_newer("0.10.0", "0.9.0"));
    assert!(!doctor::is_newer("0.3.1", "0.3.1"));
    assert!(!doctor::is_newer("0.3.0", "0.3.1"));
    assert!(!doctor::is_newer("garbage", "0.3.1"));
    assert!(!doctor::is_newer("0.3", "0.3.1"));
}

#[tokio::test]
async fn latest_version_prefers_npm_and_falls_back_to_github_releases() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/npm"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"version":"9.8.7"})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/gh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"tag_name":"v9.9.9"})))
        .mount(&server)
        .await;
    let client = http_client().unwrap();
    let npm = format!("{}/npm", server.uri());
    let gh = format!("{}/gh", server.uri());
    let missing = format!("{}/missing", server.uri());
    assert_eq!(
        doctor::latest_version(&client, &npm, &gh).await.as_deref(),
        Some("9.8.7")
    );
    assert_eq!(
        doctor::latest_version(&client, &missing, &gh)
            .await
            .as_deref(),
        Some("9.9.9")
    );
    assert_eq!(
        doctor::latest_version(&client, &missing, &missing).await,
        None
    );
    assert_eq!(
        doctor::update_status(&client, true).await,
        doctor::Update::Skipped
    );
}

#[test]
fn honeypot_status_lines_are_plain_english() {
    use airgap::honeypot::{guarding, state_label};
    assert_eq!(state_label(0), "OFF -> run airgap setup");
    assert_eq!(state_label(1), "ON (1 trap token)");
    assert_eq!(state_label(3), "ON (3 trap tokens)");
    assert_eq!(
        guarding(&["Claude Code", "Droid"]),
        "uploads, sandbox logs, Claude Code & Droid"
    );
    assert_eq!(guarding(&[]), "uploads, sandbox logs");
}

/// One cold AgentBox run: workspace setup succeeds and the probe command gets `reply`.
async fn probe_provider(server: &MockServer, reply: ResponseTemplate) {
    probe_provider_with_delete(server, reply, ResponseTemplate::new(204)).await;
}

async fn probe_provider_with_delete(
    server: &MockServer,
    reply: ResponseTemplate,
    delete_reply: ResponseTemplate,
) {
    Mock::given(method("GET"))
        .and(path("/deployments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/deployments"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"slug":"probe-agent","template_build_status":"ready"})),
        )
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/deployments/probe-agent/tasks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_id":"probe-box"})))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tasks/probe-box"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_status":"running"})))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/tasks/probe-box/files"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/tasks/probe-box/executions"))
        .respond_with(move |request: &Request| {
            let body: Value = request.body_json().unwrap();
            if body["command"].as_str().unwrap().starts_with("mkdir -p") {
                ResponseTemplate::new(200).set_body_json(
                    json!({"execution_id":"setup","status":"completed","exit_code":0,"stdout":"","stderr":""}),
                )
            } else {
                reply.clone()
            }
        })
        .mount(server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/tasks/probe-box"))
        .respond_with(delete_reply)
        .expect(1)
        .mount(server)
        .await;
}

fn probe_output(stdout: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(
        json!({"execution_id":"run","status":"completed","exit_code":0,"stdout":stdout,"stderr":""}),
    )
}

#[tokio::test]
async fn execution_probe_runs_a_command_through_the_sandbox_run_path() {
    let server = MockServer::start().await;
    probe_provider(&server, probe_output("42\nairgap-exec-ok\n")).await;
    doctor::execution_probe(Arc::new(config(&server)))
        .await
        .unwrap();
    let requests = server.received_requests().await.unwrap();
    let script = requests
        .iter()
        .find(|r| {
            r.url.path() == "/tasks/probe-box/files"
                && r.url
                    .query_pairs()
                    .any(|(key, value)| key == "path" && value == "/tmp/airgap-cmd.tar.gz")
        })
        .map(archived_script)
        .unwrap();
    assert!(script.contains("echo airgap-exec-ok"), "{script}");
    for request in &requests {
        assert!(!String::from_utf8_lossy(&request.body).contains("airgap-exec-ok"));
    }
}

#[tokio::test]
async fn execution_probe_fails_on_a_rejected_execution_or_missing_marker() {
    let server = MockServer::start().await;
    probe_provider(&server, ResponseTemplate::new(403)).await;
    let error = doctor::execution_probe(Arc::new(config(&server)))
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("HTTP 403"), "{error:#}");

    let server = MockServer::start().await;
    probe_provider(&server, probe_output("42\n")).await;
    let error = doctor::execution_probe(Arc::new(config(&server)))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("probe command"), "{error:#}");

    let server = MockServer::start().await;
    probe_provider_with_delete(
        &server,
        probe_output("42\nairgap-exec-ok\n"),
        ResponseTemplate::new(403),
    )
    .await;
    let error = doctor::execution_probe(Arc::new(config(&server)))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("remote cleanup failed"),
        "{error:#}"
    );
}
