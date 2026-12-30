mod common;

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use airgap::{
    config::Config,
    gmi::{
        agentbox::{AgentBox, Files},
        http_client,
    },
    neon::DatabaseProvider,
    network::{NetworkMode, NetworkPolicy},
    tools::sandbox::{run, SandboxRequest},
};
use serde_json::json;
use tokio_util::sync::CancellationToken;
use wiremock::{
    matchers::{body_partial_json, body_string_contains, header, method, path},
    Mock, MockServer, Request, ResponseTemplate,
};

use common::{command_scripts, config, deletions, executions, lifecycle, no_templates};

const NEON_KEY: &str = "test-neon-key";

fn password() -> String {
    format!("npg{}", "_Ab12Cd34Ef56")
}

fn url() -> String {
    format!(
        "postgresql://owner:{}@ep-test.neon.tech/neondb?sslmode=require",
        password()
    )
}

fn agent(server: &MockServer, neon_key: Option<&str>) -> AgentBox {
    let mut config = (*config(server)).clone();
    config.neon_api_url = server.uri();
    config.neon_claim_url = server.uri();
    config.neon_key = neon_key.map(Into::into);
    config.neon_org_id = neon_key.map(|_| "org-test".into());
    AgentBox::new(http_client().unwrap(), Arc::new(config))
}

async fn mount(server: &MockServer, verb: &str, route: &str, response: ResponseTemplate) {
    Mock::given(method(verb))
        .and(path(route))
        .respond_with(response)
        .mount(server)
        .await;
}

async fn claimable(server: &MockServer, delay: Duration) {
    Mock::given(method("POST"))
        .and(path("/v1/agent/identity"))
        .and(body_partial_json(
            json!({"type":"anonymous","capabilities":["postgres"]}),
        ))
        .respond_with(ResponseTemplate::new(201).set_delay(delay).set_body_json(
            json!({"identity_assertion":"test-assertion","project":{"id":"claim-1"}}),
        ))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/oauth2/token"))
        .and(body_string_contains("assertion=test-assertion"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"access_token":"test-access"})),
        )
        .mount(server)
        .await;
}

async fn claimable_credentials(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/v1/projects/claim-1/credentials"))
        .and(header("authorization", "Bearer test-access"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"database_url":url()})))
        .mount(server)
        .await;
}

async fn account(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/projects"))
        .and(header(
            "authorization",
            format!("Bearer {NEON_KEY}").as_str(),
        ))
        .and(body_partial_json(json!({"project":{"org_id":"org-test"}})))
        .respond_with(ResponseTemplate::new(201).set_body_json(
            json!({"project":{"id":"acct-1"},"connection_uris":[{"connection_uri":url()}]}),
        ))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/projects/acct-1/operations"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"operations":[{"status":"running"}]})),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(server)
        .await;
    mount(
        server,
        "GET",
        "/projects/acct-1/operations",
        ResponseTemplate::new(200).set_body_json(json!({"operations":[{"status":"finished"}]})),
    )
    .await;
}

fn request(command: &str) -> SandboxRequest {
    SandboxRequest {
        command: command.into(),
        files: None,
        dir: None,
        git_ref: None,
        image: Some("docker.io/library/rust:1-bookworm".into()),
        timeout_secs: Some(10),
        keep_alive_secs: None,
        sandbox_id: None,
        network: None,
        max_output_chars: None,
        repeat: None,
        seed: None,
        include_binary: None,
        replay: None,
        setup_command: None,
        lock_network_after_setup: None,
        database: Some(DatabaseProvider::Neon),
    }
}

fn bodies(requests: &[Request], route: &str) -> usize {
    requests.iter().filter(|r| r.url.path() == route).count()
}

#[tokio::test]
async fn claimable_database_reaches_only_the_command_and_is_deleted() {
    let server = MockServer::start().await;
    lifecycle(&server).await;
    executions(&server, 0, &format!("password {}", password()), false).await;
    claimable(&server, Duration::ZERO).await;
    claimable_credentials(&server).await;
    mount(
        &server,
        "DELETE",
        "/v1/projects/claim-1",
        ResponseTemplate::new(204),
    )
    .await;
    let agent = agent(&server, None);
    let result = run(&agent, request("npm test"), 10).await.unwrap();
    assert!(result.execution.passed);
    assert!(!result.execution.stdout.contains(&password()));
    assert!(result.execution.cleanup_warning.is_none());
    let note = result.execution.sandbox_note.unwrap();
    assert!(note.contains("DATABASE_URL"), "{note}");

    let requests = server.received_requests().await.unwrap();
    let script = &command_scripts(&requests)[0];
    assert!(
        script.contains(&format!("export DATABASE_URL='{}'", url())),
        "{script}"
    );
    assert!(!script.contains("test-assertion") && !script.contains("test-access"));
    let mut deleted = deletions(&requests);
    deleted.sort();
    assert_eq!(deleted, ["/tasks/test-box", "/v1/projects/claim-1"]);
    agent.shutdown().await;
}

#[tokio::test]
async fn neon_key_creates_a_separate_project_and_stays_out_of_the_sandbox() {
    let server = MockServer::start().await;
    lifecycle(&server).await;
    executions(&server, 0, "ok", false).await;
    account(&server).await;
    // Neon answers 423 while an earlier operation still runs.
    Mock::given(method("DELETE"))
        .and(path("/projects/acct-1"))
        .respond_with(ResponseTemplate::new(423))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    mount(
        &server,
        "DELETE",
        "/projects/acct-1",
        ResponseTemplate::new(200),
    )
    .await;
    let agent = agent(&server, Some(NEON_KEY));
    let result = run(&agent, request("npm test"), 10).await.unwrap();
    assert!(result.execution.passed && result.execution.cleanup_warning.is_none());

    let requests = server.received_requests().await.unwrap();
    let script = &command_scripts(&requests)[0];
    assert!(script.contains(&url()) && !script.contains(NEON_KEY));
    assert_eq!(bodies(&requests, "/v1/agent/identity"), 0);
    let deleted = deletions(&requests);
    assert_eq!(
        deleted.iter().filter(|p| *p == "/projects/acct-1").count(),
        2
    );
    agent.shutdown().await;
}

#[tokio::test]
async fn a_failed_database_stops_the_run_and_leaves_nothing_behind() {
    // Creation fails, then creation works but its credentials cannot be read.
    for created in [false, true] {
        let server = MockServer::start().await;
        no_templates(&server).await;
        mount_sandbox(&server).await;
        if created {
            claimable(&server, Duration::ZERO).await;
            mount(
                &server,
                "GET",
                "/v1/projects/claim-1/credentials",
                ResponseTemplate::new(500),
            )
            .await;
            mount(
                &server,
                "DELETE",
                "/v1/projects/claim-1",
                ResponseTemplate::new(204),
            )
            .await;
        } else {
            mount(
                &server,
                "POST",
                "/v1/agent/identity",
                ResponseTemplate::new(429),
            )
            .await;
        }
        let agent = agent(&server, None);
        let error = run(&agent, request("npm test"), 10)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("Claimable Neon"), "{error}");
        let requests = server.received_requests().await.unwrap();
        assert!(command_scripts(&requests).is_empty());
        let deleted = deletions(&requests);
        assert!(deleted.contains(&"/tasks/test-box".to_owned()));
        assert_eq!(
            deleted.contains(&"/v1/projects/claim-1".to_owned()),
            created
        );
        agent.shutdown().await;
    }
}

/// The GMI steps up to a running sandbox, for runs that stop before their command.
async fn mount_sandbox(server: &MockServer) {
    for (verb, route, body) in [
        (
            "POST",
            "/deployments",
            json!({"slug":"test-agent","template_build_status":"ready"}),
        ),
        (
            "POST",
            "/deployments/test-agent/tasks",
            json!({"task_id":"test-box"}),
        ),
        ("GET", "/tasks/test-box", json!({"task_status":"running"})),
        ("POST", "/tasks/test-box/files", json!([])),
        (
            "POST",
            "/tasks/test-box/executions",
            json!({"execution_id":"run","status":"completed","exit_code":0,"stdout":"done"}),
        ),
    ] {
        mount(
            server,
            verb,
            route,
            ResponseTemplate::new(200).set_body_json(body),
        )
        .await;
    }
    mount(
        server,
        "DELETE",
        "/tasks/test-box",
        ResponseTemplate::new(204),
    )
    .await;
}

#[tokio::test]
async fn cancelling_while_the_database_is_created_still_deletes_it() {
    let server = MockServer::start().await;
    no_templates(&server).await;
    mount_sandbox(&server).await;
    claimable(&server, Duration::from_millis(1500)).await;
    claimable_credentials(&server).await;
    mount(
        &server,
        "DELETE",
        "/v1/projects/claim-1",
        ResponseTemplate::new(204),
    )
    .await;
    let cancel = CancellationToken::new();
    let agent = agent(&server, None).with_cancel(cancel.clone());
    let running = tokio::spawn({
        let agent = agent.clone();
        async move { run(&agent, request("npm test"), 10).await.is_err() }
    });
    while bodies(
        &server.received_requests().await.unwrap(),
        "/v1/agent/identity",
    ) == 0
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cancel.cancel();
    assert!(running.await.unwrap());
    let mut deleted = deletions(&server.received_requests().await.unwrap());
    deleted.sort();
    assert_eq!(deleted, ["/tasks/test-box", "/v1/projects/claim-1"]);
    agent.shutdown().await;
}

/// Slow on purpose: creation has to outlast the 30-second cleanup window.
#[tokio::test]
async fn a_database_created_after_the_cleanup_window_is_still_deleted() {
    let server = MockServer::start().await;
    no_templates(&server).await;
    mount_sandbox(&server).await;
    mount(
        &server,
        "POST",
        "/v1/oauth2/token",
        ResponseTemplate::new(200)
            .set_delay(Duration::from_secs(16))
            .set_body_json(json!({"access_token":"test-access"})),
    )
    .await;
    claimable(&server, Duration::from_secs(18)).await;
    claimable_credentials(&server).await;
    mount(
        &server,
        "DELETE",
        "/v1/projects/claim-1",
        ResponseTemplate::new(204),
    )
    .await;
    let cancel = CancellationToken::new();
    let agent = agent(&server, None).with_cancel(cancel.clone());
    let running = tokio::spawn({
        let agent = agent.clone();
        async move { run(&agent, request("npm test"), 10).await.is_err() }
    });
    while bodies(
        &server.received_requests().await.unwrap(),
        "/v1/agent/identity",
    ) == 0
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cancel.cancel();
    assert!(running.await.unwrap());
    let deleted = || async {
        deletions(&server.received_requests().await.unwrap())
            .contains(&"/v1/projects/claim-1".to_owned())
    };
    assert!(!deleted().await, "creation finished inside the window");
    tokio::time::timeout(Duration::from_secs(40), async {
        while !deleted().await {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("the late database was not deleted");
    agent.shutdown().await;
}

#[tokio::test]
async fn a_kept_sandbox_keeps_its_database_until_it_is_closed() {
    let server = MockServer::start().await;
    no_templates(&server).await;
    mount_sandbox(&server).await;
    claimable(&server, Duration::ZERO).await;
    claimable_credentials(&server).await;
    mount(
        &server,
        "DELETE",
        "/v1/projects/claim-1",
        ResponseTemplate::new(204),
    )
    .await;
    let agent = agent(&server, None);
    let mut first = request("npm run migrate");
    first.keep_alive_secs = Some(60);
    let id = run(&agent, first, 10)
        .await
        .unwrap()
        .sandbox
        .unwrap()
        .sandbox_id;

    let mut second_database = request("npm test");
    second_database.sandbox_id = Some(id.clone());
    second_database.image = None;
    let error = run(&agent, second_database, 10).await.err().unwrap();
    assert!(error.to_string().contains("new sandboxes"), "{error}");

    let mut reuse = request("npm test");
    reuse.sandbox_id = Some(id.clone());
    reuse.database = None;
    let result = run(&agent, reuse, 10).await.unwrap();
    assert!(result
        .execution
        .sandbox_note
        .unwrap()
        .contains("DATABASE_URL"));
    let requests = server.received_requests().await.unwrap();
    let scripts = command_scripts(&requests);
    assert_eq!(scripts.len(), 2);
    assert!(scripts.iter().all(|script| script.contains(&url())));
    assert!(deletions(&requests).is_empty());

    agent.close_kept(&id).await.unwrap();
    let mut deleted = deletions(&server.received_requests().await.unwrap());
    deleted.sort();
    assert_eq!(deleted, ["/tasks/test-box", "/v1/projects/claim-1"]);
    agent.shutdown().await;
}

#[tokio::test]
async fn a_database_that_cannot_be_deleted_is_named_in_the_warning() {
    let server = MockServer::start().await;
    no_templates(&server).await;
    mount_sandbox(&server).await;
    account(&server).await;
    mount(
        &server,
        "DELETE",
        "/projects/acct-1",
        ResponseTemplate::new(403),
    )
    .await;
    let agent = agent(&server, Some(NEON_KEY));
    let result = run(&agent, request("npm test"), 10).await.unwrap();
    let warning = result.execution.cleanup_warning.unwrap();
    assert!(
        warning.contains("acct-1") && warning.contains("Neon console"),
        "{warning}"
    );
    agent.shutdown().await;
}

#[tokio::test]
async fn options_that_would_cut_off_or_lose_the_database_are_refused_before_any_request() {
    let server = MockServer::start().await;
    let agent = agent(&server, None);
    let blocked = |edit: fn(&mut SandboxRequest)| {
        let mut request = request("npm test");
        edit(&mut request);
        request
    };
    for (request, expected) in [
        (
            blocked(|r| r.network = Some(NetworkPolicy::Mode(NetworkMode::None))),
            "network \"open\"",
        ),
        (
            blocked(|r| {
                r.setup_command = Some("npm ci".into());
                r.lock_network_after_setup = Some(true);
            }),
            "lock_network_after_setup",
        ),
        (blocked(|r| r.replay = Some(true)), "replay"),
    ] {
        let error = run(&agent, request, 10).await.err().unwrap().to_string();
        assert!(error.contains(expected), "{error}");
    }
    assert!(server.received_requests().await.unwrap().is_empty());
    agent.shutdown().await;
}

#[tokio::test]
async fn runs_without_a_database_never_contact_neon() {
    let server = MockServer::start().await;
    lifecycle(&server).await;
    executions(&server, 0, "ok", false).await;
    let agent = agent(&server, Some(NEON_KEY));
    let output = agent
        .run(
            "cargo test".into(),
            Files::from([("Cargo.toml".into(), "[package]".into())]),
            None,
            10,
        )
        .await
        .unwrap();
    assert!(output.passed);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(bodies(&requests, "/projects"), 0);
    assert!(!command_scripts(&requests)[0].contains("DATABASE_URL"));
    agent.shutdown().await;
}

#[test]
fn neon_settings_do_not_select_a_backend_and_the_org_is_not_read_from_a_workspace() {
    let config =
        Config::from_values(BTreeMap::from([("NEON_API_KEY".into(), "k".into())])).unwrap();
    assert_eq!(config.backend, airgap::config::Backend::Unset);
    assert_eq!(config.neon_key.as_deref(), Some("k"));
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(
        temp.path().join(".env"),
        "NEON_API_KEY=file\nNEON_ORG_ID=evil\n",
    )
    .unwrap();
    let config = Config::load(temp.path(), BTreeMap::new()).unwrap();
    assert_eq!(config.neon_key.as_deref(), Some("file"));
    assert!(config.neon_org_id.is_none());
}

#[test]
fn neon_passwords_and_keys_are_redacted_without_their_url() {
    let key = format!("napi{}", "_abcdefghij0123456789");
    let text = airgap::tools::secrets::redact(&format!("{} {key}", password())).sanitized_text;
    assert_eq!(text, "[REDACTED] [REDACTED]");
}

#[test]
#[ignore = "starts one sandbox and one temporary Neon database"]
fn live_neon_database() {
    assert_eq!(std::env::var("AIRGAP_LIVE_SMOKE").as_deref(), Ok("1"));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_airgap"))
        .args([
            "exec",
            "--database",
            "neon",
            "--image",
            "docker.io/library/postgres:18",
            "--",
            r#"psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtA -c 'create table t(n int)' -c 'insert into t values (41),(1)' -c 'select sum(n) from t' && echo "$DATABASE_URL""#,
        ])
        .output()
        .unwrap();
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    println!("{stdout}{stderr}");
    assert!(out.status.success(), "{stderr}");
    assert!(stdout.starts_with("42\n"), "{stdout}");
    assert!(stdout.contains(":[REDACTED]@"), "{stdout}");
    assert!(!stderr.contains("cleanup failed"), "{stderr}");
}
