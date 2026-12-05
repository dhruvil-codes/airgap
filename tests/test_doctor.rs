use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

use airgap::{config::Config, doctor, gmi::http_client};
use serde_json::json;
use wiremock::{
    matchers::{header, method, path},
    Mock, MockServer, ResponseTemplate,
};

fn config(server: &MockServer) -> Config {
    let mut config = Config::from_values(BTreeMap::new()).unwrap();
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
async fn diagnostic_timeouts_run_concurrently_instead_of_waiting_twice() {
    let server = Arc::new(MockServer::start().await);
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(6))
                .set_body_json(json!({})),
        )
        .expect(2)
        .mount(&server)
        .await;
    let start = Instant::now();
    let report = doctor::check(&config(&server), &http_client().unwrap()).await;
    assert!(!report.maas_ok && !report.compute_ok);
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "three-second requests must run concurrently"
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
