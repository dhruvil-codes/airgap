use airgap::{
    gmi::http_client,
    tools::supply::{
        audit_online, ManifestType, RiskScore, SupplyRequest, DEFAULT_NPM_REGISTRY_URL,
    },
};
use chrono::{TimeDelta, Utc};
use serde_json::{json, Value};
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

fn request(kind: ManifestType, content: &str, reputation: bool) -> SupplyRequest {
    SupplyRequest {
        manifest_type: kind,
        manifest_content: content.into(),
        osv: false,
        cargo_build_rs: None,
        reputation,
    }
}

fn days_ago(days: i64) -> String {
    (Utc::now() - TimeDelta::days(days)).to_rfc3339()
}

fn established(latest: &str) -> Value {
    json!({
        "dist-tags": {"latest": latest},
        "time": {"created": days_ago(900), "1.0.0": days_ago(400), latest: days_ago(100)},
        "versions": {
            "1.0.0": {"maintainers": [{"name": "alice"}]},
            latest: {"_npmUser": {"name": "alice"}, "maintainers": [{"name": "alice"}]}
        }
    })
}

#[tokio::test]
async fn reputation_flags_new_version_install_script_and_publisher_change() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/takeover-dep"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "dist-tags": {"latest": "1.0.1"},
            "time": {"created": days_ago(400), "1.0.0": days_ago(300), "1.0.1": days_ago(1)},
            "versions": {
                "1.0.0": {"maintainers": [{"name": "alice"}]},
                "1.0.1": {"_npmUser": {"name": "mallory"}, "scripts": {"postinstall": "node x.js"}}
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/@scope%2fsteady"))
        .respond_with(ResponseTemplate::new(200).set_body_json(established("1.2.0")))
        .expect(1)
        .mount(&server)
        .await;

    let result = audit_online(
        &http_client().unwrap(),
        "http://127.0.0.1:9",
        &server.uri(),
        request(
            ManifestType::Npm,
            r#"{"dependencies":{"takeover-dep":"1.0.1","@scope/steady":"^1.0.0","local":"file:../local"}}"#,
            true,
        ),
    )
    .await
    .unwrap();

    assert!(matches!(result.risk_score, RiskScore::High));
    let flags = &result.flagged_scripts;
    assert!(
        flags
            .iter()
            .any(|f| f == "npm takeover-dep@1.0.1: published 1 day ago (under 7 days)"),
        "{flags:?}"
    );
    assert!(
        flags
            .iter()
            .any(|f| f.contains("adds a postinstall install script that 1.0.0 did not have")),
        "{flags:?}"
    );
    assert!(
        flags
            .iter()
            .any(|f| f.contains("published by `mallory`, who did not maintain 1.0.0")),
        "{flags:?}"
    );
    assert!(
        !flags.iter().any(|f| f.contains("@scope/steady")),
        "{flags:?}"
    );
    assert!(
        result
            .limitations
            .contains("Reputation: 2 npm registry lookups."),
        "{}",
        result.limitations
    );
    assert!(
        result
            .limitations
            .contains("1 dependencies without a registry version"),
        "{}",
        result.limitations
    );
    assert!(
        result
            .limitations
            .contains("checked against the registry's latest tag"),
        "{}",
        result.limitations
    );
}

#[tokio::test]
async fn reputation_is_opt_in_and_npm_only() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let off = audit_online(
        &http_client().unwrap(),
        &server.uri(),
        &server.uri(),
        request(
            ManifestType::Npm,
            r#"{"dependencies":{"x":"1.0.0"}}"#,
            false,
        ),
    )
    .await
    .unwrap();
    assert!(matches!(off.risk_score, RiskScore::Low));
    assert!(!off.limitations.contains("Reputation"));

    let cargo = audit_online(
        &http_client().unwrap(),
        &server.uri(),
        &server.uri(),
        request(ManifestType::Cargo, "[package]\nname = \"demo\"\n", true),
    )
    .await
    .unwrap();
    assert!(cargo.limitations.contains("support npm package.json only"));
}

#[tokio::test]
async fn reputation_notes_missing_packages_and_fails_on_registry_errors() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/private-only"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/flaky"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;

    let missing = audit_online(
        &http_client().unwrap(),
        &server.uri(),
        &server.uri(),
        request(
            ManifestType::Npm,
            r#"{"dependencies":{"private-only":"1.0.0"}}"#,
            true,
        ),
    )
    .await
    .unwrap();
    assert!(matches!(missing.risk_score, RiskScore::Low));
    assert!(missing
        .limitations
        .contains("npm private-only was not found on the registry"));

    let error = audit_online(
        &http_client().unwrap(),
        &server.uri(),
        &server.uri(),
        request(
            ManifestType::Npm,
            r#"{"dependencies":{"flaky":"1.0.0"}}"#,
            true,
        ),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("npm registry GET /flaky returned HTTP 503"),
        "{error}"
    );
    assert!(error.contains("reputation: false"), "{error}");
}

#[tokio::test]
async fn reputation_skips_oversized_registry_documents() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/huge"))
        .respond_with(ResponseTemplate::new(200).set_body_string(" ".repeat(4 * 1024 * 1024 + 1)))
        .mount(&server)
        .await;

    let result = audit_online(
        &http_client().unwrap(),
        &server.uri(),
        &server.uri(),
        request(
            ManifestType::Npm,
            r#"{"dependencies":{"huge":"1.0.0"}}"#,
            true,
        ),
    )
    .await
    .unwrap();
    assert!(matches!(result.risk_score, RiskScore::Low));
    assert!(result
        .limitations
        .contains("npm huge has a registry document over 4 MiB"));
}

/// Live npm registry call; run with `cargo test --test test_supply_reputation -- --ignored`.
#[tokio::test]
#[ignore = "calls the public npm registry"]
async fn live_npm_registry_reputation_lookup() {
    let result = audit_online(
        &http_client().unwrap(),
        "https://api.osv.dev",
        DEFAULT_NPM_REGISTRY_URL,
        request(
            ManifestType::Npm,
            r#"{"dependencies":{"left-pad":"1.3.0"}}"#,
            true,
        ),
    )
    .await
    .unwrap();
    assert!(
        result
            .limitations
            .contains("Reputation: 1 npm registry lookups."),
        "{}",
        result.limitations
    );
}
