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
async fn metadata_lookups_overlap_within_bounds_and_preserve_order() {
    use axum::{http::Uri, routing::get, Json, Router};
    use std::sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        Arc,
    };
    use tokio::time::{sleep, timeout, Duration};

    let peak = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(tokio::sync::Barrier::new(4));
    let handler = {
        let peak = peak.clone();
        move |uri: Uri| {
            let (active, peak, gate) = (active.clone(), peak.clone(), gate.clone());
            async move {
                peak.fetch_max(active.fetch_add(1, SeqCst) + 1, SeqCst);
                let index: usize = uri.path().rsplit('-').next().unwrap().parse().unwrap();
                if index < 4 {
                    gate.wait().await;
                }
                if index == 0 {
                    sleep(Duration::from_millis(25)).await;
                }
                active.fetch_sub(1, SeqCst);
                Json(json!({"time":{"created":days_ago(1)},"summary":format!("item-{index}")}))
            }
        }
    };
    let packages: std::collections::BTreeMap<_, _> =
        (0..8).map(|i| (format!("item-{i}"), "1.0.0")).collect();
    let results: Vec<_> = (0..8)
        .map(|i| json!({"vulns":[{"id":format!("ADV-{i}")}]}))
        .collect();
    let app = Router::new()
        .route(
            "/v1/querybatch",
            axum::routing::post(|| async move { Json(json!({"results":results})) }),
        )
        .fallback(get(handler));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    for reputation in [true, false] {
        let mut input = request(
            ManifestType::Npm,
            &json!({"dependencies":packages}).to_string(),
            reputation,
        );
        input.osv = !reputation;
        let client = http_client().unwrap();
        let result = timeout(
            Duration::from_secs(3),
            audit_online(&client, &url, &url, input),
        )
        .await
        .expect("first four independent requests did not overlap")
        .unwrap();
        assert_eq!(peak.swap(0, SeqCst), 4);
        assert_eq!(result.flagged_scripts.len(), 8);
        for (i, flag) in result.flagged_scripts.iter().enumerate() {
            assert!(flag.contains(&format!("item-{i}")));
        }
    }
    task.abort();
}

#[tokio::test]
async fn reputation_reports_first_package_error_even_if_it_finishes_last() {
    let server = MockServer::start().await;
    for (name, code, delay) in [("/first", 503, 50), ("/second", 500, 0)] {
        Mock::given(method("GET"))
            .and(path(name))
            .respond_with(
                ResponseTemplate::new(code).set_delay(std::time::Duration::from_millis(delay)),
            )
            .mount(&server)
            .await;
    }
    let input = request(
        ManifestType::Npm,
        r#"{"dependencies":{"second":"1.0.0","first":"1.0.0"}}"#,
        true,
    );
    let error = audit_online(&http_client().unwrap(), &server.uri(), &server.uri(), input)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("/first returned HTTP 503"));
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
