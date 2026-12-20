use airgap::{
    gmi::http_client,
    tools::supply::{audit_with_osv, ManifestType, RiskScore, SupplyRequest},
};
use serde_json::json;
use wiremock::{
    matchers::{body_partial_json, method, path},
    Mock, MockServer, ResponseTemplate,
};

fn request(kind: ManifestType, content: &str, osv: bool) -> SupplyRequest {
    SupplyRequest {
        manifest_type: kind,
        manifest_content: content.into(),
        osv,
        cargo_build_rs: None,
        reputation: false,
    }
}

#[tokio::test]
async fn osv_advisories_are_reported_with_severity() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_partial_json(json!({
            "queries": [{
                "package": {"name": "lodash", "ecosystem": "npm"},
                "version": "4.17.20"
            }]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{"vulns": [{"id": "GHSA-35jh-r3h4-6jhm", "modified": "2024-01-01T00:00:00Z"}]}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/vulns/GHSA-35jh-r3h4-6jhm"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "summary": "Prototype pollution in lodash",
            "database_specific": {"severity": "HIGH"}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let result = audit_with_osv(
        &http_client().unwrap(),
        &server.uri(),
        request(
            ManifestType::Npm,
            r#"{"dependencies":{"lodash":"4.17.20"}}"#,
            true,
        ),
    )
    .await
    .unwrap();

    assert_eq!(result.advisories.len(), 1);
    assert_eq!(result.advisories[0].id, "GHSA-35jh-r3h4-6jhm");
    assert_eq!(result.advisories[0].severity, "HIGH");
    assert_eq!(result.advisories[0].package, "lodash");
    assert_eq!(result.advisories[0].ecosystem, "npm");
    assert_eq!(
        result.advisories[0].summary.as_deref(),
        Some("Prototype pollution in lodash")
    );
    assert!(matches!(result.risk_score, RiskScore::High));
    assert!(result.osv_scanned);
    assert_eq!(result.osv_queries, 1);
    assert!(result
        .flagged_scripts
        .iter()
        .any(|flag| flag.contains("GHSA-35jh-r3h4-6jhm (HIGH)")));
}

#[tokio::test]
async fn osv_is_opt_in() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let result = audit_with_osv(
        &http_client().unwrap(),
        &server.uri(),
        request(
            ManifestType::Npm,
            r#"{"dependencies":{"lodash":"4.17.20"}}"#,
            false,
        ),
    )
    .await
    .unwrap();

    assert!(result.advisories.is_empty());
    assert!(!result.osv_scanned);
    assert_eq!(result.osv_queries, 0);
}

#[tokio::test]
async fn only_exact_versions_are_queried() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let result = audit_with_osv(
        &http_client().unwrap(),
        &server.uri(),
        request(
            ManifestType::Npm,
            r#"{"dependencies":{"react":"^18.2.0","next":"latest","local":"file:../local"}}"#,
            true,
        ),
    )
    .await
    .unwrap();

    assert!(result.advisories.is_empty());
    assert_eq!(result.osv_queries, 0);
    assert!(result.limitations.contains("no exact pinned versions"));
}

#[tokio::test]
async fn osv_failure_is_an_error_with_the_opt_out() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(500))
        .expect(1)
        .mount(&server)
        .await;

    let error = audit_with_osv(
        &http_client().unwrap(),
        &server.uri(),
        request(ManifestType::Python, "requests==2.32.0\n", true),
    )
    .await
    .unwrap_err()
    .to_string();

    assert!(error.contains("OSV POST /v1/querybatch"), "{error}");
    assert!(error.contains("HTTP 500"), "{error}");
    assert!(error.contains("osv: false"), "{error}");
}

#[tokio::test]
async fn query_count_matches_the_capped_batch() {
    let server = MockServer::start().await;
    let mut dependencies = serde_json::Map::new();
    for index in 0..201 {
        dependencies.insert(format!("pkg-{index}"), json!("1.0.0"));
    }
    let manifest = json!({ "dependencies": dependencies }).to_string();
    let results: Vec<serde_json::Value> = (0..200).map(|_| json!({})).collect();
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "results": results })))
        .expect(1)
        .mount(&server)
        .await;

    let result = audit_with_osv(
        &http_client().unwrap(),
        &server.uri(),
        request(ManifestType::Npm, &manifest, true),
    )
    .await
    .unwrap();

    assert_eq!(result.osv_queries, 200);
    assert!(
        result.limitations.contains("first 200 of 201"),
        "{}",
        result.limitations
    );
}

#[tokio::test]
async fn osv_response_mismatch_fails_closed() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": []})))
        .expect(1)
        .mount(&server)
        .await;

    let error = audit_with_osv(
        &http_client().unwrap(),
        &server.uri(),
        request(
            ManifestType::Cargo,
            "[dependencies]\nserde = \"=1.0.200\"\n",
            true,
        ),
    )
    .await
    .unwrap_err()
    .to_string();

    assert!(error.contains("does not match the query count"), "{error}");
}
