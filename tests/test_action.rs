use airgap::{action::upsert_comment, gmi::http_client, tools::pr::PrTarget};
use serde_json::{json, Value};
use wiremock::{
    matchers::{method, path, query_param},
    Mock, MockServer, ResponseTemplate,
};

fn target() -> PrTarget {
    PrTarget {
        owner: "owner".into(),
        repo: "repo".into(),
        number: 7,
    }
}

async fn auth_user(server: &MockServer, response: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(response)
        .expect(1)
        .mount(server)
        .await;
}

fn login() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({"login": "airgap-bot"}))
}

async fn list_comments(server: &MockServer, comments: Value) {
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/issues/7/comments"))
        .and(query_param("per_page", "100"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(comments))
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn creates_a_marked_comment_when_none_exists() {
    let server = MockServer::start().await;
    auth_user(&server, login()).await;
    list_comments(&server, json!([])).await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/issues/7/comments"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": 1})))
        .expect(1)
        .mount(&server)
        .await;

    upsert_comment(
        &http_client().unwrap(),
        &server.uri(),
        "test-token",
        &target(),
        "CARD",
    )
    .await
    .unwrap();

    let requests = server.received_requests().await.unwrap();
    let post = requests
        .iter()
        .find(|request| request.method.as_str() == "POST")
        .unwrap();
    assert_eq!(
        post.headers.get("authorization").unwrap().to_str().unwrap(),
        "Bearer test-token"
    );
    let body: Value = post.body_json().unwrap();
    let body = body["body"].as_str().unwrap();
    assert!(body.starts_with("<!-- airgap-verify -->"));
    assert!(body.contains("CARD"));
}

#[tokio::test]
async fn updates_the_marked_comment_in_place() {
    let server = MockServer::start().await;
    auth_user(&server, login()).await;
    list_comments(
        &server,
        json!([{
            "id": 42,
            "body": "<!-- airgap-verify -->\nold",
            "user": {"login": "airgap-bot", "type": "User"},
        }]),
    )
    .await;
    Mock::given(method("PATCH"))
        .and(path("/repos/owner/repo/issues/comments/42"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": 42})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/issues/7/comments"))
        .respond_with(ResponseTemplate::new(201))
        .expect(0)
        .mount(&server)
        .await;

    upsert_comment(
        &http_client().unwrap(),
        &server.uri(),
        "test-token",
        &target(),
        "NEW",
    )
    .await
    .unwrap();

    let requests = server.received_requests().await.unwrap();
    let patch = requests
        .iter()
        .find(|request| request.method.as_str() == "PATCH")
        .unwrap();
    let body: Value = patch.body_json().unwrap();
    assert!(body["body"].as_str().unwrap().contains("NEW"));
}

#[tokio::test]
async fn ignores_comments_without_the_marker() {
    let server = MockServer::start().await;
    auth_user(&server, login()).await;
    list_comments(
        &server,
        json!([{
            "id": 42,
            "body": "unrelated",
            "user": {"login": "airgap-bot", "type": "User"},
        }]),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/issues/7/comments"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": 43})))
        .expect(1)
        .mount(&server)
        .await;

    upsert_comment(
        &http_client().unwrap(),
        &server.uri(),
        "test-token",
        &target(),
        "CARD",
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn leaves_another_authors_marked_comment_alone() {
    let server = MockServer::start().await;
    auth_user(&server, login()).await;
    list_comments(
        &server,
        json!([{
            "id": 42,
            "body": "<!-- airgap-verify -->
        copied by a participant",
            "user": {"login": "someone-else", "type": "User"},
        }]),
    )
    .await;
    Mock::given(method("PATCH"))
        .and(path("/repos/owner/repo/issues/comments/42"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/issues/7/comments"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": 43})))
        .expect(1)
        .mount(&server)
        .await;

    upsert_comment(
        &http_client().unwrap(),
        &server.uri(),
        "test-token",
        &target(),
        "CARD",
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn updates_the_bot_comment_when_the_token_cannot_read_user() {
    let server = MockServer::start().await;
    auth_user(
        &server,
        ResponseTemplate::new(403)
            .set_body_json(json!({"message": "Resource not accessible by integration"})),
    )
    .await;
    list_comments(
        &server,
        json!([{
            "id": 42,
            "body": "<!-- airgap-verify -->
        old",
            "user": {"login": "github-actions[bot]", "type": "Bot"},
        }]),
    )
    .await;
    Mock::given(method("PATCH"))
        .and(path("/repos/owner/repo/issues/comments/42"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": 42})))
        .expect(1)
        .mount(&server)
        .await;

    upsert_comment(
        &http_client().unwrap(),
        &server.uri(),
        "test-token",
        &target(),
        "NEW",
    )
    .await
    .unwrap();
}
