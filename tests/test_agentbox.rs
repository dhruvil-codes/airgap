mod common;

use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use airgap::{
    config::Config,
    gmi::{
        agentbox::{template_title, AgentBox, Files},
        http_client,
    },
    network::{NetworkMode, NetworkPolicy},
};
use serde_json::{json, Value};
use wiremock::{
    matchers::{body_partial_json, method, path},
    Mock, MockServer, Request, ResponseTemplate,
};

use common::{
    archived_files, body_of, command_scripts, config, deletions, execution_commands, executions,
    forbid_template_deletion, is_command_script, lifecycle, lifecycle_from_template,
    lifecycle_with_task_delete, no_templates, RUN_COMMAND_SCRIPT, RUST_TEMPLATE,
};

#[tokio::test]
async fn sandbox_lifecycle_upload_poll_redact_and_delete_in_order() {
    let server = MockServer::start().await;
    lifecycle(&server).await;
    executions(
        &server,
        0,
        "ok\nAPI_KEY=should-disappear\ntest-compute-key",
        false,
    )
    .await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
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
    assert!(!output.stdout.contains("should-disappear"));
    assert!(!output.stdout.contains("test-compute-key"));
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests[0].method.as_str(), "GET");
    assert_eq!(requests[0].url.path(), "/deployments");
    let creation = body_of(&requests, "POST", "/deployments");
    assert_eq!(creation["title"], RUST_TEMPLATE);
    assert_eq!(creation["image_url"], "docker.io/library/rust:1-bookworm");
    assert_eq!(creation["instance_type"], "gmi.sandbox.medium");
    let launch = body_of(&requests, "POST", "/deployments/test-agent/tasks");
    assert_eq!(launch["timeout_seconds"], 190);
    assert_eq!(launch["instance_type"], "gmi.sandbox.medium");
    let commands = execution_commands(&requests);
    assert_eq!(commands.len(), 2);
    assert!(commands[0].contains("mkdir -p /workspace /root/tmp"));
    assert!(commands[0].contains("corepack enable 2>/dev/null || true"));
    assert_eq!(commands[1], RUN_COMMAND_SCRIPT);
    let scripts = command_scripts(&requests);
    assert_eq!(scripts.len(), 1);
    assert!(scripts[0].contains("cd /workspace || exit 1\nexport TMPDIR=/root/tmp\nexport PNPM_HOME=/root/.local/share/pnpm\nexport PATH=\"$PNPM_HOME:$PATH\"\nexec sh -c 'cargo test'\n"));
    let order: Vec<&str> = requests
        .iter()
        .filter_map(|r| match (r.method.as_str(), r.url.path()) {
            ("POST", "/tasks/test-box/files") if is_command_script(r) => Some("script"),
            ("POST", "/tasks/test-box/files") => Some("archive"),
            ("POST", "/tasks/test-box/executions") => Some("execute"),
            _ => None,
        })
        .collect();
    assert_eq!(order, ["archive", "execute", "script", "execute"]);
    assert_eq!(deletions(&requests), ["/tasks/test-box"]);
    agent.shutdown().await;
}

#[tokio::test]
async fn ready_template_is_reused_without_creating_or_deleting_it() {
    for listing in [
        json!([
            {"title":RUST_TEMPLATE,"template_build_status":"building","slug":"other-agent"},
            {"title":"airgap-unrelated","template_build_status":"ready","slug":"other-agent"},
            {"title":RUST_TEMPLATE,"template_build_status":"ready","slug":"other-agent","image_url":"docker.io/library/rust-1-bookworm"},
            {"title":RUST_TEMPLATE,"template_build_status":"ready","slug":"test-agent","image_url":"docker.io/library/rust:1-bookworm"}
        ]),
        json!({"deployments":[{"title":RUST_TEMPLATE,"template_build_status":"ready","slug":"test-agent"}]}),
        json!({"data":[{"title":RUST_TEMPLATE,"template_build_status":"ready","slug":"test-agent"}]}),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/deployments"))
            .respond_with(ResponseTemplate::new(200).set_body_json(listing))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/deployments"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        lifecycle_from_template(&server, ResponseTemplate::new(204)).await;
        executions(&server, 0, "ok", false).await;
        let agent = AgentBox::new(http_client().unwrap(), config(&server));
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
        assert!(output.cleanup_warning.is_none());
        let requests = server.received_requests().await.unwrap();
        assert_eq!(deletions(&requests), ["/tasks/test-box"]);
        agent.shutdown().await;
    }
}

#[tokio::test]
async fn unready_or_unlisted_templates_are_created_and_polled_until_ready() {
    for listing in [
        ResponseTemplate::new(200).set_body_json(
            json!([{"title":RUST_TEMPLATE,"template_build_status":"building","slug":"test-agent"}]),
        ),
        ResponseTemplate::new(200).set_body_json(json!({"unexpected":"shape"})),
        ResponseTemplate::new(403),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/deployments"))
            .respond_with(listing)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/deployments"))
            .and(body_partial_json(json!({"title":RUST_TEMPLATE})))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"slug":"test-agent","template_build_status":"building"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/deployments/test-agent"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"slug":"test-agent","template_build_status":"ready"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        lifecycle_from_template(&server, ResponseTemplate::new(204)).await;
        executions(&server, 0, "ok", false).await;
        let agent = AgentBox::new(http_client().unwrap(), config(&server));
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
        agent.shutdown().await;
    }
}

#[test]
fn template_titles_are_deterministic_and_provider_safe() {
    assert_eq!(
        template_title("docker.io/library/rust:1-bookworm", "gmi.sandbox.medium"),
        RUST_TEMPLATE
    );
    assert_eq!(
        template_title("/node@sha256:ab/", "gmi.sandbox.large"),
        "airgap-node-sha256-ab-gmi.sandbox.large"
    );
}

#[tokio::test]
async fn terminal_executions_without_exit_code_fail_with_conventional_codes() {
    for (status, expected) in [
        ("timed_out", 124),
        ("cancelled", 130),
        ("canceled", 130),
        ("error", -1),
        ("failed", -1),
    ] {
        let server = MockServer::start().await;
        lifecycle(&server).await;
        executions(&server, 0, "", false).await;
        Mock::given(method("GET"))
            .and(path("/tasks/test-box/executions/run"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"status":status,"exit_code":null,"stdout":"partial","stderr":""}),
            ))
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        let agent = AgentBox::new(http_client().unwrap(), config(&server));
        let output = agent
            .run("npx ava".into(), Files::new(), None, 10)
            .await
            .unwrap();
        assert_eq!(output.exit_code, expected, "{status}");
        assert!(!output.passed, "{status}");
        assert_eq!(output.stdout, "partial");
        agent.shutdown().await;
    }
}

#[tokio::test]
async fn out_of_range_exit_code_is_a_failure() {
    let server = MockServer::start().await;
    lifecycle(&server).await;
    executions(&server, 0, "", false).await;
    Mock::given(method("GET"))
        .and(path("/tasks/test-box/executions/run"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"status":"completed","exit_code":4_294_967_296_i64})),
        )
        .with_priority(1)
        .expect(1)
        .mount(&server)
        .await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let output = agent
        .run("true".into(), Files::new(), None, 10)
        .await
        .unwrap();
    assert_eq!(output.exit_code, -1);
    assert!(!output.passed);
    agent.shutdown().await;
}

#[tokio::test]
async fn unsuccessful_commands_are_not_passed_and_still_cleaned_up() {
    let server = MockServer::start().await;
    lifecycle(&server).await;
    executions(&server, 2, "tests failed", false).await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let output = agent
        .run("false".into(), Files::new(), None, 10)
        .await
        .unwrap();
    assert!(!output.passed);
    assert_eq!(output.exit_code, 2);
    agent.shutdown().await;
}

#[tokio::test]
async fn exit_zero_with_kill_or_failed_tests_is_not_passed() {
    for stdout in [
        "sh: line 1:    42 Killed    node vitest",
        "test result: FAILED. 2 passed; 1 failed;",
    ] {
        let server = MockServer::start().await;
        lifecycle(&server).await;
        executions(&server, 0, stdout, false).await;
        let agent = AgentBox::new(http_client().unwrap(), config(&server));
        let output = agent
            .run("true".into(), Files::new(), None, 10)
            .await
            .unwrap();
        assert!(!output.passed, "{stdout}");
        assert_eq!(output.exit_code, 0);
        agent.shutdown().await;
    }
}

#[tokio::test]
async fn instance_type_comes_from_configuration() {
    let server = MockServer::start().await;
    lifecycle(&server).await;
    executions(&server, 0, "ok", false).await;
    let mut config = (*config(&server)).clone();
    config.instance_type = "gmi.sandbox.large".into();
    let agent = AgentBox::new(http_client().unwrap(), Arc::new(config));
    agent
        .run("true".into(), Files::new(), None, 10)
        .await
        .unwrap();
    let requests = server.received_requests().await.unwrap();
    for url in ["/deployments", "/deployments/test-agent/tasks"] {
        assert_eq!(
            body_of(&requests, "POST", url)["instance_type"],
            "gmi.sandbox.large"
        );
    }
    assert_eq!(
        body_of(&requests, "POST", "/deployments")["title"],
        "airgap-docker-io-library-python-3-12-bookworm-gmi.sandbox.large"
    );
    agent.shutdown().await;
    let from_env = Config::from_values(BTreeMap::from([(
        "GMI_AGENTBOX_INSTANCE_TYPE".into(),
        "gmi.sandbox.small".into(),
    )]))
    .unwrap();
    assert_eq!(from_env.instance_type, "gmi.sandbox.small");
    assert!(Config::from_values(BTreeMap::from([(
        "GMI_AGENTBOX_INSTANCE_TYPE".into(),
        "bad type; rm".into(),
    )]))
    .is_err());
}

#[tokio::test]
async fn timeout_cancels_execution_and_deletes_only_the_task() {
    let server = MockServer::start().await;
    lifecycle(&server).await;
    executions(&server, 0, "", true).await;
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/executions/run/cancel"))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({"status":"cancelled"})))
        .expect(1)
        .mount(&server)
        .await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let result = agent.run("sleep 100".into(), Files::new(), None, 1).await;
    assert!(result.unwrap_err().to_string().contains("deadline"));
    agent.shutdown().await;
}

#[tokio::test]
async fn failed_cleanup_keeps_result_and_never_deletes_template() {
    let server = MockServer::start().await;
    // 403 is not retried, so the task deletion fails once.
    lifecycle_with_task_delete(&server, ResponseTemplate::new(403)).await;
    executions(&server, 0, "ok", false).await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let output = agent
        .run("true".into(), Files::new(), None, 10)
        .await
        .unwrap();
    assert!(output.passed);
    assert_eq!(output.stdout, "ok");
    assert!(output
        .cleanup_warning
        .as_deref()
        .is_some_and(|warning| warning.contains("remote cleanup failed")));
    let requests = server.received_requests().await.unwrap();
    assert_eq!(deletions(&requests), ["/tasks/test-box"]);
    agent.shutdown().await;
}

#[tokio::test]
async fn template_build_failure_reports_error_without_cleanup_calls() {
    let server = MockServer::start().await;
    no_templates(&server).await;
    forbid_template_deletion(&server).await;
    Mock::given(method("POST"))
        .and(path("/deployments"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"slug":"bad-agent","template_build_status":"error"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let error = agent
        .run("true".into(), Files::new(), None, 10)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("template build failed"));
    assert!(!format!("{error:#}").contains("cleanup"));
    agent.shutdown().await;
}

#[tokio::test]
async fn authentication_and_redirect_errors_do_not_echo_body() {
    for status in [401, 302, 403, 429, 500] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/deployments"))
            .respond_with(
                ResponseTemplate::new(status)
                    .insert_header("Location", "http://127.0.0.1:1/credential-sink")
                    .set_body_string("sensitive-key-in-body"),
            )
            .expect(1)
            .mount(&server)
            .await;
        let agent = AgentBox::new(http_client().unwrap(), config(&server));
        let message = agent
            .run("true".into(), Files::new(), None, 10)
            .await
            .unwrap_err()
            .to_string();
        assert!(message.contains(&status.to_string()));
        assert!(
            message.contains(&format!(
                "GMI AgentBox POST /deployments returned HTTP {status}"
            )),
            "{message}"
        );
        assert!(!message.contains("provider returned"));
        assert!(!message.contains("sensitive-key"));
        agent.shutdown().await;
    }
}

#[tokio::test]
async fn retry_eventual_task_deletion_conflict() {
    let server = MockServer::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    lifecycle_with_task_delete(&server, move |_: &Request| {
        ResponseTemplate::new(if counted.fetch_add(1, Ordering::SeqCst) == 0 {
            409
        } else {
            204
        })
    })
    .await;
    executions(&server, 0, "ok", false).await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let output = agent
        .run("true".into(), Files::new(), None, 10)
        .await
        .unwrap();
    assert!(output.cleanup_warning.is_none());
    agent.shutdown().await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn agentbox_rejects_network_policies_it_cannot_enforce() {
    let server = MockServer::start().await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server))
        .with_network(NetworkPolicy::Mode(NetworkMode::None));
    let error = agent
        .run("true".into(), Files::new(), None, 10)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("does not expose egress control"), "{error}");
    assert!(server.received_requests().await.unwrap().is_empty());
    agent.shutdown().await;
}

#[tokio::test]
async fn mcp_caller_cancellation_does_not_skip_cleanup() {
    let server = MockServer::start().await;
    lifecycle(&server).await;
    executions(&server, 0, "", true).await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let worker = agent.clone();
    let caller =
        tokio::spawn(async move { worker.run("sleep 100".into(), Files::new(), None, 10).await });
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let requests = server.received_requests().await.unwrap();
            if requests
                .iter()
                .any(|r| r.url.path() == "/tasks/test-box/executions/run")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    caller.abort();
    agent.shutdown().await;
}

#[tokio::test]
async fn ready_template_without_list_status_is_verified_via_detail_endpoint() {
    let server = MockServer::start().await;
    forbid_template_deletion(&server).await;
    // Matches real GMI `GET /deployments` schema where list items omit `template_build_status`.
    Mock::given(method("GET"))
        .and(path("/deployments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "slug": "test-agent",
                "title": RUST_TEMPLATE,
                "image_url": "docker.io/library/rust:1-bookworm",
                "upstream_template_id": "bf01de53-6e9b-4d24-b764-b24894d4d459"
            }],
            "total": 1
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/deployments/test-agent"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "slug": "test-agent",
            "title": RUST_TEMPLATE,
            "template_build_status": "ready"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/deployments"))
        .respond_with(ResponseTemplate::new(422))
        .expect(0)
        .mount(&server)
        .await;
    lifecycle_from_template(&server, ResponseTemplate::new(204)).await;
    executions(&server, 0, "ok", false).await;

    let agent = AgentBox::new(http_client().unwrap(), config(&server));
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
    agent.shutdown().await;
}

#[tokio::test]
async fn caller_cancellation_triggers_immediate_cleanup_without_server_shutdown() {
    let server = MockServer::start().await;
    lifecycle(&server).await;
    executions(&server, 0, "", true).await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let worker = agent.clone();
    let caller =
        tokio::spawn(async move { worker.run("sleep 100".into(), Files::new(), None, 60).await });

    // Wait until execution polling has begun, then abort caller without shutting down server.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let requests = server.received_requests().await.unwrap();
            if requests
                .iter()
                .any(|r| r.url.path() == "/tasks/test-box/executions/run")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    caller.abort();

    // Task DELETE must happen immediately (well under the 60s command timeout) without shutdown.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let requests = server.received_requests().await.unwrap();
            if requests
                .iter()
                .any(|r| r.method == "DELETE" && r.url.path() == "/tasks/test-box")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    agent.shutdown().await;
}

#[tokio::test]
async fn concurrent_cold_runs_create_single_template_and_skip_unready_matches() {
    let server = MockServer::start().await;
    forbid_template_deletion(&server).await;
    let created = Arc::new(AtomicUsize::new(0));
    let created_flag = created.clone();
    Mock::given(method("GET"))
        .and(path("/deployments"))
        .respond_with(move |_: &Request| {
            if created_flag.load(Ordering::SeqCst) == 0 {
                // Unlisted status list containing one failed match before creation.
                ResponseTemplate::new(200).set_body_json(json!({
                    "items": [{
                        "slug": "stale-agent",
                        "title": RUST_TEMPLATE,
                        "image_url": "docker.io/library/rust:1-bookworm"
                    }]
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "items": [
                        {
                            "slug": "stale-agent",
                            "title": RUST_TEMPLATE,
                            "image_url": "docker.io/library/rust:1-bookworm"
                        },
                        {
                            "slug": "test-agent",
                            "title": RUST_TEMPLATE,
                            "image_url": "docker.io/library/rust:1-bookworm"
                        }
                    ]
                }))
            }
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/deployments/stale-agent"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "slug": "stale-agent",
            "template_build_status": "error"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/deployments/test-agent"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "slug": "test-agent",
            "template_build_status": "ready"
        })))
        .mount(&server)
        .await;
    let post_counter = created.clone();
    Mock::given(method("POST"))
        .and(path("/deployments"))
        .respond_with(move |_: &Request| {
            post_counter.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(json!({
                "slug": "test-agent",
                "template_build_status": "ready"
            }))
        })
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/deployments/test-agent/tasks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_id": "test-box"})))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tasks/test-box"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_status": "running"})))
        .expect(2)
        .mount(&server)
        .await;
    // Each run uploads its archive and its command script.
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/files"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(4)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/tasks/test-box"))
        .respond_with(ResponseTemplate::new(204))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/executions"))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({
            "execution_id": "exec-ok",
            "status": "completed",
            "exit_code": 0,
            "stdout": "ok",
            "stderr": ""
        })))
        .expect(4)
        .mount(&server)
        .await;

    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let files = Files::from([("Cargo.toml".into(), "[package]".into())]);
    let (r1, r2) = tokio::join!(
        agent.run("cargo test".into(), files.clone(), None, 10),
        agent.run("cargo test".into(), files, None, 10)
    );
    assert!(r1.unwrap().passed);
    assert!(r2.unwrap().passed);
    assert_eq!(created.load(Ordering::SeqCst), 1);
    agent.shutdown().await;
}

#[tokio::test]
async fn run_never_sends_the_user_command_as_plain_text() {
    let server = MockServer::start().await;
    lifecycle(&server).await;
    executions(&server, 0, "1 passed", false).await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let command = "python -m pip install -q pytest && python -m pytest -q";
    agent
        .run(
            command.into(),
            Files::from([("test_x.py".into(), "def test_x(): pass\n".into())]),
            None,
            10,
        )
        .await
        .unwrap();
    let requests = server.received_requests().await.unwrap();
    // Executions and uploads alike: the script travels only inside the gzip archive.
    for request in &requests {
        let body = String::from_utf8_lossy(&request.body);
        assert!(!body.contains("pytest"), "{} {body}", request.url);
    }
    assert_eq!(execution_commands(&requests).len(), 2);
    assert_eq!(execution_commands(&requests)[1], RUN_COMMAND_SCRIPT);
    let scripts = command_scripts(&requests);
    assert_eq!(scripts.len(), 1);
    assert!(scripts[0].contains(&format!("exec sh -c '{command}'")));
    agent.shutdown().await;
}

/// Workspace setup succeeds; the user command's execution gets `rejection`.
async fn command_execution_rejected(server: &MockServer, rejection: ResponseTemplate) {
    lifecycle(server).await;
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/executions"))
        .respond_with(move |request: &Request| {
            let value: Value = request.body_json().unwrap();
            if value["command"].as_str().unwrap().starts_with("mkdir -p") {
                ResponseTemplate::new(202)
                    .set_body_json(json!({"execution_id":"setup","status":"running"}))
            } else {
                rejection.clone()
            }
        })
        .expect(2)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tasks/test-box/executions/setup"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"status":"completed","exit_code":0})),
        )
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn cloudflare_block_on_execution_names_the_gateway_and_cf_ray() {
    let server = MockServer::start().await;
    command_execution_rejected(
        &server,
        ResponseTemplate::new(403)
            .insert_header("server", "cloudflare")
            .insert_header("cf-ray", "a66cb9805d9dcdcf-BOM")
            .set_body_raw(
                "<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body>blocked</body></html>",
                "text/html; charset=UTF-8",
            ),
    )
    .await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let error = agent
        .run("python -m pytest -q".into(), Files::new(), None, 10)
        .await
        .unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("returned HTTP 403"), "{message}");
    assert!(message.contains("Cloudflare gateway"), "{message}");
    assert!(message.contains("cf-ray=a66cb9805d9dcdcf-BOM"), "{message}");
    assert!(!message.contains("Attention Required"), "{message}");
    agent.shutdown().await;
}

#[tokio::test]
async fn json_provider_error_reports_support_ids_but_not_remote_prose() {
    let server = MockServer::start().await;
    command_execution_rejected(
        &server,
        ResponseTemplate::new(403).set_body_json(json!({
            "code": "Resource.QuotaExceeded",
            "message": "secret prose sk-live-123",
            "request_id": "req-abc",
            "trace_id": "tr-1"
        })),
    )
    .await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let error = agent
        .run("true".into(), Files::new(), None, 10)
        .await
        .unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("returned HTTP 403"), "{message}");
    for expected in [
        "code=Resource.QuotaExceeded",
        "request_id=req-abc",
        "trace_id=tr-1",
    ] {
        assert!(message.contains(expected), "{message}");
    }
    assert!(!message.contains("Cloudflare"), "{message}");
    assert!(!message.contains("secret prose"), "{message}");
    assert!(!message.contains("sk-live-123"), "{message}");
    agent.shutdown().await;
}

#[tokio::test]
async fn an_account_without_credit_is_named_instead_of_a_bare_http_422() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/deployments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": []})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/deployments"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"slug": "t", "template_build_status": "ready"})),
        )
        .mount(&server)
        .await;
    // Recorded from the live API.
    Mock::given(method("POST"))
        .and(path("/deployments/t/tasks"))
        .respond_with(ResponseTemplate::new(422).set_body_json(json!({
            "error": "upstream_invalid_request",
            "message": "Insufficient balance. Please top up your account before creating resources.",
            "upstream_code": "Billing.InsufficientBalance"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let error = agent
        .run("true".into(), Files::new(), None, 10)
        .await
        .unwrap_err();
    let message = format!("{error:#}");
    for expected in [
        "returned HTTP 422",
        "error=upstream_invalid_request",
        "upstream_code=Billing.InsufficientBalance",
        "out of credit",
    ] {
        assert!(message.contains(expected), "{message}");
    }
    assert!(!message.contains("Please top up"), "{message}");
    agent.shutdown().await;
}

#[tokio::test]
async fn runs_longer_than_the_gmi_execution_limit_are_detached_and_polled() {
    let server = MockServer::start().await;
    lifecycle(&server).await;
    let probes = Arc::new(AtomicUsize::new(0));
    let counter = probes.clone();
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/executions"))
        .respond_with(move |request: &Request| {
            let value: Value = request.body_json().unwrap();
            let command = value["command"].as_str().unwrap();
            let id = if command.starts_with("mkdir -p") {
                "setup"
            } else if command.ends_with("airgap-cmd-launch.sh") {
                "launch"
            } else if command == "sh /tmp/airgap-cmd-status.sh" {
                if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                    "pending"
                } else {
                    "done"
                }
            } else if command == "sh /tmp/airgap-cmd-collect.sh" {
                "collect"
            } else {
                "unexpected"
            };
            ResponseTemplate::new(202)
                .set_body_json(json!({"execution_id": id, "status": "running"}))
        })
        .mount(&server)
        .await;
    for (id, code, stdout) in [
        ("setup", 0, ""),
        ("launch", 0, ""),
        ("pending", 0, "running\n"),
        ("done", 0, "done 0 0\n"),
        ("collect", 0, "3 passed"),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/tasks/test-box/executions/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"status":"completed","exit_code":code,"stdout":stdout,"stderr":""}),
            ))
            .mount(&server)
            .await;
    }
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let output = agent
        .run(
            "python -m pytest -q".into(),
            Files::from([("test_x.py".into(), "def test_x(): pass\n".into())]),
            None,
            400,
        )
        .await
        .unwrap();
    assert!(output.passed, "{output:?}");
    assert!(!output.stdout_truncated && !output.stderr_truncated);
    assert_eq!(output.stdout, "3 passed");
    let requests = server.received_requests().await.unwrap();
    for request in &requests {
        let body = String::from_utf8_lossy(&request.body);
        assert!(!body.contains("pytest"), "{} {body}", request.url);
    }
    let launch = body_of(&requests, "POST", "/deployments/test-agent/tasks");
    assert_eq!(launch["timeout_seconds"], 580);
    assert_eq!(
        execution_commands(&requests)[1..],
        [
            "tar -xzf /tmp/airgap-cmd.tar.gz -C /tmp && sh /tmp/airgap-cmd-launch.sh",
            "sh /tmp/airgap-cmd-status.sh",
            "sh /tmp/airgap-cmd-status.sh",
            "sh /tmp/airgap-cmd-collect.sh",
        ]
    );
    let upload = requests.iter().find(|r| is_command_script(r)).unwrap();
    let files = archived_files(upload);
    assert_eq!(
        files.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "airgap-cmd-collect.sh",
            "airgap-cmd-launch.sh",
            "airgap-cmd-status.sh",
            "airgap-cmd-stop.sh",
            "airgap-cmd-wrap.sh",
            "airgap-cmd.sh",
        ]
    );
    assert!(files["airgap-cmd.sh"].contains("exec sh -c 'python -m pytest -q'"));
    assert!(files["airgap-cmd-launch.sh"].contains("nohup sh /tmp/airgap-cmd-wrap.sh"));
    assert!(files["airgap-cmd-wrap.sh"].contains("tail -c 1000001"));
    assert!(files["airgap-cmd-wrap.sh"].contains("mv /tmp/airgap-cmd.rc.tmp /tmp/airgap-cmd.rc"));
    assert!(files["airgap-cmd-status.sh"].contains("done $(cut"));
    assert!(files["airgap-cmd-collect.sh"].contains("exit \"$(cat /tmp/airgap-cmd.rc)\""));
    assert!(files["airgap-cmd-stop.sh"].contains("signal KILL"));
    assert!(files["airgap-cmd-stop.sh"].contains("exit 125"));
    assert_eq!(deletions(&requests), ["/tasks/test-box"]);
    agent.shutdown().await;
}

#[tokio::test]
async fn detached_runs_propagate_log_truncation_and_do_not_pass() {
    let server = MockServer::start().await;
    lifecycle(&server).await;
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/executions"))
        .respond_with(|request: &Request| {
            let value: Value = request.body_json().unwrap();
            let command = value["command"].as_str().unwrap();
            let stdout = if command == "sh /tmp/airgap-cmd-status.sh" {
                "done 1 0\n"
            } else if command == "sh /tmp/airgap-cmd-collect.sh" {
                "3 passed"
            } else {
                ""
            };
            ResponseTemplate::new(202).set_body_json(json!({
                "execution_id": "exec",
                "status": "completed",
                "exit_code": 0,
                "stdout": stdout,
                "stderr": ""
            }))
        })
        .mount(&server)
        .await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let output = agent
        .run("echo big".into(), Files::new(), None, 400)
        .await
        .unwrap();
    assert!(output.stdout_truncated);
    assert!(!output.stderr_truncated);
    assert!(!output.passed);
    agent.shutdown().await;
}

#[tokio::test]
async fn stale_template_404_with_cf_ray_still_evicts_and_retries() {
    let server = MockServer::start().await;
    forbid_template_deletion(&server).await;
    let list_calls = Arc::new(AtomicUsize::new(0));
    let lc = list_calls.clone();
    Mock::given(method("GET"))
        .and(path("/deployments"))
        .respond_with(move |_: &Request| {
            let slug = if lc.fetch_add(1, Ordering::SeqCst) == 0 {
                "stale-agent"
            } else {
                "fresh-agent"
            };
            ResponseTemplate::new(200).set_body_json(json!([{
                "title": RUST_TEMPLATE,
                "template_build_status": "ready",
                "slug": slug,
                "image_url": "docker.io/library/rust:1-bookworm"
            }]))
        })
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/deployments/stale-agent/tasks"))
        .respond_with(ResponseTemplate::new(404).insert_header("cf-ray", "abc123-BOM"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/deployments/fresh-agent/tasks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_id": "test-box"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tasks/test-box"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_status": "running"})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/files"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/tasks/test-box"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    executions(&server, 0, "ok", false).await;

    let agent = AgentBox::new(http_client().unwrap(), config(&server));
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
    agent.shutdown().await;
}

#[tokio::test]
async fn detached_monitoring_failure_deletes_kept_sandbox_if_stop_is_unconfirmed() {
    let server = MockServer::start().await;
    no_templates(&server).await;
    forbid_template_deletion(&server).await;
    Mock::given(method("POST"))
        .and(path("/deployments"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"slug": "test-agent", "template_build_status": "ready"})),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/deployments/test-agent/tasks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_id": "test-box"})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tasks/test-box"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_status": "running"})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/files"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/tasks/test-box"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/executions"))
        .respond_with(|request: &Request| {
            let value: Value = request.body_json().unwrap();
            let command = value["command"].as_str().unwrap();
            if command == "sh /tmp/airgap-cmd-status.sh" {
                ResponseTemplate::new(502)
            } else if command == "sh /tmp/airgap-cmd-stop.sh" {
                ResponseTemplate::new(202).set_body_json(json!({
                    "execution_id": "stop",
                    "status": "completed",
                    "exit_code": 125,
                    "stdout": "",
                    "stderr": ""
                }))
            } else {
                ResponseTemplate::new(202).set_body_json(json!({
                    "execution_id": "ok",
                    "status": "completed",
                    "exit_code": 0,
                    "stdout": "ready",
                    "stderr": ""
                }))
            }
        })
        .mount(&server)
        .await;

    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let (_, kept) = agent
        .start_kept("echo first".into(), Files::new(), None, 30, 120)
        .await
        .unwrap();
    let err = agent
        .reuse_kept(
            &kept.sandbox_id,
            "sleep 300".into(),
            Files::new(),
            None,
            400,
            None,
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("could not be confirmed stopped"), "{err}");
    assert!(!err.contains("still open"), "{err}");
    let requests = server.received_requests().await.unwrap();
    assert!(execution_commands(&requests)
        .iter()
        .any(|c| c == "sh /tmp/airgap-cmd-stop.sh"));
    assert_eq!(deletions(&requests), ["/tasks/test-box"]);
    agent.shutdown().await;
}

#[tokio::test]
async fn run_emits_ordered_progress_updates() {
    let server = MockServer::start().await;
    lifecycle(&server).await;
    executions(&server, 0, "ok", false).await;

    let (reporter, mut rx) = airgap::tools::progress::ProgressReporter::channel();
    let agent = AgentBox::new(http_client().unwrap(), config(&server)).with_progress(reporter);
    let output = agent
        .run(
            "echo ok".into(),
            Files::from([("main.py".into(), "print('ok')\n".into())]),
            None,
            10,
        )
        .await
        .unwrap();
    assert!(output.passed);

    drop(agent);
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    assert!(
        events.len() >= 4,
        "expected >=4 progress events, got {events:?}"
    );
    for pair in events.windows(2) {
        assert!(
            pair[1].progress > pair[0].progress,
            "non-monotonic: {events:?}"
        );
    }
    let messages: Vec<&str> = events.iter().map(|e| e.message.as_str()).collect();
    assert!(
        messages.iter().any(|m| m.contains("Provisioning")),
        "missing provisioning event: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("Uploading")),
        "missing uploading event: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("Running command")),
        "missing running event: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("Cleaning up")),
        "missing cleanup event: {messages:?}"
    );
}

#[tokio::test]
async fn request_cancellation_aborts_running_sandbox_and_deletes_vm() {
    let server = MockServer::start().await;
    lifecycle(&server).await;
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/executions"))
        .respond_with(|request: &Request| {
            let value: Value = request.body_json().unwrap();
            let command = value["command"].as_str().unwrap();
            if command.starts_with("mkdir -p") {
                ResponseTemplate::new(202).set_body_json(json!({
                    "execution_id": "setup",
                    "status": "completed",
                    "exit_code": 0,
                    "stdout": "",
                    "stderr": ""
                }))
            } else {
                ResponseTemplate::new(202)
                    .set_delay(std::time::Duration::from_secs(30))
                    .set_body_json(json!({
                        "execution_id": "slow",
                        "status": "running"
                    }))
            }
        })
        .mount(&server)
        .await;

    let cancel = tokio_util::sync::CancellationToken::new();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        trigger.cancel();
    });

    let started = std::time::Instant::now();
    let agent = AgentBox::new(http_client().unwrap(), config(&server)).with_cancel(cancel);
    let err = agent
        .run("sleep 30".into(), Files::new(), None, 60)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "cancellation took too long: {:?}",
        started.elapsed()
    );
    assert!(err.contains("cancelled"), "unexpected error: {err}");
    let requests = server.received_requests().await.unwrap();
    assert_eq!(deletions(&requests), ["/tasks/test-box"]);
    agent.shutdown().await;
}
