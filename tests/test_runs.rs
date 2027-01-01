mod common;

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use airgap::{
    gmi::{
        agentbox::{AgentBox, Files},
        http_client,
    },
    tools::sandbox::{run, verify, SandboxRequest, VerifyRequest},
};
use regex::Regex;
use serde_json::{json, Value};
use wiremock::{
    matchers::{method, path, query_param},
    Mock, MockServer, Request, ResponseTemplate,
};

use anyhow::Context as _;
use common::{config, forbid_template_deletion, no_templates, LastScript, COMMAND_ARCHIVE};

const DIFF: &str = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n";
const PASS: &str = "test result: ok. 2 passed; 0 failed; finished in 0.01s\n";
const FAIL: &str =
    "thread 'adds' panicked\ntest result: FAILED. 1 passed; 1 failed; finished in 0.01s\n";

/// How the fake sandbox answers each wrapper step: exit code and output by label.
/// Labels missing from the map pass silently; `None` stops before that step (a cut-off run).
type Plan = BTreeMap<&'static str, Option<(i32, &'static str)>>;

/// Mounts a one-shot sandbox whose run output is generated from the uploaded wrapper script.
async fn wrapper_sandbox(server: &MockServer, plan: Plan) -> LastScript {
    wrapper_response(server, plan, "completed", false).await
}

async fn wrapper_response(
    server: &MockServer,
    plan: Plan,
    status: &'static str,
    truncated: bool,
) -> LastScript {
    no_templates(server).await;
    forbid_template_deletion(server).await;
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
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/files"))
        .and(query_param("path", "/tmp/airgap-input.tar.gz"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(server)
        .await;
    let script = LastScript::default();
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/files"))
        .and(query_param("path", COMMAND_ARCHIVE))
        .respond_with(script.clone())
        .mount(server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/tasks/test-box"))
        .respond_with(ResponseTemplate::new(204))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/executions"))
        .respond_with(|request: &Request| {
            let value: Value = request.body_json().unwrap();
            let id = if value["command"].as_str().unwrap().starts_with("mkdir -p") {
                "setup"
            } else {
                "run"
            };
            ResponseTemplate::new(202).set_body_json(json!({"execution_id":id,"status":"running"}))
        })
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tasks/test-box/executions/setup"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"status":"completed","exit_code":0})),
        )
        .mount(server)
        .await;
    let uploaded = script.clone();
    let plan = Arc::new(Mutex::new(plan));
    Mock::given(method("GET"))
        .and(path("/tasks/test-box/executions/run"))
        .respond_with(move |_: &Request| {
            let (code, stdout) = fake_wrapper_output(&uploaded.get(), &plan.lock().unwrap());
            ResponseTemplate::new(200).set_body_json(
                json!({"status":status,"exit_code":code,"stdout":stdout,"stderr":"","stdout_truncated":truncated}),
            )
        })
        .mount(server)
        .await;
    script
}

/// Plays the wrapper: prints each step marker the script declares, in order.
fn fake_wrapper_output(script: &str, plan: &Plan) -> (i32, String) {
    let marker = Regex::new(r"@@airgap:([0-9a-f]{32}):([a-z0-9-]+):%s@@").unwrap();
    let mut out = String::new();
    let mut nonce = String::new();
    let mut last = 0;
    let mut seen = Vec::new();
    for captures in marker.captures_iter(script) {
        nonce = captures[1].to_owned();
        let label = captures[2].to_owned();
        if matches!(label.as_str(), "end" | "truncated") || seen.contains(&label) {
            continue;
        }
        seen.push(label.clone());
        let Some(step) = plan.get(label.as_str()).copied().unwrap_or(Some((0, ""))) else {
            return (137, out);
        };
        let (code, text) = step;
        out.push_str(&format!("\n@@airgap:{nonce}:{label}:{code}@@\n{text}"));
        let setup = matches!(label.as_str(), "apply" | "tests-apply" | "tests-revert");
        if setup && code != 0 {
            out.push_str(&format!("\n@@airgap:{nonce}:end:{code}@@\n"));
            return (code, out);
        }
        if !setup && label != "before" {
            last = code;
        }
    }
    out.push_str(&format!("\n@@airgap:{nonce}:end:{last}@@\n"));
    (last, out)
}

fn sandbox_request(repeat: Option<u8>, seed: Option<u32>) -> SandboxRequest {
    SandboxRequest {
        command: "cargo test".into(),
        files: Some(Files::from([("Cargo.toml".into(), "[package]\n".into())])),
        dir: None,
        git_ref: None,
        image: None,
        timeout_secs: Some(10),
        keep_alive_secs: None,
        sandbox_id: None,
        network: None,
        max_output_chars: None,
        repeat,
        seed,
        include_binary: None,
        replay: None,
        setup_command: None,
        lock_network_after_setup: None,
        database: None,
    }
}

fn verify_request(repeat: Option<u8>) -> VerifyRequest {
    VerifyRequest {
        diff: DIFF.into(),
        test_command: "cargo test".into(),
        files: Some(Files::from([("x".into(), "old\n".into())])),
        dir: None,
        git_ref: None,
        image: None,
        timeout_secs: Some(10),
        max_output_chars: None,
        repeat,
        seed: None,
        prove_fix: None,
    }
}

fn plan(steps: &[(&'static str, Option<(i32, &'static str)>)]) -> Plan {
    steps.iter().copied().collect()
}

#[tokio::test]
async fn sandbox_repeat_reports_flaky_runs_and_exports_the_seed() {
    let server = MockServer::start().await;
    let script = wrapper_sandbox(
        &server,
        plan(&[
            ("run1", Some((0, PASS))),
            ("run2", Some((101, FAIL))),
            ("run3", Some((0, PASS))),
        ]),
    )
    .await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let result = run(&agent, sandbox_request(Some(3), Some(7)), 10)
        .await
        .unwrap();
    let value = serde_json::to_value(&result).unwrap();
    assert_eq!(value["flaky"], true, "{value}");
    assert_eq!(value["passed"], false);
    assert_eq!(value["seed"], 7);
    let runs = value["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 3);
    assert_eq!(runs[1]["label"], "run2");
    assert_eq!(runs[1]["passed"], false);
    assert_eq!(runs[1]["tests_failed"], 1);
    assert_eq!(value["failure_id"], runs[1]["failure_id"]);
    assert!(runs[0].get("failure_id").is_none());
    let stdout = value["stdout"].as_str().unwrap();
    assert!(
        stdout.starts_with("=== airgap run1: exit 0 ===\ntest result: ok."),
        "{stdout}"
    );
    assert!(stdout.contains("=== airgap run2: exit 101 ==="));
    assert!(!stdout.contains("@@airgap"));
    let uploaded = script.get();
    assert!(
        uploaded.contains("AIRGAP_SEED=7 PYTHONHASHSEED=7"),
        "{uploaded}"
    );
    assert_eq!(uploaded.matches("cargo test").count(), 1, "{uploaded}");
    agent.shutdown().await;
}

#[tokio::test]
async fn sandbox_repeat_with_stable_passes_is_not_flaky() {
    let server = MockServer::start().await;
    wrapper_sandbox(
        &server,
        plan(&[("run1", Some((0, PASS))), ("run2", Some((0, PASS)))]),
    )
    .await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let result = run(&agent, sandbox_request(Some(2), None), 10)
        .await
        .unwrap();
    let value = serde_json::to_value(&result).unwrap();
    assert_eq!(value["passed"], true, "{value}");
    assert_eq!(value["flaky"], false);
    assert!(value.get("failure_id").is_none() && value.get("seed").is_none());
    assert!(value.get("incomplete").is_none());
    agent.shutdown().await;
}

#[tokio::test]
async fn a_cut_off_repeat_run_fails_closed() {
    let server = MockServer::start().await;
    wrapper_sandbox(&server, plan(&[("run1", Some((0, PASS))), ("run2", None)])).await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let result = run(&agent, sandbox_request(Some(2), None), 10)
        .await
        .unwrap();
    let value = serde_json::to_value(&result).unwrap();
    assert_eq!(value["passed"], false, "{value}");
    assert_eq!(value["incomplete"], true);
    assert_eq!(value["runs"].as_array().unwrap().len(), 1);
    assert!(value["stdout"]
        .as_str()
        .unwrap()
        .ends_with("the run ended before every step reported ==="));
    agent.shutdown().await;
}

#[tokio::test]
async fn repeat_outside_two_to_five_is_rejected_before_any_sandbox_starts() {
    let server = MockServer::start().await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    for bad in [1, 6] {
        let err = run(&agent, sandbox_request(Some(bad), None), 10)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("repeat must be between 2 and 5"), "{err}");
        let err = verify(&agent, verify_request(Some(bad)), 10)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("repeat must be between 2 and 5"), "{err}");
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn verify_repeat_verifies_only_stable_passing_runs() {
    for (second, verified, flaky) in [(PASS, true, false), (FAIL, false, true)] {
        let server = MockServer::start().await;
        let code = if second == PASS { 0 } else { 101 };
        let script = wrapper_sandbox(
            &server,
            plan(&[("run1", Some((0, PASS))), ("run2", Some((code, second)))]),
        )
        .await;
        let agent = AgentBox::new(http_client().unwrap(), config(&server));
        let result = verify(&agent, verify_request(Some(2)), 10).await.unwrap();
        assert_eq!(result.verified, verified);
        assert_eq!(result.command_passed, verified);
        assert_eq!(result.checks.flaky, Some(flaky));
        assert_eq!(result.evidence_receipt.flaky, Some(flaky));
        assert!(result.evidence_receipt.verify().unwrap());
        assert_eq!(result.checks.runs.len(), 2);
        assert_eq!(result.tests_failed, Some(if verified { 0 } else { 1 }));
        let uploaded = script.get();
        assert!(uploaded.contains("git init -q || exit 1"), "{uploaded}");
        assert!(uploaded
            .contains("git apply --check .airgap/patch.diff && git apply .airgap/patch.diff"));
        agent.shutdown().await;
    }
}

#[tokio::test]
async fn verify_repeat_reports_a_patch_that_does_not_apply() {
    let server = MockServer::start().await;
    wrapper_sandbox(
        &server,
        plan(&[(
            "apply",
            Some((
                1,
                "error: patch failed: x:1\nerror: x: patch does not apply\n",
            )),
        )]),
    )
    .await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let result = verify(&agent, verify_request(Some(2)), 10).await.unwrap();
    assert!(!result.verified && !result.command_passed);
    assert!(result.checks.runs.is_empty());
    assert_eq!(result.execution.exit_code, 1);
    assert!(result.checks.failure_id.is_some());
    assert!(result
        .execution
        .stdout
        .contains("=== airgap apply: exit 1 ==="));
    agent.shutdown().await;
}

const CODE_AND_TEST_DIFF: &str = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\ndiff --git a/tests/t.rs b/tests/t.rs\nnew file mode 100644\n--- /dev/null\n+++ b/tests/t.rs\n@@ -0,0 +1 @@\n+#[test] fn t() {}\n";

fn prove_request(diff: &str) -> VerifyRequest {
    VerifyRequest {
        diff: diff.into(),
        prove_fix: Some(true),
        ..verify_request(None)
    }
}

#[tokio::test]
async fn prove_fix_compares_the_tests_before_and_after_the_code_changes() {
    let cases = [
        ("runner: command not found", PASS, "INCONCLUSIVE", true),
        (FAIL, "runner: command not found", "INCONCLUSIVE", false),
        (FAIL, PASS, "PROVEN_FIX", true),
        (PASS, PASS, "VACUOUS_PASS", true),
        (FAIL, FAIL, "STILL_FAILING", false),
        (PASS, FAIL, "REGRESSION", false),
    ];
    for (before, after, verdict, verified) in cases {
        let server = MockServer::start().await;
        let code = |text: &str| if text == PASS { 0 } else { 101 };
        let script = wrapper_sandbox(
            &server,
            plan(&[
                ("before", Some((code(before), before))),
                ("run1", Some((code(after), after))),
            ]),
        )
        .await;
        let agent = AgentBox::new(http_client().unwrap(), config(&server));
        let result = verify(&agent, prove_request(CODE_AND_TEST_DIFF), 10)
            .await
            .unwrap();
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["verdict"], verdict, "{value}");
        assert_eq!(result.verified, verified, "{verdict}");
        assert_eq!(value["before"]["passed"], before == PASS);
        assert_eq!(value["before_with_patch_tests"], true);
        assert_eq!(result.evidence_receipt.verdict.as_deref(), Some(verdict));
        assert!(result.evidence_receipt.verify().unwrap());
        assert_eq!(result.checks.runs.len(), 1);
        if !verified {
            assert_eq!(result.checks.failure_id, result.checks.runs[0].failure_id);
        }
        let uploaded = script.get();
        let order: Vec<usize> = [
            "git apply --check .airgap/tests.diff && git apply .airgap/tests.diff",
            "\"$o/before\"",
            "git apply --check .airgap/code.diff && git apply .airgap/code.diff",
            "\"$o/run1\"",
        ]
        .iter()
        .map(|needle| {
            uploaded
                .find(needle)
                .unwrap_or_else(|| panic!("{needle}: {uploaded}"))
        })
        .collect();
        assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{uploaded}");
        assert!(!uploaded.contains(".airgap/patch.diff"), "{uploaded}");
        agent.shutdown().await;
    }
}

#[tokio::test]
async fn prove_fix_rejects_failed_or_truncated_provider_output() {
    for (status, truncated) in [("failed", false), ("completed", true)] {
        let server = MockServer::start().await;
        wrapper_response(
            &server,
            plan(&[("before", Some((101, FAIL))), ("run1", Some((0, PASS)))]),
            status,
            truncated,
        )
        .await;
        let agent = AgentBox::new(http_client().unwrap(), config(&server));
        let result = verify(&agent, prove_request(DIFF), 10).await.unwrap();
        assert!(!result.verified && !result.command_passed);
        assert_eq!(
            result.evidence_receipt.verdict.as_deref(),
            Some("INCONCLUSIVE")
        );
        agent.shutdown().await;
    }
}

#[tokio::test]
async fn prove_fix_without_test_files_runs_the_base_tests_first() {
    let server = MockServer::start().await;
    let script = wrapper_sandbox(
        &server,
        plan(&[("before", Some((101, FAIL))), ("run1", Some((0, PASS)))]),
    )
    .await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let result = verify(&agent, prove_request(DIFF), 10).await.unwrap();
    let value = serde_json::to_value(&result).unwrap();
    assert_eq!(value["verdict"], "PROVEN_FIX", "{value}");
    assert_eq!(value["before_with_patch_tests"], false);
    let uploaded = script.get();
    assert!(!uploaded.contains("tests.diff"), "{uploaded}");
    assert!(
        uploaded.find("\"$o/before\"").unwrap()
            < uploaded
                .find("git apply --check .airgap/patch.diff")
                .unwrap(),
        "{uploaded}"
    );
    agent.shutdown().await;
}

#[tokio::test]
async fn prove_fix_fails_closed_on_setup_errors_and_cut_off_runs() {
    let cases: [(Plan, &str); 3] = [
        (
            plan(&[(
                "tests-apply",
                Some((1, "error: tests/t.rs: already exists\n")),
            )]),
            "PATCH_NOT_APPLIED",
        ),
        (
            plan(&[
                ("before", Some((101, FAIL))),
                ("apply", Some((1, "error: patch failed\n"))),
            ]),
            "PATCH_NOT_APPLIED",
        ),
        (
            plan(&[("before", Some((101, FAIL))), ("run1", None)]),
            "INCONCLUSIVE",
        ),
    ];
    for (steps, verdict) in cases {
        let server = MockServer::start().await;
        wrapper_sandbox(&server, steps).await;
        let agent = AgentBox::new(http_client().unwrap(), config(&server));
        let result = verify(&agent, prove_request(CODE_AND_TEST_DIFF), 10)
            .await
            .unwrap();
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["verdict"], verdict, "{value}");
        assert!(!result.verified && !result.command_passed);
        assert_eq!(result.evidence_receipt.verdict.as_deref(), Some(verdict));
        agent.shutdown().await;
    }
}

#[tokio::test]
async fn verify_without_prove_fix_reports_no_verdict() {
    let server = MockServer::start().await;
    wrapper_sandbox(
        &server,
        plan(&[("run1", Some((0, PASS))), ("run2", Some((0, PASS)))]),
    )
    .await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let result = verify(&agent, verify_request(Some(2)), 10).await.unwrap();
    let value = serde_json::to_value(&result).unwrap();
    assert!(
        value.get("verdict").is_none() && value.get("before").is_none(),
        "{value}"
    );
    assert!(result.evidence_receipt.verdict.is_none());
    agent.shutdown().await;
}
#[tokio::test]
async fn sandbox_run_with_replay_issues_a_token_for_a_discovered_source() {
    let server = MockServer::start().await;
    wrapper_sandbox(&server, plan(&[])).await;
    let agent = AgentBox::new(http_client().unwrap(), config(&server));
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(
        temp.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\n",
    )
    .unwrap();
    let request = SandboxRequest {
        command: "cargo test".into(),
        files: None,
        dir: Some(".".into()),
        git_ref: None,
        image: None,
        timeout_secs: Some(10),
        keep_alive_secs: None,
        sandbox_id: None,
        network: None,
        max_output_chars: None,
        repeat: None,
        seed: None,
        include_binary: None,
        replay: Some(true),
        setup_command: None,
        lock_network_after_setup: None,
        database: None,
    };
    let previous = std::env::current_dir().unwrap();
    std::env::set_current_dir(temp.path()).unwrap();
    let outcome = async {
        let result = run(&agent, request, 10).await?;
        let token = result.replay_token.as_deref().context("no token")?;
        let (spec, signer) = airgap::replay::decode(token, None)?;
        let snapshot = airgap::tools::sandbox::resolve_run_snapshot(None, Some("."), None, None)?;
        anyhow::Ok((result, spec, signer, snapshot))
    }
    .await;
    std::env::set_current_dir(previous).unwrap();
    let (result, spec, signer, snapshot) = outcome.unwrap();
    assert!(signer.is_none());
    assert_eq!(spec.command, "cargo test");
    assert_eq!(spec.dir.as_deref(), Some("."));
    assert_eq!(spec.timeout_secs, 10);
    assert_eq!(spec.snapshot, airgap::replay::snapshot_sha256(&snapshot));
    assert!(result.replay_token.as_deref().unwrap().starts_with("agv1_"));
    let value = serde_json::to_value(&result).unwrap();
    assert!(value["replay_token"].as_str().unwrap().starts_with("agv1_"));
    agent.shutdown().await;
}

#[tokio::test]
async fn replay_is_refused_for_inline_files_and_a_stale_snapshot_digest() {
    let bare = MockServer::start().await;
    let agent = AgentBox::new(http_client().unwrap(), config(&bare));
    let request = SandboxRequest {
        replay: Some(true),
        files: Some(Files::from([("a".into(), "b".into())])),
        ..sandbox_request(None, None)
    };
    let error = run(&agent, request, 10).await.err().unwrap().to_string();
    assert!(
        error.contains("no replay token: replay records a fresh run"),
        "{error}"
    );
    let request = SandboxRequest {
        command: "true".into(),
        files: None,
        dir: None,
        git_ref: None,
        replay: None,
        ..sandbox_request(None, None)
    };
    let error = airgap::tools::sandbox::run_checked(&agent, request, 10, Some(&"0".repeat(64)))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("no longer matches"), "{error}");
    assert!(bare.received_requests().await.unwrap().is_empty());
    agent.shutdown().await;
}
