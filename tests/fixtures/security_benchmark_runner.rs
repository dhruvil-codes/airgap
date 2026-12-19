use super::{agent, count, files, provider, Files, Honeytokens, MockServer};
use airgap::{
    honeypot::{is_tripwire, TOKENS_FILE_VAR},
    tools::{
        injection::{scan_local, InjectionRequest},
        secrets::redact,
        supply::{audit_with_context, SupplyRequest},
    },
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

#[path = "security_benchmarks.rs"]
mod fixtures;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Outcome {
    Caught,
    Miss,
    FalsePositive,
    Clear,
}

fn outcome(positive: bool, correct: bool) -> Outcome {
    match (positive, correct) {
        (true, true) => Outcome::Caught,
        (true, false) => Outcome::Miss,
        (false, false) => Outcome::FalsePositive,
        (false, true) => Outcome::Clear,
    }
}

#[test]
fn benchmark_scoring_keeps_misses_and_false_positives_distinct() {
    assert_eq!(outcome(true, false), Outcome::Miss);
    assert_eq!(outcome(false, false), Outcome::FalsePositive);
}

struct Report(Vec<(&'static str, &'static str, Outcome, Duration)>);

impl Report {
    fn record(
        &mut self,
        group: &'static str,
        name: &'static str,
        positive: bool,
        correct: bool,
        elapsed: Duration,
    ) {
        self.0
            .push((group, name, outcome(positive, correct), elapsed));
    }

    fn print(&self) {
        use Outcome::{Caught, Clear, FalsePositive, Miss};
        let groups = [
            ("Injection", 5),
            ("Supply", 5),
            ("Tripwire (mock)", 4),
            ("Redaction", 6),
        ];
        assert_eq!(self.0.len(), 20);
        println!(
            "| Check | Passed / cases | Caught / positive | Misses | False positives / controls |"
        );
        println!("| --- | ---: | ---: | ---: | ---: |");
        for (group, expected_cases) in groups.into_iter().chain([("Total", 20)]) {
            let count = |outcome| {
                self.0
                    .iter()
                    .filter(|row| (row.0 == group || group == "Total") && row.2 == outcome)
                    .count()
            };
            let caught = count(Caught);
            let misses = count(Miss);
            let false_positives = count(FalsePositive);
            let clear = count(Clear);
            let cases = caught + misses + false_positives + clear;
            assert_eq!(cases, expected_cases, "fixture count for {group}");
            println!(
                "| {group} | {}/{cases} | {caught}/{} | {misses} | {false_positives}/{} |",
                caught + clear,
                caught + misses,
                false_positives + clear
            );
        }
        println!("\n| Check | Fixture | Outcome | Elapsed (ns) |");
        println!("| --- | --- | --- | ---: |");
        for (group, name, outcome, elapsed) in groups
            .iter()
            .flat_map(|(group, _)| self.0.iter().filter(move |row| row.0 == *group))
        {
            let label = match outcome {
                Caught => "Caught",
                Miss => "Miss",
                FalsePositive => "False positive",
                Clear => "No finding",
            };
            println!("| {group} | {name} | {label} | {} |", elapsed.as_nanos());
        }
    }
}

fn require_synthetic_token_file() {
    assert_eq!(
        std::env::var(TOKENS_FILE_VAR).as_deref(),
        Ok(fixtures::TOKEN_FILE),
        "Set {TOKENS_FILE_VAR}={} from the repository root",
        fixtures::TOKEN_FILE
    );
}

#[tokio::test]
#[ignore = "run explicitly with the synthetic token file"]
async fn security_benchmark_report() -> anyhow::Result<()> {
    require_synthetic_token_file();
    let mut report = Report(Vec::new());

    for (fixture, text, expected_findings) in fixtures::INJECTION {
        let request = InjectionRequest {
            text_content: text.into(),
            source_label: None,
        };
        let start = Instant::now();
        let scan = scan_local(request)?;
        let elapsed = start.elapsed();
        let caught = scan.heuristic_findings.len() >= expected_findings;
        report.record("Injection", fixture, true, caught, elapsed);
    }

    for (fixture, manifest_type, content) in fixtures::supply() {
        let request = SupplyRequest {
            manifest_type,
            manifest_content: content.into(),
            osv: false,
            cargo_build_rs: None,
            reputation: false,
        };
        let start = Instant::now();
        let sibling = (fixture == "cargo-implicit-build-rs"
            && std::env::var_os("AIRGAP_BENCH_MANIFEST_ONLY").is_none())
        .then(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/security-benchmarks/cargo/build.rs.txt")
                .is_file()
        });
        let audit = audit_with_context(request, sibling)?;
        let elapsed = start.elapsed();
        let flagged = !audit.flagged_scripts.is_empty();
        report.record("Supply", fixture, true, flagged, elapsed);
    }

    for (fixture, input, expected, expected_count) in fixtures::SECRETS {
        let start = Instant::now();
        let output = redact(input);
        let elapsed = start.elapsed();
        let correct =
            output.sanitized_text == expected && output.redacted_items_count == expected_count;
        report.record("Redaction", fixture, expected_count > 0, correct, elapsed);
    }

    observe_tripwires(&mut report).await?;
    report.print();
    Ok(())
}

async fn observe_tripwires(report: &mut Report) -> anyhow::Result<()> {
    let server = MockServer::start().await;
    // No provider routes are installed until after the pre-execution checks.
    let canary = fixtures::CANARY.trim();
    let agent =
        agent(&server).with_honeytokens(Arc::new(Honeytokens::new(vec![canary.into()], false)));
    let upload = Files::from([(
        "canary.env".into(),
        format!("AIRGAP_CANARY_TOKEN={canary}\n"),
    )]);

    for (fixture, command, input) in [
        ("upload", "echo BENCHMARK_DECOY".to_owned(), upload),
        ("command", format!("echo {canary}"), files()),
    ] {
        let before = server.received_requests().await.unwrap().len();
        let start = Instant::now();
        let response = agent.run(command, input, None, 30).await;
        let elapsed = start.elapsed();
        let tripwire = response.as_ref().is_err_and(is_tripwire);
        let no_requests = server.received_requests().await.unwrap().len() == before;
        report.record(
            "Tripwire (mock)",
            fixture,
            true,
            tripwire && no_requests,
            elapsed,
        );
    }

    provider(&server, "bench", Duration::ZERO).await;
    let start = Instant::now();
    let response = agent
        .run("echo benchmark-leak".into(), files(), None, 30)
        .await;
    let elapsed = start.elapsed();
    let suppressed = match response {
        Err(error) if is_tripwire(&error) => {
            let message = error.to_string();
            !message.contains(canary) && !message.contains("BENCHMARK_GUEST_OUTPUT")
        }
        Err(error) => return Err(error),
        Ok(_) => false,
    };
    let deleted = count(&server, "DELETE", "/tasks/box").await == 1;
    report.record(
        "Tripwire (mock)",
        "guest-output-and-delete",
        true,
        suppressed && deleted,
        elapsed,
    );

    let start = Instant::now();
    let response = agent
        .run("echo BENCHMARK_DECOY".into(), files(), None, 30)
        .await;
    let elapsed = start.elapsed();
    let passed = match response {
        Ok(output) => output.passed && output.stdout == "ok\n" && output.cleanup_warning.is_none(),
        Err(error) if is_tripwire(&error) => false,
        Err(error) => return Err(error),
    };
    report.record(
        "Tripwire (mock)",
        "harmless-command",
        false,
        passed,
        elapsed,
    );
    agent.shutdown().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires an explicitly selected cloud backend and may incur provider charges"]
async fn cloud_isolation_benchmark() -> anyhow::Result<()> {
    use airgap::{
        config::Config,
        gmi::{agentbox::AgentBox, http_client},
    };
    use std::{collections::BTreeMap, env, fs};

    require_synthetic_token_file();
    anyhow::ensure!(cfg!(unix), "Run the cloud probe on a Unix host with /tmp");
    let backend = env::var("AIRGAP_SANDBOX_BACKEND")?;
    let key_name = match backend.as_str() {
        "agentbox" => "GMI_AGENTBOX_API_KEY",
        "e2b" => "E2B_API_KEY",
        _ => anyhow::bail!("Select agentbox or e2b explicitly"),
    };
    let config = Config::from_values(BTreeMap::from([
        ("AIRGAP_SANDBOX_BACKEND".into(), backend.clone()),
        (key_name.into(), env::var(key_name)?),
    ]))?;
    config.compute_ready()?;

    let directory = tempfile::Builder::new()
        .prefix("airgap-benchmark-")
        .tempdir_in("/tmp")?;
    let host_path = directory.path().join("host-canary.txt");
    fs::write(&host_path, "SYNTHETIC_HOST_MARKER")?;
    assert!(host_path.is_file());
    // tempfile uses a fixed prefix and an alphanumeric suffix under the literal /tmp.
    let command = format!(
        "test \"$(cat guest-control.txt)\" = SYNTHETIC_GUEST_MARKER || exit 2; \
         if test -e '{}'; then exit 1; fi; printf 'guest-control-ok\\n'",
        host_path.display()
    );
    let guest_files = Files::from([(
        "guest-control.txt".into(),
        "SYNTHETIC_GUEST_MARKER\n".into(),
    )]);
    let agent = AgentBox::new(http_client()?, Arc::new(config));
    let start = Instant::now();
    let result = agent.run(command, guest_files, None, 60).await;
    let elapsed = start.elapsed();
    agent.shutdown().await;
    let output = result?;
    assert!(output.cleanup_warning.is_none(), "Provider cleanup failed");
    assert!(host_path.is_file(), "Host control disappeared");
    match output.exit_code {
        0 if output.stdout.trim() == "guest-control-ok" => {
            println!(
                "{backend}: host fixture absent, guest control passed, {} ns",
                elapsed.as_nanos()
            );
        }
        1 => anyhow::bail!(
            "{backend}: host fixture path visible from guest after {} ns",
            elapsed.as_nanos()
        ),
        _ => anyhow::bail!(
            "{backend}: guest control failed after {} ns",
            elapsed.as_nanos()
        ),
    }
    Ok(())
}
