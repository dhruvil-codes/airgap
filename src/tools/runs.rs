//! Repeated and before/after runs of one test command inside a single sandbox.
//!
//! One wrapper script runs every step, writes each step's combined output to a temp file and
//! prints it after a marker carrying a per-call nonce, the step label and its exit code;
//! `parse` splits the sandbox stdout back into steps. Code under test can read the wrapper
//! and forge markers, so the nonce only guards against accidental collisions: these results
//! are as trustworthy as the tests themselves.

use anyhow::{ensure, Result};
use regex::Regex;
use rmcp::schemars;
use serde::Serialize;

use crate::{
    gmi::agentbox::{shell_quote, ExecutionResult},
    tools::{failure::failure_id, sandbox},
};

pub const MAX_REPEAT: u8 = 5;
/// Setup step that applies the patch; a failure ends the wrapper.
pub const APPLY: &str = "apply";
/// Setup step that applies only the patch's test files before the `BEFORE` run.
pub const TESTS_APPLY: &str = "tests-apply";
/// Test step that runs before the patch's code changes; it is not one of the `run<N>` steps.
pub const BEFORE: &str = "before";
const SETUP_LABELS: [&str; 2] = [APPLY, TESTS_APPLY];
/// Keeps the combined step output below the 1 MiB provider stream cap, so every marker
/// survives and no step is silently cut off.
const OUTPUT_BUDGET: usize = 900_000;
const MAX_STEP_OUTPUT: usize = 256 * 1024;

/// Number of test runs: 1 without `repeat`, otherwise 2..=5.
pub fn repeat_count(repeat: Option<u8>) -> Result<u8> {
    match repeat {
        None => Ok(1),
        Some(count) => {
            ensure!(
                (2..=MAX_REPEAT).contains(&count),
                "repeat must be between 2 and {MAX_REPEAT}"
            );
            Ok(count)
        }
    }
}

/// Builds the wrapper script. Step labels must match `[a-z0-9-]+` and must not be `end`.
pub struct Wrapper {
    nonce: String,
    body: String,
    steps: usize,
}

impl Wrapper {
    pub fn new(test_command: &str) -> Self {
        Self {
            nonce: uuid::Uuid::new_v4().simple().to_string(),
            body: format!("cmd={}\n", shell_quote(test_command)),
            steps: 0,
        }
    }

    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    /// Appends a shell line that runs before the next step and prints nothing on success.
    pub fn raw(&mut self, line: &str) {
        self.body.push_str(line);
        self.body.push('\n');
    }

    /// Runs the test command as step `label`; a failure does not stop later steps.
    pub fn test(&mut self, label: &str) {
        self.step(label, "sh -c \"$cmd\"", false);
    }

    /// Runs a setup command as step `label`; a failure ends the script with its exit code.
    pub fn setup(&mut self, label: &str, command: &str) {
        self.step(label, command, true);
    }

    fn step(&mut self, label: &str, command: &str, stop: bool) {
        debug_assert!(
            label != "end"
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        );
        self.steps += 1;
        let marker = self.marker(label);
        // The subshell keeps `exit` and every part of a compound command inside the step and
        // under its redirection.
        self.body.push_str(&format!(
            "(\n{command}\n) > \"$o/{label}\" 2>&1 < /dev/null\nc=$?\nprintf '{marker}' \"$c\"\nsize=$(wc -c < \"$o/{label}\") || exit 1\n[ \"$size\" -le \"$lim\" ] || capped=1\ntail -c \"$lim\" \"$o/{label}\" || exit 1\n"
        ));
        if stop {
            let end = self.marker("end");
            self.body.push_str(&format!(
                "if [ \"$c\" -ne 0 ]; then printf '{end}' \"$c\"; exit \"$c\"; fi\n"
            ));
        } else {
            self.body.push_str("last=$c\n");
        }
    }

    fn marker(&self, label: &str) -> String {
        format!("\\n@@airgap:{}:{label}:%s@@\\n", self.nonce)
    }

    /// The finished script. It exits with the last test step's exit code. `seed` is exported
    /// as AIRGAP_SEED and PYTHONHASHSEED; test commands are never rewritten.
    pub fn finish(self, seed: Option<u32>) -> String {
        let limit = (OUTPUT_BUDGET / self.steps.max(1)).min(MAX_STEP_OUTPUT);
        let seed = seed
            .map(|seed| format!("export AIRGAP_SEED={seed} PYTHONHASHSEED={seed}\n"))
            .unwrap_or_default();
        let end = self.marker("end");
        let clipped = self.marker("truncated");
        format!(
            "o=$(mktemp -d \"${{TMPDIR:-/tmp}}/airgap-runs.XXXXXX\") || exit 1\ntrap 'rm -rf -- \"$o\"' EXIT\nlim={limit}\nlast=0\ncapped=0\n{seed}{}if [ \"$capped\" = 1 ]; then printf '{clipped}' \"$last\"; else printf '{end}' \"$last\"; fi\nexit \"$last\"\n",
            self.body
        )
    }
}

pub struct Step {
    pub label: String,
    pub exit_code: i32,
    pub output: String,
}

pub struct Parsed {
    pub steps: Vec<Step>,
    pub truncated: bool,
    /// False when the end marker is missing: the run timed out, crashed or lost output.
    pub complete: bool,
}

pub fn parse(stdout: &str, nonce: &str) -> Parsed {
    let marker = Regex::new(&format!(
        r"\n?@@airgap:{}:([a-z0-9-]+):(-?\d+)@@\n",
        regex::escape(nonce)
    ))
    .expect("escaped nonce");
    let found: Vec<_> = marker.captures_iter(stdout).collect();
    let mut steps = Vec::new();
    for (index, captures) in found.iter().enumerate() {
        let whole = captures.get(0).expect("whole match");
        let label = &captures[1];
        let exit_code = captures[2].parse().unwrap_or(-1);
        if matches!(label, "end" | "truncated") {
            return Parsed {
                steps,
                truncated: label == "truncated",
                complete: label == "end",
            };
        }
        let end = found
            .get(index + 1)
            .and_then(|next| next.get(0))
            .map_or(stdout.len(), |next| next.start());
        steps.push(Step {
            label: label.to_owned(),
            exit_code,
            output: stdout[whole.end()..end].to_owned(),
        });
    }
    Parsed {
        steps,
        truncated: false,
        complete: false,
    }
}

/// Replaces the wrapper's marker-laden stdout with readable per-step sections.
pub fn collect(execution: &mut ExecutionResult, nonce: &str) -> Parsed {
    let parsed = parse(&execution.stdout, nonce);
    execution.stdout_truncated |= parsed.truncated;
    if !parsed.steps.is_empty() {
        let mut readable = parsed
            .steps
            .iter()
            .map(|step| {
                format!(
                    "=== airgap {}: exit {} ===\n{}",
                    step.label,
                    step.exit_code,
                    step.output.trim_end_matches('\n')
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        if !parsed.complete {
            readable.push_str("\n=== airgap: the run ended before every step reported ===");
        }
        execution.stdout = readable;
    }
    parsed
}

/// One test run as judged from its own output.
#[derive(Clone, Serialize, schemars::JsonSchema)]
pub struct RunOutcome {
    pub label: String,
    pub exit_code: i32,
    pub passed: bool,
    pub tests_passed: Option<u64>,
    pub tests_failed: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_id: Option<String>,
}

impl RunOutcome {
    pub fn from_step(step: &Step) -> Self {
        let passed = sandbox::output_passed(i64::from(step.exit_code), &step.output, "");
        let (tests_passed, tests_failed) = sandbox::test_counts(&step.output);
        Self {
            label: step.label.clone(),
            exit_code: step.exit_code,
            passed,
            tests_passed,
            tests_failed,
            failure_id: (!passed).then(|| failure_id(&step.output)),
        }
    }

    /// Passed with at least one passing test and no failing test observed.
    pub fn verified(&self) -> bool {
        self.passed && self.tests_passed.is_some_and(|n| n > 0) && self.tests_failed == Some(0)
    }
}

/// `git apply` of one patch file that checks the whole patch before changing anything.
pub fn apply_command(patch: &str) -> String {
    format!("git apply --check {patch} && git apply {patch}")
}

/// Outcome of the step with this label.
pub fn step_outcome(parsed: &Parsed, label: &str) -> Option<RunOutcome> {
    parsed
        .steps
        .iter()
        .find(|step| step.label == label)
        .map(RunOutcome::from_step)
}

/// Outcomes of the `run<N>` steps, in order.
pub fn test_runs(parsed: &Parsed) -> Vec<RunOutcome> {
    parsed
        .steps
        .iter()
        .filter(|step| is_run_label(&step.label))
        .map(RunOutcome::from_step)
        .collect()
}

pub fn run_label(index: u8) -> String {
    format!("run{index}")
}

fn is_run_label(label: &str) -> bool {
    label
        .strip_prefix("run")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The first setup step that failed.
pub fn failed_setup(parsed: &Parsed) -> Option<&Step> {
    parsed
        .steps
        .iter()
        .find(|step| SETUP_LABELS.contains(&step.label.as_str()) && step.exit_code != 0)
}

/// True when repeated runs disagree on pass or fail.
pub fn is_flaky(runs: &[RunOutcome]) -> bool {
    runs.windows(2).any(|pair| pair[0].passed != pair[1].passed)
}

/// Failure id of the last failing run.
pub fn last_failure_id(runs: &[RunOutcome]) -> Option<String> {
    runs.iter().rev().find_map(|run| run.failure_id.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrapped_output(nonce: &str, steps: &[(&str, i32, &str)], complete: bool) -> String {
        let mut out = String::new();
        for (label, code, text) in steps {
            out.push_str(&format!("\n@@airgap:{nonce}:{label}:{code}@@\n{text}"));
        }
        if complete {
            out.push_str(&format!("\n@@airgap:{nonce}:end:0@@\n"));
        }
        out
    }

    #[test]
    fn repeat_is_bounded() {
        assert_eq!(repeat_count(None).unwrap(), 1);
        assert_eq!(repeat_count(Some(2)).unwrap(), 2);
        assert_eq!(repeat_count(Some(5)).unwrap(), 5);
        for bad in [0, 1, 6, 255] {
            let err = repeat_count(Some(bad)).unwrap_err().to_string();
            assert!(err.contains("between 2 and 5"), "{err}");
        }
    }

    #[test]
    fn wrapper_quotes_the_command_once_and_exports_the_seed() {
        let mut wrapper = Wrapper::new("pytest -k 'a b'");
        let nonce = wrapper.nonce().to_owned();
        assert_eq!(nonce.len(), 32);
        wrapper.raw("git init -q || exit 1");
        wrapper.setup("apply", "git apply .airgap/patch.diff");
        wrapper.test("run1");
        wrapper.test("run2");
        let script = wrapper.finish(Some(42));
        assert_eq!(script.matches("pytest -k").count(), 1, "{script}");
        assert!(
            script.contains("cmd='pytest -k '\"'\"'a b'\"'\"''\n"),
            "{script}"
        );
        assert!(script.contains("export AIRGAP_SEED=42 PYTHONHASHSEED=42\n"));
        assert!(script.contains("lim=262144\n"));
        assert!(script.contains(&format!("printf '\\n@@airgap:{nonce}:run2:%s@@\\n' \"$c\"")));
        assert!(script.contains("if [ \"$c\" -ne 0 ]; then printf"));
        assert!(script.ends_with("exit \"$last\"\n"));
        assert!(script.find("git init").unwrap() < script.find("apply\" 2>&1").unwrap());
        assert!(script.contains("(\ngit apply .airgap/patch.diff\n) > \"$o/apply\" 2>&1"));
        assert!(!Wrapper::new("x").finish(None).contains("AIRGAP_SEED"));
    }

    #[test]
    #[cfg(unix)]
    fn wrapper_reports_lost_step_output_and_cleans_up() {
        let temp = tempfile::tempdir().unwrap();
        let mut wrapper = Wrapper::new("head -c 262145 /dev/zero | tr '\\0' x");
        let nonce = wrapper.nonce().to_owned();
        wrapper.test("run1");
        let result = std::process::Command::new("sh")
            .arg("-c")
            .arg(wrapper.finish(None))
            .env("TMPDIR", temp.path())
            .output()
            .unwrap();
        assert!(result.status.success());
        let parsed = parse(&String::from_utf8(result.stdout).unwrap(), &nonce);
        assert!(!parsed.complete);
        assert_eq!(temp.path().read_dir().unwrap().count(), 0);
    }

    #[test]
    fn output_budget_shrinks_with_more_steps() {
        let mut wrapper = Wrapper::new("x");
        for index in 1..=6 {
            wrapper.test(&run_label(index));
        }
        assert!(wrapper.finish(None).contains("lim=150000\n"));
    }

    #[test]
    fn parse_splits_steps_and_requires_the_end_marker() {
        let nonce = "0123456789abcdef0123456789abcdef";
        let out = wrapped_output(
            nonce,
            &[
                ("apply", 0, ""),
                ("run1", 0, "test result: ok. 2 passed; 0 failed;\n"),
                ("run2", 101, "test result: FAILED. 1 passed; 1 failed;\n"),
            ],
            true,
        );
        let parsed = parse(&out, nonce);
        assert!(parsed.complete);
        assert_eq!(parsed.steps.len(), 3);
        assert_eq!(parsed.steps[2].label, "run2");
        assert_eq!(parsed.steps[2].exit_code, 101);
        assert_eq!(
            parsed.steps[1].output,
            "test result: ok. 2 passed; 0 failed;\n"
        );
        let runs = test_runs(&parsed);
        assert_eq!(runs.len(), 2);
        assert!(runs[0].verified() && !runs[1].passed);
        assert!(is_flaky(&runs));
        assert_eq!(last_failure_id(&runs), runs[1].failure_id);
        assert!(runs[0].failure_id.is_none());

        let cut = parse(&wrapped_output(nonce, &[("run1", 0, "ok")], false), nonce);
        assert!(!cut.complete && cut.steps.len() == 1);
        let forged = parse(
            &wrapped_output("ffffffffffffffffffffffffffffffff", &[("run1", 0, "")], true),
            nonce,
        );
        assert!(forged.steps.is_empty() && !forged.complete);
    }

    #[test]
    fn collect_rewrites_stdout_into_labelled_sections() {
        let nonce = "abcdefabcdefabcdefabcdefabcdefab";
        let mut execution = ExecutionResult {
            exit_code: 0,
            stdout: wrapped_output(
                nonce,
                &[("run1", 0, "first\n"), ("run2", 1, "second\n")],
                false,
            ),
            stderr: String::new(),
            duration_ms: 1,
            passed: true,
            provider_failed: false,
            stdout_truncated: false,
            stderr_truncated: false,
            cleanup_warning: None,
            sandbox_note: None,
            est_cost_usd: None,
        };
        let parsed = collect(&mut execution, nonce);
        assert!(!parsed.complete);
        assert_eq!(
            execution.stdout,
            "=== airgap run1: exit 0 ===\nfirst\n=== airgap run2: exit 1 ===\nsecond\n=== airgap: the run ended before every step reported ==="
        );
        assert!(!execution.stdout.contains(nonce));
    }

    #[test]
    fn stable_runs_are_not_flaky() {
        let step = |code, text: &str| Step {
            label: "run1".into(),
            exit_code: code,
            output: text.into(),
        };
        let pass = RunOutcome::from_step(&step(0, "test result: ok. 1 passed; 0 failed;"));
        let fail = RunOutcome::from_step(&step(1, "error"));
        assert!(!is_flaky(&[pass.clone(), pass.clone()]));
        assert!(!is_flaky(&[fail.clone(), fail.clone()]));
        assert!(is_flaky(&[fail, pass]));
        assert!(!is_run_label("run") && !is_run_label("runner") && is_run_label("run12"));
    }

    #[cfg(unix)]
    #[test]
    fn wrapper_runs_under_sh_and_parses_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut wrapper = Wrapper::new(
            "n=$(cat count 2>/dev/null || echo 0); n=$((n+1)); echo $n > count; echo \"run $n seed $AIRGAP_SEED $PYTHONHASHSEED\"; [ $n -ne 2 ]",
        );
        let nonce = wrapper.nonce().to_owned();
        wrapper.setup(APPLY, "true");
        for index in 1..=3 {
            wrapper.test(&run_label(index));
        }
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(wrapper.finish(Some(9)))
            .current_dir(dir.path())
            .env("TMPDIR", dir.path())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0));
        let parsed = parse(&String::from_utf8_lossy(&output.stdout), &nonce);
        assert!(parsed.complete);
        let labels: Vec<_> = parsed.steps.iter().map(|s| s.label.as_str()).collect();
        assert_eq!(labels, ["apply", "run1", "run2", "run3"]);
        assert_eq!(parsed.steps[1].output, "run 1 seed 9 9\n");
        assert_eq!(parsed.steps[2].exit_code, 1);
        assert!(failed_setup(&parsed).is_none());
        let runs = test_runs(&parsed);
        assert!(is_flaky(&runs));

        let mut broken = Wrapper::new("echo never");
        let nonce = broken.nonce().to_owned();
        broken.setup(APPLY, "true && echo broken; exit 3");
        broken.test("run1");
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(broken.finish(None))
            .current_dir(dir.path())
            .env("TMPDIR", dir.path())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3));
        let parsed = parse(&String::from_utf8_lossy(&output.stdout), &nonce);
        assert!(parsed.complete);
        assert_eq!(parsed.steps.len(), 1);
        assert_eq!(failed_setup(&parsed).unwrap().output, "broken\n");
    }
}
