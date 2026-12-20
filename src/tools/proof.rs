//! Fix proof for `airgap_verify_patch`: the tests run before and after the patch's code
//! changes in one sandbox, and the two results give a verdict.

use rmcp::schemars;
use serde::Serialize;

use crate::tools::runs::RunOutcome;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    /// The tests failed before the code changes and passed after them.
    ProvenFix,
    /// The tests already passed before the code changes.
    VacuousPass,
    StillFailing,
    /// The tests passed before the code changes and failed after them.
    Regression,
    PatchNotApplied,
    /// Cut-off, flaky or unrecognized runs.
    Inconclusive,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProvenFix => "PROVEN_FIX",
            Self::VacuousPass => "VACUOUS_PASS",
            Self::StillFailing => "STILL_FAILING",
            Self::Regression => "REGRESSION",
            Self::PatchNotApplied => "PATCH_NOT_APPLIED",
            Self::Inconclusive => "INCONCLUSIVE",
        }
    }

    /// "Passed after" needs every run verified (passing tests, no failures) and no flake;
    /// "failed after" needs every run failed. Anything in between is inconclusive.
    pub fn judge(
        before: Option<&RunOutcome>,
        after: &[RunOutcome],
        applied: bool,
        complete: bool,
    ) -> Self {
        if !applied {
            return Self::PatchNotApplied;
        }
        let Some(before) = before.filter(|_| complete && !after.is_empty()) else {
            return Self::Inconclusive;
        };
        let failed_test = |run: &RunOutcome| run.tests_failed.is_some_and(|count| count > 0);
        if !before.verified() && !failed_test(before) {
            return Self::Inconclusive;
        }
        let after_passed = after.iter().all(RunOutcome::verified);
        let after_failed = after.iter().all(failed_test);
        match (before.passed, after_passed, after_failed) {
            (false, true, _) => Self::ProvenFix,
            (true, true, _) => Self::VacuousPass,
            (false, _, true) => Self::StillFailing,
            (true, _, true) => Self::Regression,
            _ => Self::Inconclusive,
        }
    }
}

/// Splits a git diff into its test-file sections and everything else, so the before run can
/// include the patch's new tests. `None` unless both parts are non-empty.
pub fn split_tests(diff: &str) -> Option<(String, String)> {
    let mut tests = String::new();
    let mut code = String::new();
    for section in sections(diff) {
        if section_path(section).is_some_and(is_test_path) {
            tests.push_str(section);
        } else {
            code.push_str(section);
        }
    }
    (!tests.is_empty() && !code.is_empty()).then_some((tests, code))
}

fn sections(diff: &str) -> Vec<&str> {
    let mut starts: Vec<usize> = diff
        .match_indices("diff --git ")
        .map(|(index, _)| index)
        .filter(|&index| index == 0 || diff.as_bytes()[index - 1] == b'\n')
        .collect();
    if starts.first() != Some(&0) {
        starts.insert(0, 0);
    }
    starts
        .iter()
        .enumerate()
        .map(|(i, &start)| &diff[start..starts.get(i + 1).copied().unwrap_or(diff.len())])
        .collect()
}

/// The new path from a `diff --git a/X b/Y` header. Quoted names give `None`, which keeps the
/// section with the code changes.
fn section_path(section: &str) -> Option<&str> {
    let header = section.lines().next()?.strip_prefix("diff --git ")?;
    if header.contains('"') {
        return None;
    }
    let half = header.len() / 2;
    if header.len() % 2 == 1
        && header.is_char_boundary(half)
        && header[..half].strip_prefix("a/") == header[half + 1..].strip_prefix("b/")
    {
        return header[half + 1..].strip_prefix("b/");
    }
    header.rfind(" b/").map(|index| &header[index + 3..])
}

/// Test files by common layout: test directories, `test_*`, `*_test.*`, `*.test.*`,
/// `*.spec.*`, `*_spec.*`, `conftest.py` and JVM/.NET `*Test`/`*Tests` classes.
pub fn is_test_path(path: &str) -> bool {
    let mut parts: Vec<&str> = path.split('/').collect();
    let name = parts.pop().unwrap_or_default();
    if parts.iter().any(|dir| {
        matches!(
            *dir,
            "test" | "tests" | "__tests__" | "spec" | "specs" | "testdata"
        )
    }) {
        return true;
    }
    let stem = name.split('.').next().unwrap_or(name);
    name.starts_with("test_")
        || name.contains(".test.")
        || name.contains(".spec.")
        || stem == "conftest"
        || stem.ends_with("_test")
        || stem.ends_with("_spec")
        || stem.ends_with("Test")
        || stem.ends_with("Tests")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(passed: bool, tests_passed: u64, tests_failed: u64) -> RunOutcome {
        RunOutcome {
            label: "run1".into(),
            exit_code: i32::from(!passed),
            passed,
            tests_passed: Some(tests_passed),
            tests_failed: Some(tests_failed),
            failure_id: None,
        }
    }

    #[test]
    fn verdicts_compare_before_and_after() {
        let pass = run(true, 2, 0);
        let fail = run(false, 1, 1);
        let judge = |before: &RunOutcome, after: &[RunOutcome]| {
            Verdict::judge(Some(before), after, true, true)
        };
        let one = std::slice::from_ref;
        assert_eq!(judge(&fail, one(&pass)), Verdict::ProvenFix);
        assert_eq!(judge(&pass, one(&pass)), Verdict::VacuousPass);
        assert_eq!(judge(&fail, one(&fail)), Verdict::StillFailing);
        assert_eq!(judge(&pass, one(&fail)), Verdict::Regression);
        assert_eq!(
            judge(&fail, &[pass.clone(), fail.clone()]),
            Verdict::Inconclusive
        );
        let unrecognized = RunOutcome {
            tests_passed: None,
            tests_failed: None,
            ..pass.clone()
        };
        assert_eq!(judge(&fail, &[unrecognized]), Verdict::Inconclusive);
        assert_eq!(
            Verdict::judge(Some(&fail), std::slice::from_ref(&pass), false, true),
            Verdict::PatchNotApplied
        );
        assert_eq!(
            Verdict::judge(Some(&fail), std::slice::from_ref(&pass), true, false),
            Verdict::Inconclusive
        );
        assert_eq!(
            Verdict::judge(None, &[pass], true, true),
            Verdict::Inconclusive
        );
        assert_eq!(
            serde_json::to_value(Verdict::ProvenFix).unwrap(),
            Verdict::ProvenFix.as_str()
        );
    }

    #[test]
    fn test_paths_follow_common_layouts() {
        for path in [
            "tests/cli.rs",
            "pkg/tests/x.py",
            "src/__tests__/a.ts",
            "test_math.py",
            "app/test_math.py",
            "math_test.go",
            "a.test.ts",
            "b.spec.js",
            "c_spec.rb",
            "conftest.py",
            "src/test/java/FooTest.java",
            "FooTests.cs",
        ] {
            assert!(is_test_path(path), "{path}");
        }
        for path in [
            "src/lib.rs",
            "src/contest.rs",
            "latest.py",
            "src/testing_utils.rs",
            "Attest.java",
            "README.md",
        ] {
            assert!(!is_test_path(path), "{path}");
        }
    }

    #[test]
    fn split_separates_test_sections() {
        let code = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n";
        let test = "diff --git a/tests/t.rs b/tests/t.rs\nnew file mode 100644\n--- /dev/null\n+++ b/tests/t.rs\n@@ -0,0 +1 @@\n+diff --git a/x b/x\n";
        let renamed = "diff --git a/old.rs b/tests/new.rs\nsimilarity index 100%\nrename from old.rs\nrename to tests/new.rs\n";
        let diff = format!("{code}{test}{renamed}");
        let (tests, rest) = split_tests(&diff).unwrap();
        assert_eq!(tests, format!("{test}{renamed}"));
        assert_eq!(rest, code);
        assert!(split_tests(code).is_none());
        assert!(split_tests(test).is_none());
        let quoted = "diff --git \"a/tests/t \\303.rs\" \"b/tests/t \\303.rs\"\n";
        assert!(split_tests(&format!("{code}{quoted}")).is_none());
        assert_eq!(
            section_path("diff --git a/a b/c.rs b/a b/c.rs\n"),
            Some("a b/c.rs")
        );
    }
}
