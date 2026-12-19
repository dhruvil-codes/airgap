//! Stable identifiers for failing runs, so a retry can tell the same failure from a new one.

use std::{borrow::Cow, sync::LazyLock};

use regex::{Captures, Regex};
use sha2::{Digest, Sha256};

const MAX_KEY_LINES: usize = 200;
const TAIL_LINES: usize = 30;

/// `fail_` plus 16 hex characters of SHA-256 over the failure lines of `output` after
/// timestamps, durations, absolute paths, hex ids and line numbers are normalized away.
/// When no line looks like a failure, the last 30 non-empty lines are hashed instead.
pub fn failure_id(output: &str) -> String {
    static FAILURE_LINE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)\b(?:error|errors|fail(?:ed|ure|ures|s)?|panic(?:ked)?|exception|traceback|assert(?:ion)?|not ok|killed|timed? ?out)\b|^E\s|[✗✘×]",
        )
        .expect("static regex")
    });
    let normalized = normalize(output);
    let lines: Vec<&str> = normalized
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let key: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| FAILURE_LINE.is_match(line))
        .take(MAX_KEY_LINES)
        .collect();
    let chosen = if key.is_empty() {
        &lines[lines.len().saturating_sub(TAIL_LINES)..]
    } else {
        &key[..]
    };
    let digest = Sha256::digest(chosen.join("\n").as_bytes());
    let mut id = String::from("fail_");
    for byte in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(id, "{byte:02x}");
    }
    id
}

/// Replaces the parts of test output that change between otherwise identical runs.
pub fn normalize(output: &str) -> String {
    static RULES: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
        [
            (r"\x1b\[[0-?]*[ -/]*[@-~]", ""),
            (
                r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?",
                "<ts>",
            ),
            (r"\b\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?\b", "<time>"),
            (
                r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
                "<id>",
            ),
            (r"(?i)\b0x[0-9a-f]+\b", "<hex>"),
            (r#"(^|[\s'"(=\[,:])(?:/[^\s/:'"()]+)+/"#, "${1}<path>/"),
            (r#"\b[A-Za-z]:\\(?:[^\\\s'"]+\\)+"#, "<path>\\"),
            (
                r"(?i)\b\d+(?:\.\d+)?\s?(?:ns|µs|us|ms|s|secs?|seconds?|mins?|minutes?)\b",
                "<dur>",
            ),
            (r"\bline \d+\b", "line <n>"),
            (r":\d+(?::\d+)?\b", ":<n>"),
            (r"(?i)\bpid[ =:]?\d+\b", "pid <n>"),
        ]
        .into_iter()
        .map(|(pattern, replacement)| (Regex::new(pattern).expect("static regex"), replacement))
        .collect()
    });
    static LONG_HEX: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\b[0-9a-f]{8,}\b").expect("static regex"));
    let mut text = Cow::Borrowed(output);
    for (pattern, replacement) in RULES.iter() {
        if let Cow::Owned(changed) = pattern.replace_all(&text, *replacement) {
            text = Cow::Owned(changed);
        }
    }
    LONG_HEX
        .replace_all(&text, |captures: &Captures| {
            let value = &captures[0];
            if value.bytes().any(|byte| byte.is_ascii_digit()) {
                "<hex>".to_owned()
            } else {
                value.to_owned()
            }
        })
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_ignore_timestamps_paths_hex_ids_and_durations() {
        let first = "2026-01-02T03:04:05.123Z running\n\
            thread 'tests::adds' panicked at /tmp/build-1a2b/src/lib.rs:12:5:\n\
            assertion `left == right` failed\n  left: 1\n right: 2\n\
            object 0x7ffd5a1c at deadbeef12345678 pid 4242\n\
            test result: FAILED. 3 passed; 1 failed; finished in 0.42s\n";
        let second = "2027-09-09 11:22:33 running\n\
            thread 'tests::adds' panicked at /root/tmp/[REDACTED]/src/lib.rs:14:9:\n\
            assertion `left == right` failed\n  left: 1\n right: 2\n\
            object 0x1234abcd at 0123456789abcdef pid 7\n\
            test result: FAILED. 3 passed; 1 failed; finished in 12.9s\n";
        let id = failure_id(first);
        assert_eq!(id, failure_id(second));
        assert!(id.starts_with("fail_") && id.len() == 21, "{id}");
        assert!(id[5..].bytes().all(|byte| byte.is_ascii_hexdigit()));
    }

    #[test]
    fn a_different_failure_gets_a_different_id() {
        let one = "E   assert add(1, 1) == 3\nFAILED test_math.py::test_add - assert 2 == 3\n1 failed in 0.03s\n";
        let other =
            "E   KeyError: 'name'\nFAILED test_user.py::test_name - KeyError\n1 failed in 0.03s\n";
        assert_ne!(failure_id(one), failure_id(other));
        assert_eq!(failure_id(one), failure_id(&one.replace("0.03s", "1.5s")));
    }

    #[test]
    fn output_without_failure_lines_hashes_its_tail() {
        let quiet = "building\nstep 1\nstep 2\n";
        assert_eq!(
            failure_id(quiet),
            failure_id("\x1b[32mbuilding\x1b[0m\nstep 1\nstep 2")
        );
        assert_ne!(failure_id(quiet), failure_id("building\nstep 1\nstep 3\n"));
        assert!(failure_id("").starts_with("fail_"));
    }

    #[test]
    fn normalize_keeps_counts_and_relative_paths() {
        let text =
            normalize("tests/test_a.py:10: 3 passed, 1 failed in 2.5s at C:\\work\\repo\\a.rs");
        assert_eq!(
            text,
            "tests/test_a.py:<n>: 3 passed, 1 failed in <dur> at <path>\\a.rs"
        );
    }
}
