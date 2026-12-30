use std::sync::LazyLock;

use regex::Regex;
use rmcp::schemars;
use serde::{Deserialize, Serialize};

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RedactRequest {
    /// Text to scrub, such as logs, environment variables or a git diff (2 MiB limit). Processed locally.
    pub raw_text: String,
}

#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Redaction {
    pub sanitized_text: String,
    pub redacted_items_count: usize,
}

pub(crate) static PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
    r"(?s)-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----.*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|\z)",
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255})\b",
    r"\b(?:sk-[A-Za-z0-9_-]{16,255}|xox[baprs]-[A-Za-z0-9-]{16,255})\b",
    r"\b(?:npg_[A-Za-z0-9]{12,255}|napi_[A-Za-z0-9]{20,255})\b",
    r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
].into_iter().map(|pattern| Regex::new(pattern).expect("static regex")).collect()
});

// A sensitive keyword must be a whole segment of the key name: delimited by `_`/`-`
// (`GITHUB_TOKEN`, `x-api-key`) or a camelCase hump (`accessToken`, `secretKey`).
// `max_tokens` and `tokenizer` therefore do not match.
pub(crate) static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?m)["']?\b(?P<key>(?:"#,
        r"(?:[A-Za-z0-9]+[_-])*(?i:api[_-]?key|access[_-]?key|receipt[_-]?key|secret|token|password|passwd|credentials?|authorization)",
        r"|[A-Za-z0-9]*[a-z0-9](?:Api_?Key|Access_?Key|Secret|Token|Password|Passwd|Credentials?|Authorization)",
        r")(?:[_-][A-Za-z0-9]+|[A-Z][a-z0-9]+)*)\b",
        r#"["']?[ \t]*[:=][ \t]*(?i:bearer[ \t]+)?(?:"(?P<double>(?:\\.|[^"\\\r\n])*)(?:"|$)|'(?P<single>(?:\\.|[^'\\\r\n])*)(?:'|$)|(?P<plain>[^\s,;#}\r\n]+))"#,
    ))
    .expect("static regex")
});

static BEARER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bbearer\s+(?P<value>[A-Za-z0-9._~+/-]+=*)").expect("static regex")
});
static URL_SCHEME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Za-z][A-Za-z0-9+.-]*://").expect("static regex"));

/// Carry double-quote parity between URL matches instead of rescanning the line.
/// A scheme starts with a letter, so an escape cannot carry past it.
fn enclosing_quote(before: &str, inside: &mut bool) -> Option<char> {
    let before = if let Some((_, line)) = before.rsplit_once('\n') {
        *inside = false;
        line
    } else {
        before
    };
    let mut escaped = false;
    for c in before.bytes() {
        match c {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => *inside = !*inside,
            _ => {}
        }
    }
    // Apostrophes are legal in URI userinfo unless they opened the value.
    match before.chars().next_back() {
        Some('\'') => Some('\''),
        Some('`') => Some('`'),
        Some('<') => Some('>'),
        _ => inside.then_some('"'),
    }
}

/// Password spans in URL userinfo: `postgres://admin:hunter2@db`, `redis://:pw@cache`.
/// Only the password is redacted; scheme, user and host stay readable for debugging.
/// The authority ends at whitespace, `/`, or the value's own closing quote, so a later
/// JSON field's `@` is never reached. Within it the last `@` ends the userinfo, so an
/// unencoded `@` in the password is covered. `?` and `#` are not boundaries:
/// over-redacting a rare query string is safer than missing a password containing one.
pub(crate) fn url_password_spans(text: &str, spans: &mut Vec<(usize, usize)>) {
    let mut cursor = 0;
    let mut inside = false;
    for scheme in URL_SCHEME.find_iter(text) {
        let start = scheme.end();
        let close = enclosing_quote(&text[cursor..scheme.start()], &mut inside);
        cursor = start;
        let len = text[start..]
            .find(|c: char| c.is_whitespace() || c == '/' || Some(c) == close)
            .unwrap_or(text.len() - start);
        let authority = &text[start..start + len];
        let Some(at) = authority.rfind('@') else {
            continue;
        };
        let Some(colon) = authority[..at].find(':') else {
            continue;
        };
        if colon + 1 < at {
            spans.push((start + colon + 1, start + at));
        }
    }
}
static TOKENS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9_+/=-]{24,}").expect("static regex"));

pub fn entropy(value: &str) -> f64 {
    let mut counts = [0usize; 256];
    for byte in value.bytes() {
        counts[byte as usize] += 1;
    }
    if value.is_empty() {
        return 0.0;
    }
    counts
        .into_iter()
        .filter(|count| *count > 0)
        .map(|count| {
            let probability = count as f64 / value.len() as f64;
            -probability * probability.log2()
        })
        .sum()
}

pub fn redact(text: &str) -> Redaction {
    redact_with(text, true, true)
}

/// Only formats that are credentials wherever they appear (private keys, AWS key IDs, GitHub,
/// OpenAI, Slack and Neon tokens, JWTs) and URL passwords. Agent hooks use this on every tool result,
/// where flagging `token = getToken()` in source code would hide ordinary output.
pub fn redact_high_confidence(text: &str) -> Redaction {
    redact_with(text, false, false)
}

/// Every pass but the entropy one, for stored transcripts: their message IDs and signatures look
/// like random tokens, and redacting them would break the session.
pub fn redact_known(text: &str) -> Redaction {
    redact_with(text, true, false)
}

fn redact_with(text: &str, assignments: bool, entropy_pass: bool) -> Redaction {
    let mut spans = Vec::new();
    for pattern in PATTERNS.iter() {
        spans.extend(pattern.find_iter(text).map(|m| (m.start(), m.end())));
    }
    for captures in ASSIGNMENT.captures_iter(text).filter(|_| assignments) {
        if let Some(value) = captures
            .name("double")
            .or_else(|| captures.name("single"))
            .or_else(|| captures.name("plain"))
        {
            let text = value.as_str();
            let key = captures["key"].to_ascii_lowercase();
            // Passwords are often short, so any value counts. For other keys, short or
            // numeric values are settings (`retries_token_bucket = 3`), not credentials.
            let sensitive = if key.contains("password") || key.contains("passwd") {
                !text.is_empty()
            } else {
                text.len() >= 8 && !text.bytes().all(|b| b.is_ascii_digit())
            };
            if sensitive {
                spans.push((value.start(), value.end()));
            }
        }
    }
    for captures in BEARER.captures_iter(text).filter(|_| assignments) {
        if let Some(value) = captures.name("value") {
            spans.push((value.start(), value.end()));
        }
    }
    url_password_spans(text, &mut spans);
    for token in TOKENS.find_iter(text).filter(|_| entropy_pass) {
        let value = token.as_str();
        if value.len() <= 4096
            && value.bytes().any(|b| b.is_ascii_alphabetic())
            && value.bytes().any(|b| b.is_ascii_digit())
            && entropy(value) >= 4.0
        {
            spans.push((token.start(), token.end()));
        }
    }
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in spans {
        if let Some(last) = merged.last_mut() {
            if start < last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    let mut output = String::with_capacity(text.len());
    let mut cursor = 0;
    for &(start, end) in &merged {
        output.push_str(&text[cursor..start]);
        output.push_str("[REDACTED]");
        cursor = end;
    }
    output.push_str(&text[cursor..]);
    Redaction {
        sanitized_text: output,
        redacted_items_count: merged.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_boundaries_survive_adjacent_fields_escapes_and_newlines() {
        let rows = [
            r#"{"links":["https://one.invalid","redis://:pw@cache","dev@corp"]}"#,
            r#""escaped \" quote: https://x/ postgres://a:pw@db","ops@corp""#,
            r#"<https://x> `redis://:pw@cache` 'redis://:pw@host' ops@corp"#,
            "前 https://x \"redis://:pw@host\\",
            "https://y redis://:pw@host",
        ];
        let text = rows.join("\n");
        let mut spans = Vec::new();
        url_password_spans(&text, &mut spans);
        assert_eq!(spans.len(), 6);
        for (start, end) in spans {
            assert_eq!(&text[start..end], "pw");
        }
    }

    #[test]
    fn compact_registry_export_preserves_each_authority() {
        let text = r#"["https://registry.npmjs.org/pkg","redis://:pw@cache","a@b"],"#.repeat(3000);
        let mut spans = Vec::new();
        url_password_spans(&text, &mut spans);
        assert_eq!(spans.len(), 3000);
        assert!(spans.iter().all(|&(a, b)| &text[a..b] == "pw"));
    }
}
