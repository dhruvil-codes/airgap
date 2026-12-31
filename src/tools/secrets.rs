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
    concat!(
        r"\b(?:sk-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}",
        r"|(?:glpat-|GOCSPX-|gsk_|hf_|[sr]k_(?:live|test)_|whsec_|pypi-|vc[aprs]?_|ibk_|lin_api_|sb_secret_)[A-Za-z0-9_-]{20,}",
        r"|AIza[A-Za-z0-9_-]{35}|npm_[A-Za-z0-9]{36,}|SK[0-9a-fA-F]{32}",
        r"|(?:sbp_|e2b_)[0-9a-fA-F]{40}|do[opr]_v1_[0-9a-fA-F]{64}",
        r"|[0-9]{8,12}:[A-Za-z0-9_-]{35}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}",
        r"|(?:https://)?(?:hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+|discord(?:app)?\.com/api/webhooks/[0-9]+)/[A-Za-z0-9_-]{20,})",
    ),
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
        r"(?:[A-Za-z0-9]+[_-])*(?i:(?:api|access|receipt|account)[_-]?key|secret|token|password|passwd|credentials?|authorization)",
        r"|[A-Za-z0-9]*[a-z0-9](?:Api_?Key|Access_?Key|Secret|Token|Password|Passwd|Credentials?|Authorization)",
        r")(?:[_-][A-Za-z0-9]+|[A-Z][a-z0-9]+)*)\b",
        r#"["']?[ \t]*[:=][ \t]*(?i:(?:bearer|basic|token)[ \t]+)?(?:"(?P<double>(?:\\.|[^"\\\r\n])*)(?:"|$)|'(?P<single>(?:\\.|[^'\\\r\n])*)(?:'|$)|(?P<plain>(?:\$?\{\{[^\r\n}]*\}\}|\$\{[^}\r\n]*\}|[^\s,;#}\r\n])+))"#,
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
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9_+/-]{24,}=*").expect("static regex"));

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

/// Hooks see source code as well as logs. Don't hide ordinary expressions like `token = getToken()`.
pub fn redact_high_confidence(text: &str) -> Redaction {
    redact_with(text, false, false)
}

/// Every pass but the entropy one, for stored transcripts: their message IDs and signatures look
/// like random tokens, and redacting them would break the session.
pub fn redact_known(text: &str) -> Redaction {
    redact_with(text, true, false)
}

static REFERENCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)^(?:\$(?:\{[A-Z_][A-Z_0-9]*\}|[A-Z_][A-Z_0-9]*)|\$?\{\{[^}]*\}\}|<[^<>]+>|\[redacted\]|\*{4,}|null|true|false|none",
        r#"|(?:process\.env|os\.environ|secrets)(?:\.[A-Z_0-9]+|\[["'][A-Z_0-9]+["']\])"#,
        r"|example|your[-_][a-z_-]+|placeholder|change[-_]?me)$"
    )).expect("static regex")
});

fn likely_assignment(key: &str, raw: &str, env: bool, strict: bool) -> bool {
    if raw.is_empty() || REFERENCE.is_match(raw) {
        return false;
    }
    let lower = key.to_ascii_lowercase();
    let password = lower.contains("password") || lower.contains("passwd");
    if !strict {
        return password || (raw.len() >= 8 && !raw.bytes().all(|b| b.is_ascii_digit()));
    }
    // The tripwire checks registered decoys first. An unregistered decoy isn't a credential.
    if key == crate::honeypot::CANARY_VAR {
        return false;
    }
    if matches!(
        lower.rsplit(['_', '-']).next(),
        Some(
            "id" | "type"
                | "name"
                | "file"
                | "dir"
                | "path"
                | "url"
                | "header"
                | "hash"
                | "count"
                | "expiry"
                | "expires"
        )
    ) {
        return false;
    }
    let digits = raw.bytes().any(|b| b.is_ascii_digit());
    if env && !key.bytes().any(|b| b.is_ascii_lowercase()) {
        return if password {
            raw.len() >= 4
        } else {
            raw.len() >= 8 && digits && raw.bytes().any(|b| b.is_ascii_alphabetic())
        };
    }
    if password && raw.len() >= 8 && digits && raw.contains(['!', '@', '%', '&', '*', '$']) {
        return true;
    }
    raw.len() >= 16
        && digits
        && raw.bytes().any(|b| b.is_ascii_alphabetic())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=-_.".contains(&b))
        && (raw.bytes().any(|b| b.is_ascii_uppercase()) || entropy(raw) >= 3.5)
}

fn random_token(value: &str) -> bool {
    if value.len() > 4096
        || ["sha256-", "sha384-", "sha512-"]
            .iter()
            .any(|prefix| value.starts_with(prefix))
        || !value.bytes().any(|b| b.is_ascii_digit())
        || !value.bytes().any(|b| b.is_ascii_alphabetic())
    {
        return false;
    }
    let long = value.split(['/', '-', '_']).any(|part| {
        part.len() >= 20
            && part.bytes().any(|b| b.is_ascii_digit())
            && part.bytes().any(|b| b.is_ascii_alphabetic())
            && !(matches!(part.len(), 40 | 64) && part.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    let class = |b: u8| {
        (
            b.is_ascii_uppercase(),
            b.is_ascii_lowercase(),
            b.is_ascii_digit(),
        )
    };
    let mixed = value.bytes().any(|b| b.is_ascii_lowercase())
        && value.bytes().any(|b| b.is_ascii_uppercase())
        && value
            .as_bytes()
            .windows(2)
            .filter(|p| class(p[0]) != class(p[1]))
            .count()
            * 100
            >= value.len() * 35;
    (long || mixed) && entropy(value) >= 4.0
}

fn redact_with(text: &str, broad: bool, entropy_pass: bool) -> Redaction {
    let mut spans = Vec::new();
    for pattern in PATTERNS.iter() {
        spans.extend(pattern.find_iter(text).map(|m| (m.start(), m.end())));
    }
    for captures in ASSIGNMENT.captures_iter(text) {
        if let Some(value) = captures
            .name("double")
            .or_else(|| captures.name("single"))
            .or_else(|| captures.name("plain"))
        {
            let raw = if captures.name("plain").is_some() {
                value.as_str().trim_end_matches(['\'', '"'])
            } else {
                value.as_str()
            };
            let key = captures.name("key").unwrap();
            let env = matches!(&text[key.end()..value.start()], "=" | "=\"" | "='");
            if likely_assignment(key.as_str(), raw, env, !broad) {
                spans.push((value.start(), value.start() + raw.len()));
            }
        }
    }
    for captures in BEARER.captures_iter(text) {
        if let Some(value) = captures
            .name("value")
            .filter(|v| (broad || v.len() >= 16) && !REFERENCE.is_match(v.as_str()))
        {
            spans.push((value.start(), value.end()));
        }
    }
    url_password_spans(text, &mut spans);
    for token in TOKENS.find_iter(text).filter(|_| entropy_pass) {
        let value = token.as_str();
        if random_token(value) {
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

    fn random(length: usize) -> String {
        "q7Rk2VxP9mTz4LwB8nHc6JdF3sGy5KaE"
            .chars()
            .cycle()
            .take(length)
            .collect()
    }

    #[test]
    fn provider_tokens_are_hidden_everywhere() {
        let hex = "3f786850e387550fdab836ed7e6dc881de23001b";
        for secret in [
            format!("glpat-{}", random(20)),
            format!("AIza{}", random(35)),
            format!("GOCSPX-{}", random(28)),
            format!("gsk_{}", random(52)),
            format!("hf_{}", random(34)),
            format!("sk_live_{}", random(24)),
            format!("rk_live_{}", random(24)),
            format!("whsec_{}", random(32)),
            format!("7123456789:AA{}", random(33)),
            format!("SK{}", &hex[..32]),
            format!("SG.{}.{}", random(22), random(43)),
            format!("npm_{}", random(36)),
            format!("pypi-AgEIcHlwaS5vcmc{}", random(60)),
            format!("vcp_{}", random(56)),
            format!("sbp_{hex}"),
            format!("e2b_{hex}"),
            format!("ibk_{}", random(40)),
            format!("dop_v1_{hex}{}", &hex[..24]),
            format!("lin_api_{}", random(40)),
            format!(
                "hooks.slack.com/services/T0AB1CD2E/B0AB1CD2E/{}",
                random(24)
            ),
            format!("discord.com/api/webhooks/123456789012345678/{}", random(68)),
        ] {
            let text = format!("got {secret} back");
            for redaction in [redact_high_confidence(&text), redact_known(&text)] {
                assert_eq!(redaction.sanitized_text, "got [REDACTED] back", "{secret}");
            }
        }
    }

    #[test]
    fn keeps_assignment_boundaries_and_hides_complete_values() {
        for redact in [redact, redact_high_confidence, redact_known] {
            let raw = random(32);
            for key in [
                "API_KEY=",
                "Authorization: Basic ",
                "Authorization: token ",
                "AccountKey=",
            ] {
                assert_eq!(
                    redact(&format!("{key}{raw}")).sanitized_text,
                    format!("{key}[REDACTED]")
                );
            }
            let input = format!("password: ${{DB_PASSWORD}}-{raw}");
            assert_eq!(redact(&input).sanitized_text, "password: [REDACTED]");
            assert_eq!(redact("DB_PASSWORD=********").redacted_items_count, 0);
        }
    }

    #[test]
    fn harmless_text_stays_readable() {
        for text in [
            "https://github.com/dhruvil-codes/airgap/actions/runs/20611824871",
            "https://github.com/a/b/commit/3f786850e387550fdab836ed7e6dc881de23001b",
            "pod/web-7d4b9c6f5d-x2x9k Running",
            "target/release/deps/airgap-8f3c9d1e2b4a5f6c.d",
            r#""integrity": "sha512-9r3rSGLgRzEVHiD+ZFGl4ZHfUs9I2wH7/eZ1Vb+pPyVUyOAYxPpOJzkkv0NwNsT4QXsdgMEw1tZQ1tYtqVA4xA==""#,
            "apiKey: process.env.OPENAI_API_KEY",
            "api_key = os.environ[\"OPENAI_API_KEY\"]",
            "Set API_KEY=your-api-key-here in .env",
            "password: ${DB_PASSWORD}",
            "password: {{ .Values.dbPassword }}",
            "token: ${{ secrets.GITHUB_TOKEN }}",
            "SECRET_KEY=<your-secret-key>",
            "API_KEY=[REDACTED]",
            "password: null",
        ] {
            assert_eq!(redact(text).sanitized_text, text);
        }
        for (text, hidden) in [
            ("password: $ecret123!", "password: [REDACTED]"),
            ("password: example2024", "password: [REDACTED]"),
            (
                "-e \"DB_PASSWORD=hunter2\"",
                "-e \"DB_PASSWORD=[REDACTED]\"",
            ),
            (
                "Authorization: Basic dTpodW50ZXIy",
                "Authorization: Basic [REDACTED]",
            ),
        ] {
            assert_eq!(redact(text).sanitized_text, hidden);
        }
        assert_eq!(redact(&random(24)).sanitized_text, "[REDACTED]");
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
