//! Local append-only audit log at `~/.airgap/audit.jsonl`: one JSON line per tool run. Each
//! line carries the SHA-256 of the line before it, so an edited, reordered or deleted line
//! breaks the chain. `AIRGAP_AUDIT_LOG=0` turns it off. Lines hold run metadata only, never
//! file contents or command output, and commands and errors pass through the redactor first.

use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    config::{Backend, Config},
    cost,
    network::NetworkPolicy,
    policy::Severity,
    tools::secrets::redact,
};

/// `prev_hash` of the first line.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_COMMAND_CHARS: usize = 1000;
const MAX_MESSAGE_CHARS: usize = 300;
const MAX_FINDINGS: usize = 50;
/// Entries stay far below this, so the previous line always fits in one tail read.
const TAIL_BYTES: u64 = 64 * 1024;

pub const AUDIT_HELP: &str = "Usage: airgap audit-log verify [--file PATH]
       airgap audit-log export --format jsonl|sarif [--out PATH] [--file PATH]

verify  checks the hash chain of the audit log: every line must carry the SHA-256 of the line
        before it. It prints the entry count and the head hash; keep the head hash somewhere
        else to detect later removal of the newest lines.
export  verifies the chain, then writes the log as JSON lines, or its injection, supply-chain
        and code findings as SARIF 2.1.0 for GitHub code scanning (findings without a file
        location are included but code scanning does not display them).

The log is ~/.airgap/audit.jsonl, one line per airgap tool run. AIRGAP_AUDIT_LOG=0 turns
it off.";

pub const USAGE_HELP: &str = "Usage: airgap usage [--month YYYY-MM] [--file PATH]

Totals the audit log for one UTC month (default: the current month): runs, sandbox seconds
and estimated cost by backend. Estimates use published list prices for paid cloud
backends; local, SSH and local-only tools cost $0.";

/// What a caller knows about a run before it finishes.
pub struct Run {
    pub tool: &'static str,
    pub source: &'static str,
    /// True when the run starts a sandbox and can cost money.
    pub sandboxed: bool,
    pub command: Option<String>,
    pub git_ref: Option<String>,
    pub network: Option<NetworkPolicy>,
}

impl Run {
    /// A tool that runs on this machine without a sandbox.
    pub fn local(tool: &'static str) -> Self {
        Self {
            tool,
            source: "mcp",
            sandboxed: false,
            command: None,
            git_ref: None,
            network: None,
        }
    }

    pub fn sandbox(
        tool: &'static str,
        command: Option<&str>,
        git_ref: Option<&str>,
        network: Option<&NetworkPolicy>,
    ) -> Self {
        Self {
            tool,
            source: "mcp",
            sandboxed: true,
            command: command.map(str::to_owned),
            git_ref: git_ref.map(str::to_owned),
            network: network.cloned(),
        }
    }

    pub fn cli(mut self) -> Self {
        self.source = "cli";
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// `injection`, `supply` or `code`.
    pub kind: String,
    pub rule: String,
    pub severity: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub seq: u64,
    pub ts: String,
    pub tool: String,
    /// `mcp` or `cli`.
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Sandbox backend, or `local` for tools that start no sandbox.
    pub backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    pub duration_ms: u64,
    pub est_cost_usd: f64,
    #[serde(default)]
    pub injection_findings: u64,
    #[serde(default)]
    pub supply_findings: u64,
    #[serde(default)]
    pub code_findings: u64,
    /// Secrets replaced in the logged command plus, for the redaction tool, in its input.
    #[serde(default)]
    pub redactions: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_signer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
    pub prev_hash: String,
}

/// The log location, or `None` when `AIRGAP_AUDIT_LOG` turns it off or there is no home
/// directory. Read from the process environment only, never from workspace `.env` files.
pub fn log_path() -> Option<PathBuf> {
    if is_off(&std::env::var("AIRGAP_AUDIT_LOG").unwrap_or_default()) {
        return None;
    }
    crate::setup::home_dir().map(|home| home.join(".airgap").join("audit.jsonl"))
}

fn is_off(setting: &str) -> bool {
    matches!(
        setting.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "off" | "no"
    )
}

/// Appends one entry for a finished run. Logging never fails the run; problems go to stderr.
pub fn record(
    run: &Run,
    config: &Config,
    outcome: Result<&Value, &anyhow::Error>,
    duration_ms: u64,
) {
    let Some(path) = log_path() else {
        return;
    };
    if let Err(error) = append(&path, entry(run, config, outcome, duration_ms)) {
        eprintln!(
            "airgap: audit log {} not written: {}",
            path.display(),
            redact(&format!("{error:#}")).sanitized_text
        );
    }
}

/// Builds the entry for a run from its result, without `seq` and `prev_hash`.
pub fn entry(
    run: &Run,
    config: &Config,
    outcome: Result<&Value, &anyhow::Error>,
    duration_ms: u64,
) -> Entry {
    let command = run.command.as_deref().map(redact);
    let mut entry = Entry {
        ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        tool: run.tool.into(),
        source: run.source.into(),
        git_ref: run
            .git_ref
            .as_deref()
            .map(|r| cap(&redact(r).sanitized_text, 200)),
        redactions: command
            .as_ref()
            .map_or(0, |r| r.redacted_items_count as u64),
        command: command.map(|r| cap(&r.sanitized_text, MAX_COMMAND_CHARS)),
        backend: if run.sandboxed {
            config.backend.name()
        } else {
            "local"
        }
        .into(),
        instance_type: (run.sandboxed && config.backend == Backend::AgentBox)
            .then(|| config.instance_type.clone()),
        network: run.sandboxed.then(|| {
            run.network
                .clone()
                .unwrap_or_else(|| config.policy.default_network())
                .describe()
        }),
        ok: outcome.is_ok(),
        duration_ms,
        ..Entry::default()
    };
    let reported_cost = match outcome {
        Ok(value) => fill_from_result(&mut entry, value),
        Err(error) => {
            entry.error = Some(cap(
                &redact(&format!("{error:#}")).sanitized_text,
                MAX_MESSAGE_CHARS,
            ));
            None
        }
    };
    // A failed run that took a second or more probably started a sandbox, so it is priced
    // from wall time; checks that fail before launch return in milliseconds.
    entry.est_cost_usd = match reported_cost {
        Some(cost) => cost,
        None if run.sandboxed && (entry.ok || duration_ms >= 1000) => {
            cost::estimate(config.backend, &config.instance_type, duration_ms)
        }
        None => 0.0,
    };
    entry
}

/// Copies metadata from a tool result; returns the sandbox cost the result reports.
fn fill_from_result(entry: &mut Entry, value: &Value) -> Option<f64> {
    let execution = value
        .get("execution")
        .filter(|e| e.is_object())
        .unwrap_or(value);
    entry.exit_code = execution.get("exit_code").and_then(Value::as_i64);
    let reported_cost = execution.get("est_cost_usd").and_then(Value::as_f64);
    entry.git_sha = text(value, "head_sha").map(|sha| cap(&sha, 64));
    entry.repo = value.get("pr").and_then(|pr| {
        Some(format!(
            "{}/{}#{}",
            pr.get("owner")?.as_str()?,
            pr.get("repo")?.as_str()?,
            pr.get("number")?.as_u64()?
        ))
    });
    if let Some(receipt) = value.get("evidence_receipt") {
        entry.receipt_sha256 = text(receipt, "sha256");
        entry.receipt_signer = text(receipt, "signer");
        entry.receipt_signature = text(receipt, "signature");
    }
    entry.redactions += value
        .get("redacted_items_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut findings = Vec::new();
    let injection = value.get("injection_scan").unwrap_or(value);
    if let Some(level) = injection.get("threat_level").and_then(Value::as_str) {
        let severity = match level {
            "malicious" => "high",
            "suspicious" => "medium",
            _ => "low",
        };
        for message in
            strings(injection, "findings").chain(strings(injection, "heuristic_findings"))
        {
            entry.injection_findings += 1;
            findings.push(finding(
                "injection",
                "airgap/prompt-injection",
                severity,
                message,
                None,
                None,
            ));
        }
    }
    let supply = value.get("supply_audit").unwrap_or(value);
    if supply.get("risk_score").is_some() {
        let manifests: Vec<&str> = value
            .get("audited_manifests")
            .and_then(Value::as_array)
            .map(|list| list.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let path = (manifests.len() == 1).then(|| manifests[0].to_owned());
        for message in strings(supply, "flagged_scripts") {
            entry.supply_findings += 1;
            findings.push(finding(
                "supply",
                "airgap/supply-chain",
                "high",
                message,
                path.clone(),
                None,
            ));
        }
        for advisory in supply
            .get("advisories")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            entry.supply_findings += 1;
            let label = advisory
                .get("severity")
                .and_then(Value::as_str)
                .unwrap_or("");
            let message = format!(
                "{} {}@{}: {}",
                advisory
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("advisory"),
                advisory
                    .get("package")
                    .and_then(Value::as_str)
                    .unwrap_or("?"),
                advisory
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or("?"),
                advisory
                    .get("summary")
                    .and_then(Value::as_str)
                    .unwrap_or("published advisory"),
            );
            findings.push(finding(
                "supply",
                "airgap/advisory",
                Severity::from_label(label).name(),
                &message,
                path.clone(),
                None,
            ));
        }
    }
    for item in value
        .get("confirmed_vulnerabilities")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        entry.code_findings += 1;
        let severity = item
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("high");
        findings.push(finding(
            "code",
            "airgap/code-review",
            Severity::from_label(severity).name(),
            item.get("title")
                .and_then(Value::as_str)
                .unwrap_or("finding"),
            text(item, "path"),
            item.get("line").and_then(Value::as_u64),
        ));
    }
    findings.truncate(MAX_FINDINGS);
    entry.findings = findings;
    // A PR blocked before its sandbox starts has nothing to bill.
    if value.get("status").and_then(Value::as_str) == Some("blocked") {
        return Some(0.0);
    }
    reported_cost
}

fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn strings<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a str> {
    value
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

fn finding(
    kind: &str,
    rule: &str,
    severity: &str,
    message: &str,
    path: Option<String>,
    line: Option<u64>,
) -> Finding {
    Finding {
        kind: kind.into(),
        rule: rule.into(),
        severity: severity.into(),
        message: cap(&redact(message).sanitized_text, MAX_MESSAGE_CHARS),
        path: path.map(|p| cap(&p, 300)),
        line,
    }
}

fn cap(text: &str, limit: usize) -> String {
    let single: String = text.replace(['\n', '\r'], " ");
    if single.chars().count() <= limit {
        return single;
    }
    let mut out: String = single.chars().take(limit).collect();
    out.push('…');
    out
}

fn hash_line(line: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for byte in Sha256::digest(line) {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Appends `entry` under an exclusive file lock, chaining it to the current last line.
pub fn append(path: &Path, mut entry: Entry) -> Result<Entry> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).context("cannot create the audit log directory")?;
    }
    let mut options = OpenOptions::new();
    options.create(true).read(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).context("cannot open the audit log")?;
    file.lock().context("cannot lock the audit log")?;
    let (seq, prev_hash) = tail_link(&mut file)?;
    entry.seq = seq;
    entry.prev_hash = prev_hash;
    let mut line = serde_json::to_string(&entry)?;
    line.push('\n');
    file.write_all(line.as_bytes())
        .context("cannot write the audit log")?;
    file.flush().context("cannot write the audit log")?;
    Ok(entry)
}

/// The next sequence number and the hash of the last line.
fn tail_link(file: &mut std::fs::File) -> Result<(u64, String)> {
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok((0, GENESIS.into()));
    }
    let start = len.saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut tail = Vec::new();
    std::io::Read::by_ref(file)
        .take(TAIL_BYTES)
        .read_to_end(&mut tail)?;
    ensure!(
        tail.last() == Some(&b'\n'),
        "the audit log does not end with a newline; run airgap audit-log verify"
    );
    let body = &tail[..tail.len() - 1];
    let line_start = match body.iter().rposition(|b| *b == b'\n') {
        Some(index) => index + 1,
        None if start == 0 => 0,
        None => bail!("the last audit log line exceeds 64 KiB; run airgap audit-log verify"),
    };
    let line = &body[line_start..];
    let seq = serde_json::from_slice::<Value>(line)
        .ok()
        .and_then(|value| value.get("seq").and_then(Value::as_u64))
        .context("the last audit log line is not an audit entry; run airgap audit-log verify")?;
    Ok((seq + 1, hash_line(line)))
}

#[derive(Debug)]
pub struct Chain {
    pub entries: Vec<Entry>,
    /// Hash of the last line, or `GENESIS` for an empty log.
    pub head: String,
}

/// Checks that every line parses, is numbered in order and names the hash of the line before.
pub fn verify_chain(raw: &[u8]) -> Result<Chain> {
    let mut chain = Chain {
        entries: Vec::new(),
        head: GENESIS.into(),
    };
    if raw.is_empty() {
        return Ok(chain);
    }
    ensure!(
        raw.ends_with(b"\n"),
        "the audit log does not end with a newline; its last line was cut or edited"
    );
    for (index, line) in raw[..raw.len() - 1].split(|b| *b == b'\n').enumerate() {
        let number = index + 1;
        let entry: Entry = serde_json::from_slice(line)
            .with_context(|| format!("line {number} is not an audit entry"))?;
        ensure!(
            entry.prev_hash == chain.head,
            "line {number}: prev_hash does not match the line before it; the log was edited, reordered or had lines removed"
        );
        ensure!(
            entry.seq == index as u64,
            "line {number}: sequence number {} where {index} was expected; lines were removed or reordered",
            entry.seq
        );
        chain.head = hash_line(line);
        chain.entries.push(entry);
    }
    Ok(chain)
}

/// Bounded tail read window for `airgap://audit/recent`.
const RECENT_TAIL_BYTES: u64 = 256 * 1024;

/// Recent redacted audit log entries for `airgap://audit/recent`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecentAudit {
    pub enabled: bool,
    pub exists: bool,
    pub returned: usize,
    pub entries: Vec<Entry>,
}

/// Reads up to `limit` most recent entries from the default local audit log.
pub fn recent_entries(limit: usize) -> Result<RecentAudit> {
    let Some(path) = log_path() else {
        return Ok(RecentAudit {
            enabled: false,
            exists: false,
            returned: 0,
            entries: Vec::new(),
        });
    };
    recent_entries_at(&path, limit)
}

/// Reads up to `limit` most recent entries from `path` using a bounded tail window.
pub fn recent_entries_at(path: &Path, limit: usize) -> Result<RecentAudit> {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RecentAudit {
                enabled: true,
                exists: false,
                returned: 0,
                entries: Vec::new(),
            });
        }
        Err(_) => bail!("cannot read the audit log {}", path.display()),
    };
    let len = file
        .metadata()
        .context("cannot inspect the audit log")?
        .len();
    if len == 0 || limit == 0 {
        return Ok(RecentAudit {
            enabled: true,
            exists: true,
            returned: 0,
            entries: Vec::new(),
        });
    }
    let start = len.saturating_sub(RECENT_TAIL_BYTES);
    file.seek(SeekFrom::Start(start))
        .context("cannot seek the audit log")?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    file.read_to_end(&mut buf)
        .context("cannot read the audit log")?;
    let slice = if start > 0 {
        match buf.iter().position(|b| *b == b'\n') {
            Some(pos) => &buf[pos + 1..],
            None => &[][..],
        }
    } else {
        &buf[..]
    };
    let mut parsed: Vec<Entry> = slice
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .filter_map(|line| serde_json::from_slice::<Entry>(line).ok())
        .collect();
    if parsed.len() > limit {
        parsed = parsed.split_off(parsed.len() - limit);
    }
    let returned = parsed.len();
    Ok(RecentAudit {
        enabled: true,
        exists: true,
        returned,
        entries: parsed,
    })
}

fn read_log(path: &Path) -> Result<Vec<u8>> {
    match std::fs::read(path) {
        Ok(raw) => Ok(raw),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => bail!("cannot read the audit log {}", path.display()),
    }
}

fn current_month() -> String {
    chrono::Utc::now().to_rfc3339()[..7].to_owned()
}

fn valid_month(month: &str) -> bool {
    let bytes = month.as_bytes();
    bytes.len() == 7
        && bytes[4] == b'-'
        && bytes[..4].iter().chain(&bytes[5..]).all(u8::is_ascii_digit)
        && matches!(month[5..].parse::<u8>(), Ok(1..=12))
}

#[derive(Debug, Default, PartialEq)]
pub struct Totals {
    pub runs: u64,
    pub seconds: f64,
    pub est_cost_usd: f64,
}

/// Totals for entries whose UTC timestamp falls in `month` (`YYYY-MM`), overall and by backend.
pub fn usage_for(entries: &[Entry], month: &str) -> (Totals, BTreeMap<String, Totals>) {
    let mut total = Totals::default();
    let mut by_backend: BTreeMap<String, Totals> = BTreeMap::new();
    for entry in entries.iter().filter(|e| e.ts.starts_with(month)) {
        for totals in [
            &mut total,
            by_backend.entry(entry.backend.clone()).or_default(),
        ] {
            totals.runs += 1;
            totals.seconds += entry.duration_ms as f64 / 1000.0;
            totals.est_cost_usd = cost::round_usd(totals.est_cost_usd + entry.est_cost_usd);
        }
    }
    (total, by_backend)
}

/// Fails closed before a paid run once this month's estimated spend reaches the budget.
pub fn check_budget(config: &Config) -> Result<()> {
    let Some(cap) = config.monthly_budget_usd else {
        return Ok(());
    };
    if !cost::is_paid(config.backend) {
        return Ok(());
    }
    let path = log_path().context(
        "a monthly budget is set (AIRGAP_MONTHLY_BUDGET_USD or policy monthly_budget_usd), but the audit log that records spend is off (AIRGAP_AUDIT_LOG=0) or there is no home directory; turn the log on or remove the budget",
    )?;
    check_budget_at(&path, cap, config.backend, &current_month())
}

pub fn check_budget_at(path: &Path, cap: f64, backend: Backend, month: &str) -> Result<()> {
    let chain = verify_chain(&read_log(path)?).with_context(|| {
        format!(
            "the audit log {} failed verification, so the monthly budget cannot be checked",
            path.display()
        )
    })?;
    let (total, _) = usage_for(&chain.entries, month);
    ensure!(
        total.est_cost_usd < cap,
        "monthly budget reached: estimated sandbox spend for {month} is ${:.4} against a cap of ${cap:.2} (AIRGAP_MONTHLY_BUDGET_USD or policy monthly_budget_usd), so the {} run was not started; run airgap usage for totals",
        total.est_cost_usd,
        backend.name()
    );
    Ok(())
}

/// SARIF 2.1.0 with one result per logged finding.
pub fn sarif(entries: &[Entry]) -> Value {
    let mut rules = BTreeMap::new();
    let mut results = Vec::new();
    for entry in entries {
        for finding in &entry.findings {
            rules.entry(finding.rule.clone()).or_insert_with(|| {
                let description = match finding.rule.as_str() {
                    "airgap/prompt-injection" => "Prompt injection in untrusted text",
                    "airgap/supply-chain" => "Install-time code or risky dependency source",
                    "airgap/advisory" => "Published vulnerability advisory",
                    "airgap/code-review" => "Source-reviewed security finding",
                    _ => "airgap finding",
                };
                json!({
                    "id": finding.rule,
                    "shortDescription": {"text": description},
                    "helpUri": "https://www.useairgap.dev",
                })
            });
            let mut properties = json!({
                "kind": finding.kind,
                "severity": finding.severity,
                "tool": entry.tool,
                "timestamp": entry.ts,
                "audit_seq": entry.seq,
            });
            for (key, value) in [("repo", &entry.repo), ("git_sha", &entry.git_sha)] {
                if let Some(value) = value {
                    properties[key] = json!(value);
                }
            }
            let mut result = json!({
                "ruleId": finding.rule,
                "level": match finding.severity.as_str() {
                    "critical" | "high" => "error",
                    "medium" => "warning",
                    _ => "note",
                },
                "message": {"text": finding.message},
                "properties": properties,
            });
            if let Some(path) = &finding.path {
                result["locations"] = json!([{
                    "physicalLocation": {
                        "artifactLocation": {"uri": path},
                        "region": {"startLine": finding.line.unwrap_or(1).max(1)},
                    }
                }]);
            }
            results.push(result);
        }
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "airgap",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://www.useairgap.dev",
                "rules": rules.into_values().collect::<Vec<_>>(),
            }},
            "results": results,
        }],
    })
}

fn default_path() -> Result<PathBuf> {
    crate::setup::home_dir()
        .map(|home| home.join(".airgap").join("audit.jsonl"))
        .context("no home directory; pass --file PATH")
}

fn value_of(args: &[String], index: usize) -> Result<&str> {
    args.get(index + 1)
        .map(String::as_str)
        .with_context(|| format!("{} needs a value", args[index]))
}

/// CLI entry point for `airgap audit-log`.
pub fn run(args: &[String]) -> Result<()> {
    let Some(action) = args.first().map(String::as_str) else {
        bail!("missing action; run airgap audit-log --help");
    };
    if matches!(action, "--help" | "-h" | "help") {
        println!("{AUDIT_HELP}");
        return Ok(());
    }
    let mut file = None;
    let mut format = None;
    let mut out = None;
    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "--file" => file = Some(PathBuf::from(value_of(args, index)?)),
            "--format" if action == "export" => format = Some(value_of(args, index)?.to_owned()),
            "--out" if action == "export" => out = Some(PathBuf::from(value_of(args, index)?)),
            "--help" | "-h" => {
                println!("{AUDIT_HELP}");
                return Ok(());
            }
            other => bail!("unknown argument '{other}'; run airgap audit-log --help"),
        }
        index += 2;
    }
    let path = match file {
        Some(path) => path,
        None => default_path()?,
    };
    let raw = read_log(&path)?;
    let chain = verify_chain(&raw)
        .with_context(|| format!("audit log {} failed verification", path.display()))?;
    match action {
        "verify" => {
            println!("File     {}", path.display());
            println!("Entries  {}", chain.entries.len());
            println!("Chain    verified");
            println!("Head     {}", chain.head);
            Ok(())
        }
        "export" => {
            let body = match format.as_deref() {
                Some("jsonl") => raw,
                Some("sarif") => {
                    let mut text = serde_json::to_string_pretty(&sarif(&chain.entries))?;
                    text.push('\n');
                    text.into_bytes()
                }
                Some(other) => bail!("--format must be jsonl or sarif, not '{other}'"),
                None => bail!("--format jsonl or --format sarif is required"),
            };
            match out {
                Some(out) => write_export(&path, &out, &body)
                    .with_context(|| format!("cannot write {}", out.display())),
                None => std::io::stdout()
                    .write_all(&body)
                    .context("cannot write to stdout"),
            }
        }
        other => bail!("unknown action '{other}'; use verify or export"),
    }
}

fn write_export(log: &Path, out: &Path, body: &[u8]) -> Result<()> {
    use same_file::Handle;

    ensure!(log != out, "output must differ from the audit log");
    // Compare the opened file before truncating it, including hard links and symlinks.
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(out)?;
    let mut target = Handle::from_file(file)?;
    if log.try_exists()? {
        ensure!(
            Handle::from_path(log)? != target,
            "output must differ from the audit log"
        );
    }
    target.as_file().set_len(0)?;
    target.as_file_mut().write_all(body)?;
    Ok(())
}

/// CLI entry point for `airgap usage`.
pub fn usage(args: &[String]) -> Result<()> {
    let mut month = None;
    let mut file = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--month" => {
                let value = value_of(args, index)?;
                ensure!(valid_month(value), "--month must look like 2026-12");
                month = Some(value.to_owned());
            }
            "--file" => file = Some(PathBuf::from(value_of(args, index)?)),
            "--help" | "-h" => {
                println!("{USAGE_HELP}");
                return Ok(());
            }
            other => bail!("unknown argument '{other}'; run airgap usage --help"),
        }
        index += 2;
    }
    let month = month.unwrap_or_else(current_month);
    let path = match file {
        Some(path) => path,
        None => default_path()?,
    };
    let chain = verify_chain(&read_log(&path)?)
        .with_context(|| format!("audit log {} failed verification", path.display()))?;
    let (total, by_backend) = usage_for(&chain.entries, &month);
    println!("Month      {month}");
    println!("Runs       {}", total.runs);
    println!("Seconds    {:.1}", total.seconds);
    println!("Est. cost  ${:.4}", total.est_cost_usd);
    for (backend, totals) in &by_backend {
        println!(
            "  {backend:<9} {:>6} runs {:>10.1} s  ${:.4}",
            totals.runs, totals.seconds, totals.est_cost_usd
        );
    }
    if let Ok(config) = Config::discover() {
        if let Some(cap) = config.monthly_budget_usd {
            println!("Budget     ${cap:.2} per month");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::NetworkMode;

    fn config() -> Config {
        Config::from_values(BTreeMap::from([(
            "AIRGAP_SANDBOX_BACKEND".to_owned(),
            "agentbox".to_owned(),
        )]))
        .unwrap()
    }

    fn sample(tool: &'static str, ts: &str, backend: &str, cost: f64) -> Entry {
        Entry {
            ts: ts.into(),
            tool: tool.into(),
            source: "mcp".into(),
            backend: backend.into(),
            ok: true,
            duration_ms: 2000,
            est_cost_usd: cost,
            ..Entry::default()
        }
    }

    #[test]
    fn the_off_switch_accepts_common_spellings() {
        for off in ["0", "false", "OFF", " no "] {
            assert!(is_off(off), "{off}");
        }
        for on in ["", "1", "true", "yes"] {
            assert!(!is_off(on), "{on}");
        }
    }

    #[test]
    fn sandbox_runs_record_metadata_and_redact_the_command() {
        let command = format!("curl -H 'Authorization: token ghp_{}' x", "a1".repeat(18));
        let run = Run::sandbox(
            "airgap_sandbox_run",
            Some(command.as_str()),
            Some("HEAD~1"),
            Some(&NetworkPolicy::Mode(NetworkMode::None)),
        );
        let result = json!({
            "exit_code": 0, "stdout": "SECRET OUTPUT", "duration_ms": 61000,
            "est_cost_usd": 0.005667, "passed": true,
        });
        let entry = entry(&run, &config(), Ok(&result), 62_000);
        let command = entry.command.as_deref().unwrap();
        assert!(!command.contains("ghp_"), "{command}");
        assert!(entry.redactions >= 1);
        assert_eq!(entry.exit_code, Some(0));
        assert_eq!(entry.est_cost_usd, 0.005667);
        assert_eq!(entry.backend, "agentbox");
        assert_eq!(entry.instance_type.as_deref(), Some("gmi.sandbox.medium"));
        assert_eq!(entry.network.as_deref(), Some("none"));
        assert_eq!(entry.git_ref.as_deref(), Some("HEAD~1"));
        assert!(entry.ok && entry.error.is_none());
        let line = serde_json::to_string(&entry).unwrap();
        assert!(!line.contains("SECRET OUTPUT"));
    }

    #[test]
    fn pr_results_record_sha_receipt_and_findings() {
        let run = Run::sandbox("airgap_verify_pr", None, None, None).cli();
        let result = json!({
            "status": "blocked", "head_sha": "abc123", "pr": {"owner": "o", "repo": "r", "number": 7},
            "audited_manifests": ["package.json"],
            "injection_scan": {"threat_level": "suspicious", "findings": ["ignore previous instructions"], "heuristic_findings": ["override"]},
            "supply_audit": {"risk_score": "high", "flagged_scripts": ["postinstall: curl | sh"], "advisories": [
                {"ecosystem": "npm", "package": "lodash", "version": "4.17.0", "id": "GHSA-1", "severity": "MODERATE", "summary": "proto"}
            ]},
            "execution": null,
            "evidence_receipt": {"sha256": "d".repeat(64), "signer": "pub", "signature": "sig"},
        });
        let entry = entry(&run, &config(), Ok(&result), 500);
        assert_eq!(entry.source, "cli");
        assert_eq!(entry.repo.as_deref(), Some("o/r#7"));
        assert_eq!(entry.git_sha.as_deref(), Some("abc123"));
        assert_eq!(
            entry.receipt_sha256.as_deref(),
            Some("d".repeat(64).as_str())
        );
        assert_eq!(entry.receipt_signature.as_deref(), Some("sig"));
        assert_eq!(entry.injection_findings, 2);
        assert_eq!(entry.supply_findings, 2);
        assert_eq!(entry.findings.len(), 4);
        let advisory = entry
            .findings
            .iter()
            .find(|f| f.rule == "airgap/advisory")
            .unwrap();
        assert_eq!(advisory.severity, "medium");
        assert_eq!(advisory.path.as_deref(), Some("package.json"));
        // A PR blocked before its sandbox starts is not billed.
        assert_eq!(entry.est_cost_usd, 0.0);
    }

    #[test]
    fn local_tools_and_early_failures_cost_nothing() {
        let redacted = json!({"sanitized_text": "x", "redacted_items_count": 3});
        let entry1 = entry(
            &Run::local("airgap_redact_secrets"),
            &config(),
            Ok(&redacted),
            5_000,
        );
        assert_eq!(entry1.backend, "local");
        assert_eq!(entry1.redactions, 3);
        assert_eq!(entry1.est_cost_usd, 0.0);
        assert!(entry1.network.is_none() && entry1.instance_type.is_none());

        let error = anyhow::anyhow!("bad token sk-abcdefghijklmnopqrstuvwxyz in\nrequest");
        let run = Run::sandbox("airgap_sandbox_run", Some("ls"), None, None);
        let early = entry(&run, &config(), Err(&error), 20);
        assert!(!early.ok);
        assert_eq!(early.est_cost_usd, 0.0);
        let message = early.error.unwrap();
        assert!(
            !message.contains("sk-abc") && !message.contains('\n'),
            "{message}"
        );
        let late = entry(&run, &config(), Err(&error), 90_000);
        assert!(late.est_cost_usd > 0.0);

        let audit = json!({"confirmed_vulnerabilities": [{"title": "SQL injection", "severity": "critical", "path": "src/db.rs", "line": 12}]});
        let code = entry(
            &Run::sandbox("airgap_audit_repo", None, None, None),
            &config(),
            Ok(&audit),
            10,
        );
        assert_eq!(code.code_findings, 1);
        assert_eq!(code.findings[0].path.as_deref(), Some("src/db.rs"));
        assert_eq!(code.findings[0].line, Some(12));
    }

    #[test]
    fn appended_lines_form_a_verifiable_chain() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("nested").join("audit.jsonl");
        for index in 0..3 {
            let written =
                append(&path, sample("t", "2026-12-01T00:00:00Z", "agentbox", 0.01)).unwrap();
            assert_eq!(written.seq, index);
        }
        let raw = std::fs::read(&path).unwrap();
        let chain = verify_chain(&raw).unwrap();
        assert_eq!(chain.entries.len(), 3);
        assert_eq!(chain.entries[0].prev_hash, GENESIS);
        let last_line = raw[..raw.len() - 1].rsplit(|b| *b == b'\n').next().unwrap();
        assert_eq!(chain.head, hash_line(last_line));
        assert_eq!(verify_chain(b"").unwrap().head, GENESIS);

        let missing = recent_entries_at(&temp.path().join("nope.jsonl"), 10).unwrap();
        assert!(missing.enabled && !missing.exists && missing.entries.is_empty());

        let recent = recent_entries_at(&path, 2).unwrap();
        assert!(recent.enabled && recent.exists);
        assert_eq!(recent.returned, 2);
        assert_eq!(recent.entries[0].seq, 1);
        assert_eq!(recent.entries[1].seq, 2);
    }

    #[test]
    fn edits_deletions_and_reordering_break_the_chain() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("audit.jsonl");
        for _ in 0..3 {
            append(&path, sample("t", "2026-12-01T00:00:00Z", "agentbox", 0.5)).unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();

        let edited = text.replacen("0.5", "0.0", 1);
        let error = verify_chain(edited.as_bytes()).unwrap_err().to_string();
        assert!(error.contains("line 2"), "{error}");

        let deleted = format!("{}\n{}\n", lines[0], lines[2]);
        assert!(verify_chain(deleted.as_bytes()).is_err());
        let first_removed = format!("{}\n{}\n", lines[1], lines[2]);
        assert!(verify_chain(first_removed.as_bytes()).is_err());
        let reordered = format!("{}\n{}\n{}\n", lines[1], lines[0], lines[2]);
        assert!(verify_chain(reordered.as_bytes()).is_err());
        assert!(verify_chain(text.trim_end().as_bytes()).is_err());
        assert!(verify_chain(format!("{text}not json\n").as_bytes()).is_err());

        // Appending after a broken tail fails instead of extending a bad chain.
        std::fs::write(&path, format!("{text}garbage\n")).unwrap();
        assert!(append(&path, sample("t", "x", "local", 0.0)).is_err());
    }

    #[test]
    fn usage_totals_by_month_and_backend() {
        let entries = vec![
            sample("a", "2026-12-01T00:00:00Z", "agentbox", 0.25),
            sample("b", "2026-12-15T00:00:00Z", "agentbox", 0.5),
            sample("c", "2026-12-20T00:00:00Z", "local", 0.0),
            sample("d", "2026-11-30T23:59:59Z", "e2b", 9.0),
        ];
        let (total, by_backend) = usage_for(&entries, "2026-12");
        assert_eq!(total.runs, 3);
        assert_eq!(total.seconds, 6.0);
        assert_eq!(total.est_cost_usd, 0.75);
        assert_eq!(by_backend["agentbox"].runs, 2);
        assert_eq!(by_backend["local"].est_cost_usd, 0.0);
        assert!(!by_backend.contains_key("e2b"));
        assert!(valid_month("2026-12") && valid_month("2027-01"));
        for bad in ["2026-13", "2026-00", "2026/12", "26-12", "2026-1x"] {
            assert!(!valid_month(bad), "{bad}");
        }
    }

    #[test]
    fn the_budget_fails_closed_at_the_cap() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("audit.jsonl");
        let month = "2026-12";
        check_budget_at(&path, 1.0, Backend::AgentBox, month).unwrap();
        append(&path, sample("t", "2026-12-02T00:00:00Z", "agentbox", 0.6)).unwrap();
        check_budget_at(&path, 1.0, Backend::AgentBox, month).unwrap();
        append(&path, sample("t", "2026-12-03T00:00:00Z", "e2b", 0.4)).unwrap();
        let error = check_budget_at(&path, 1.0, Backend::AgentBox, month)
            .unwrap_err()
            .to_string();
        assert!(error.contains("monthly budget reached"), "{error}");
        assert!(error.contains("agentbox"), "{error}");
        // Last month's spend does not count.
        check_budget_at(&path, 1.0, Backend::AgentBox, "2027-01").unwrap();
        // A zero cap blocks every paid run.
        assert!(
            check_budget_at(&temp.path().join("none.jsonl"), 0.0, Backend::E2b, month).is_err()
        );
        // A tampered log cannot be used to check the budget.
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replacen("0.6", "0.0", 1);
        std::fs::write(&path, text).unwrap();
        let error = format!(
            "{:#}",
            check_budget_at(&path, 5.0, Backend::AgentBox, month).unwrap_err()
        );
        assert!(error.contains("failed verification"), "{error}");
    }

    #[test]
    fn free_backends_and_unset_budgets_skip_the_check() {
        let mut config = config();
        assert!(check_budget(&config).is_ok());
        config.backend = Backend::Docker;
        config.monthly_budget_usd = Some(0.0);
        assert!(check_budget(&config).is_ok());
    }

    #[test]
    fn sarif_lists_rules_levels_and_locations() {
        let mut entry = sample("airgap_verify_pr", "2026-12-01T00:00:00Z", "agentbox", 0.0);
        entry.git_sha = Some("abc".into());
        entry.findings = vec![
            finding(
                "supply",
                "airgap/supply-chain",
                "high",
                "postinstall",
                Some("package.json".into()),
                None,
            ),
            finding(
                "injection",
                "airgap/prompt-injection",
                "medium",
                "override",
                None,
                None,
            ),
            finding(
                "code",
                "airgap/code-review",
                "low",
                "weak hash",
                Some("src/a.rs".into()),
                Some(9),
            ),
        ];
        let report = sarif(&[entry]);
        assert_eq!(report["version"], "2.1.0");
        let run = &report["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "airgap");
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 3);
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 3);
        assert_eq!(results[0]["level"], "error");
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "package.json"
        );
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            1
        );
        assert_eq!(results[0]["properties"]["git_sha"], "abc");
        assert_eq!(results[1]["level"], "warning");
        assert!(results[1].get("locations").is_none());
        assert_eq!(results[2]["level"], "note");
        assert_eq!(
            results[2]["locations"][0]["physicalLocation"]["region"]["startLine"],
            9
        );
    }

    #[test]
    fn export_never_truncates_the_log_through_an_alias() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("audit.jsonl");
        append(&path, sample("exec", "2026-12-01T00:00:00Z", "docker", 0.0)).unwrap();
        let original = std::fs::read(&path).unwrap();
        let link = temp.path().join("hard-link");
        std::fs::hard_link(&path, &link).unwrap();
        #[cfg(unix)]
        let symlink = temp.path().join("symlink");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&path, &symlink).unwrap();
        for out in [
            &path,
            &link,
            #[cfg(unix)]
            &symlink,
        ] {
            for format in ["sarif", "jsonl"] {
                let result = run(&[
                    "export".into(),
                    "--format".into(),
                    format.into(),
                    "--file".into(),
                    path.display().to_string(),
                    "--out".into(),
                    out.display().to_string(),
                ]);
                assert_eq!(std::fs::read(&path).unwrap(), original);
                assert!(result.is_err());
            }
        }
    }

    #[test]
    fn cli_verifies_and_exports_a_log_file() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("audit.jsonl");
        let mut entry = sample("airgap_audit_supply", "2026-12-01T00:00:00Z", "local", 0.0);
        entry.findings = vec![finding(
            "supply",
            "airgap/supply-chain",
            "high",
            "postinstall",
            None,
            None,
        )];
        append(&path, entry).unwrap();
        let file = path.display().to_string();
        let file = file.as_str();
        let args = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        run(&args(&["verify", "--file", file])).unwrap();
        let out = temp.path().join("out.sarif").display().to_string();
        std::fs::write(&out, vec![b'x'; 8192]).unwrap();
        run(&args(&[
            "export",
            "--format",
            "sarif",
            "--out",
            out.as_str(),
            "--file",
            file,
        ]))
        .unwrap();
        let report: Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(report["runs"][0]["results"].as_array().unwrap().len(), 1);
        let jsonl = temp.path().join("out.jsonl").display().to_string();
        run(&args(&[
            "export",
            "--format",
            "jsonl",
            "--out",
            jsonl.as_str(),
            "--file",
            file,
        ]))
        .unwrap();
        assert_eq!(
            std::fs::read(&jsonl).unwrap(),
            std::fs::read(&path).unwrap()
        );
        assert!(run(&args(&["export", "--file", file])).is_err());
        assert!(run(&args(&["export", "--format", "csv", "--file", file])).is_err());
        assert!(run(&args(&["verify", "--format", "sarif", "--file", file])).is_err());
        assert!(run(&args(&["rotate", "--file", file])).is_err());
        assert!(run(&[]).is_err());
        usage(&args(&["--month", "2026-12", "--file", file])).unwrap();
        assert!(usage(&args(&["--month", "december"])).is_err());

        std::fs::write(&path, b"{}\n").unwrap();
        assert!(run(&args(&["verify", "--file", file])).is_err());
        assert!(usage(&args(&["--file", file])).is_err());
    }
}
