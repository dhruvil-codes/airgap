mod script;
mod targets;

pub use script::build_pr_script;
use script::Checkout;
pub use targets::{resolve_test_targets, SourcePairing, TestTargets};

use std::{sync::LazyLock, time::Instant};

use anyhow::{bail, ensure, Context, Result};
use futures_util::{stream, StreamExt};
use regex::Regex;
use reqwest::Client;
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    gmi::{
        agentbox::{AgentBox, ExecutionResult},
        maas::Maas,
        response_json,
    },
    network::NetworkPolicy,
    receipt::{Outcome, Receipt},
    tools::{
        injection::{self, InjectionRequest, InjectionResult, ThreatLevel},
        sandbox,
        static_scan::{self, DiffScanResult, RiskLevel},
        supply::{self, ManifestType, RiskScore, SupplyRequest, SupplyResult},
    },
};

const GITHUB_API_BASE: &str = "https://api.github.com";
const MAX_MANIFEST_FILES: usize = 20;
/// Total time verify_pr spends on OSV.dev lookups before reporting a warning.
const OSV_PR_BUDGET: std::time::Duration = std::time::Duration::from_secs(20);
const MAX_PR_FILE_PAGES: usize = 3;
const MAX_PR_FILES: usize = MAX_PR_FILE_PAGES * 100;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrVerifyRequest {
    /// Full GitHub pull request URL, e.g. `https://github.com/owner/repo/pull/123`. Use this, or `repo`
    /// plus `pr_number`.
    pub pr_url: Option<String>,
    /// GitHub repository in "owner/repo" format (required with `pr_number` if `pr_url` is omitted).
    pub repo: Option<String>,
    /// Pull request number (required with `repo` if `pr_url` is omitted).
    #[schemars(range(min = 1))]
    pub pr_number: Option<u64>,
    /// Optional command to run inside the checked-out PR workspace (e.g. a targeted vitest or node -e check).
    /// When omitted, Airgap auto-detects and runs the repository's native test suite.
    pub test_command: Option<String>,
    /// Optional build command override run before `test_command`.
    pub build_command: Option<String>,
    /// Force running the project's build script before `test_command`. When omitted, auto-builds if
    /// `test_command` references built artifacts (such as `dist/`).
    #[serde(default)]
    pub build_first: Option<bool>,
    /// Optional container image override. Auto-detected from PR files/language when omitted.
    pub image: Option<String>,
    /// Execution timeout in seconds (1..=1800). Defaults to the configured timeout or 300, whichever
    /// is larger.
    #[schemars(range(min = 1, max = 1800))]
    pub timeout_secs: Option<u64>,
    /// Block sandbox execution if supply-chain audit flags high-risk manifest changes (default: true).
    #[serde(default = "default_true")]
    pub fail_on_supply_risk: bool,
    /// Allow package manager install/postinstall lifecycle scripts inside the sandbox (default: false).
    #[serde(default)]
    pub allow_install_scripts: bool,
    /// Cap on returned characters per output stream (1000..=1000000, default 20000). Test counts
    /// are read from the full output before it is shortened.
    #[schemars(range(min = 1000, max = 1000000))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_chars: Option<usize>,
    /// Egress policy for the verification sandbox: "open" (default), "none", or
    /// {"allow": ["preset:github", "preset:npm"]}. The clone and package installs need network,
    /// so "none" usually fails. GMI AgentBox, Apple and SSH direct mode support only "open";
    /// Docker, Podman and SSH docker mode support "open" and "none"; E2B, Daytona, Runloop, Blaxel,
    /// Vercel and InstaBox support all three.
    /// A backend that cannot enforce it fails the call.
    pub network: Option<NetworkPolicy>,
    /// Query OSV.dev for published advisories on exact pinned versions in changed manifests
    /// (default: true). Sends only package names, ecosystems and versions. A failed or slow lookup
    /// is reported in `warnings`; a malicious-package (MAL-) advisory blocks like a supply flag.
    #[serde(default = "default_true")]
    pub osv: bool,
    /// Two-phase network lock: run git clone, dependency install and build with `network`, then
    /// block all outbound internet (`network: "none"`) at the hypervisor/container layer before
    /// executing the test suite (default: false). Supported on E2B, Daytona, Vercel, InstaBox, Docker,
    /// Podman (netavark) and SSH docker mode; unsupported backends fail closed before starting a VM.
    #[serde(default)]
    pub lock_network_for_tests: bool,
}

/// Optional fields empty, with supply-risk blocking on, matching the MCP tool defaults.
impl Default for PrVerifyRequest {
    fn default() -> Self {
        Self {
            pr_url: None,
            repo: None,
            pr_number: None,
            test_command: None,
            build_command: None,
            build_first: None,
            image: None,
            timeout_secs: None,
            fail_on_supply_risk: true,
            allow_install_scripts: false,
            max_output_chars: None,
            network: None,
            osv: true,
            lock_network_for_tests: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PrTarget {
    pub owner: String,
    pub repo: String,
    pub number: u64,
}

impl PrTarget {
    pub fn display_id(&self) -> String {
        format!("{}/{}#{}", self.owner, self.repo, self.number)
    }

    pub fn clone_url(&self) -> String {
        format!("https://github.com/{}/{}.git", self.owner, self.repo)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PrStatus {
    Verified,
    Failed,
    /// The command exited 0, but airgap could not confirm that tests ran and passed: no
    /// recognized test summary, no passing tests, or cut-off output. Not verified.
    Unconfirmed,
    Blocked,
}

/// The same command run on the PR's exact base commit in a fresh sandbox after the PR failed.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct BaseComparison {
    pub base_sha: String,
    /// Judged by the same rules as the PR run: verified, failed or unconfirmed.
    pub status: PrStatus,
    pub exit_code: i32,
    pub tests_passed: Option<u64>,
    pub tests_failed: Option<u64>,
    /// True only when the base run failed too. It does not mean the same tests failed.
    pub base_also_failed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_excerpt: Option<String>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct PrVerifyResult {
    pub status: PrStatus,
    pub verified: bool,
    pub pr: PrTarget,
    pub title: String,
    pub head_sha: String,
    pub base_ref: String,
    pub image: String,
    pub blocked_reason: Option<String>,
    pub injection_scan: InjectionResult,
    pub supply_audit: SupplyResult,
    pub audited_manifests: Vec<String>,
    /// Static scan of the lines the PR adds, from the GitHub patch of each changed file.
    pub diff_scan: DiffScanResult,
    /// Checks that could not finish, such as an OSV.dev lookup that failed or timed out.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub command_passed: Option<bool>,
    pub tests_passed: Option<u64>,
    pub tests_failed: Option<u64>,
    pub execution: Option<ExecutionResult>,
    pub evidence_receipt: Receipt,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub output_compacted: bool,
    /// Stable id of the failing output, also recorded in the receipt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_id: Option<String>,
    /// True when outbound internet was locked (`network: "none"`) before executing PR tests.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub network_locked_for_tests: bool,
    /// Why a run was not verified, in one sentence written by airgap.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    /// The last error lines of the run (or its last lines when none look like errors),
    /// redacted and shortened.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_excerpt: Option<String>,
    /// Set when the PR failed and its base commit was run for comparison.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_comparison: Option<BaseComparison>,
    /// Markdown summary with the airgap logo and footer, ready to post on the PR.
    pub pr_comment_markdown: String,
}

pub const LOGO_URL: &str = "https://www.useairgap.dev/docs/assets/logo-400.png";

/// Renders the PR comment for a finished verification.
pub fn pr_comment_markdown(result: &PrVerifyResult) -> String {
    let verdict = match result.status {
        PrStatus::Verified => "✅ Verified",
        PrStatus::Failed => "❌ Failed",
        PrStatus::Unconfirmed => "⚠️ Not confirmed",
        PrStatus::Blocked => "🚨 Blocked",
    };
    let short_sha = &result.head_sha[..result.head_sha.len().min(7)];
    let injection = serde_json::to_value(&result.injection_scan.threat_level)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into());
    let supply = match result.supply_audit.risk_score {
        RiskScore::Low => "low".to_owned(),
        RiskScore::High => format!(
            "high ({} flagged)",
            result.supply_audit.flagged_scripts.len()
        ),
    };
    let diff_scan = match result.diff_scan.risk_level {
        RiskLevel::None => "no findings".to_owned(),
        level => format!(
            "{} ({} finding{})",
            serde_json::to_value(level)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_default(),
            result.diff_scan.findings.len(),
            if result.diff_scan.findings.len() == 1 {
                ""
            } else {
                "s"
            }
        ),
    };
    let tests = match (result.tests_passed, result.tests_failed) {
        (Some(passed), Some(failed)) => format!("{passed} passed, {failed} failed"),
        _ => match result.command_passed {
            Some(true) => "command exited 0 (no test summary)".into(),
            Some(false) => "command failed".into(),
            None => "not run".into(),
        },
    };
    let mut out = format!(
        "<img src=\"{LOGO_URL}\" alt=\"airgap\" width=\"20\" height=\"20\" align=\"left\" /> **airgap PR verification: {verdict}**\n\n\
         | Check | Result |\n|---|---|\n\
         | Commit | `{short_sha}` |\n\
         | Prompt injection | {injection} |\n\
         | Supply chain | {supply} |\n\
         | Static diff scan | {diff_scan} |\n\
         | Tests | {tests} |\n"
    );
    if result.execution.is_some() {
        out.push_str(&format!(
            "| Requested image | `{}` |\n",
            result.image.replace('`', "'")
        ));
    }
    if let Some(reason) = &result.blocked_reason {
        out.push_str(&format!(
            "\n**Blocked:** {}\n",
            reason.replace(['\n', '\r'], " ")
        ));
    }
    if let Some(reason) = &result.failure_reason {
        out.push_str(&format!(
            "\n**Reason:** {}\n",
            reason.replace(['\n', '\r'], " ")
        ));
    }
    if let Some(excerpt) = &result.failure_excerpt {
        out.push_str(&format!("\n```text\n{excerpt}\n```\n"));
    }
    if let Some(base) = &result.base_comparison {
        out.push_str(&format!(
            "\n**Base commit `{}`:** {}\n",
            &base.base_sha[..base.base_sha.len().min(7)],
            base_summary(base)
        ));
    }
    for warning in &result.warnings {
        out.push_str(&format!(
            "\n**Warning:** {}\n",
            warning.replace(['\n', '\r'], " ")
        ));
    }
    out.push('\n');
    if result.execution.is_none() {
        out.push_str("No sandbox was started. ");
    } else if result.network_locked_for_tests {
        out.push_str("Outbound internet was blocked during test execution. ");
    }
    out.push_str(&format!(
        "Receipt `{}`.\n\n---\n<sub><img src=\"{LOGO_URL}\" alt=\"\" width=\"12\" height=\"12\" /> Checked by [airgap](https://www.useairgap.dev)</sub>\n",
        &result.evidence_receipt.sha256[..result.evidence_receipt.sha256.len().min(16)]
    ));
    out
}

struct ChangedFile {
    filename: String,
    removed: bool,
    /// Unified diff hunks; GitHub omits them for binary and very large changes.
    patch: Option<String>,
}

struct PrMetadata {
    title: String,
    body: String,
    head_sha: String,
    base_ref: String,
    /// The exact base commit GitHub reports for the PR, when it is a valid SHA.
    base_sha: Option<String>,
    language: Option<String>,
    changed_files: Vec<ChangedFile>,
    files_truncated: bool,
}

pub fn parse_pr_target(request: &PrVerifyRequest) -> Result<PrTarget> {
    let (owner, repo, number) = if let Some(url) = request.pr_url.as_deref() {
        static PR_URL: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r"^https://github\.com/([A-Za-z0-9][A-Za-z0-9_.-]{0,99})/([A-Za-z0-9][A-Za-z0-9_.-]{0,99})/pull/(\d+)(?:/(?:files|commits|checks)?)?/?$",
            )
            .expect("static regex")
        });
        let captures = PR_URL.captures(url.trim()).context(
            "invalid GitHub PR URL; expected https://github.com/<owner>/<repo>/pull/<number>",
        )?;
        let number = captures[3].parse::<u64>().context("invalid PR number")?;
        (captures[1].to_owned(), captures[2].to_owned(), number)
    } else {
        let slug = request
            .repo
            .as_deref()
            .context("provide either `pr_url` or both `repo` (owner/name) and `pr_number`")?
            .trim();
        let number = request
            .pr_number
            .context("provide `pr_number` alongside `repo`")?;
        let (owner, repo) = slug
            .split_once('/')
            .context("`repo` must be in `owner/name` format")?;
        (owner.to_owned(), repo.to_owned(), number)
    };

    validate_slug_part(&owner, "owner")?;
    validate_slug_part(&repo, "repo")?;
    ensure!(number >= 1, "PR number must be >= 1");

    Ok(PrTarget {
        owner,
        repo,
        number,
    })
}

fn validate_slug_part(part: &str, label: &str) -> Result<()> {
    ensure!(
        !part.is_empty()
            && part.len() <= 100
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "invalid GitHub {label} identifier"
    );
    Ok(())
}

pub async fn verify_pr(
    http: &Client,
    github_token: Option<&str>,
    agentbox: &AgentBox,
    maas: &Maas,
    model: &str,
    default_timeout: u64,
    request: PrVerifyRequest,
) -> Result<PrVerifyResult> {
    verify_pr_with_api_base(
        http,
        GITHUB_API_BASE,
        github_token,
        agentbox,
        maas,
        model,
        default_timeout,
        request,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn verify_pr_with_api_base(
    http: &Client,
    api_base: &str,
    github_token: Option<&str>,
    agentbox: &AgentBox,
    maas: &Maas,
    model: &str,
    default_timeout: u64,
    request: PrVerifyRequest,
) -> Result<PrVerifyResult> {
    let started = Instant::now();
    let scoped = (*agentbox)
        .clone()
        .with_requested_network(request.network.clone());
    let agentbox = &scoped;
    let target = parse_pr_target(&request)?;

    if let Some(cmd) = request.test_command.as_deref() {
        ensure!(
            !cmd.trim().is_empty() && cmd.len() <= 64 * 1024 && !cmd.contains('\0'),
            "invalid test_command"
        );
    }
    if let Some(cmd) = request.build_command.as_deref() {
        ensure!(
            !cmd.trim().is_empty() && cmd.len() <= 64 * 1024 && !cmd.contains('\0'),
            "invalid build_command"
        );
    }

    let input_hash = crate::receipt::fingerprint(&request)?;
    let timeout = request
        .timeout_secs
        .unwrap_or_else(|| default_timeout.max(300));
    crate::config::validate_timeout(timeout)?;
    let output_limit = request
        .max_output_chars
        .unwrap_or(sandbox::DEFAULT_MAX_OUTPUT_CHARS);
    ensure!(
        (1000..=1_000_000).contains(&output_limit),
        "max_output_chars must be between 1000 and 1000000"
    );

    // Step 1: Fetch PR metadata and paginated changed file list.
    ensure!(!agentbox.is_cancelled(), "caller cancelled PR verification");
    agentbox
        .report_progress(format!("Fetching PR metadata for {}", target.display_id()))
        .await;
    let meta = tokio::select! {
        _ = agentbox.cancelled() => bail!("caller cancelled PR verification"),
        res = fetch_pr_metadata(http, api_base, github_token, &target) => res?,
    };
    let active_file_names: Vec<String> = meta
        .changed_files
        .iter()
        .filter(|f| !f.removed)
        .map(|f| f.filename.clone())
        .collect();
    let detected_image = detect_pr_image(&active_file_names, meta.language.as_deref(), agentbox);
    let read_node_version = request.image.is_none()
        && detected_image == crate::config::DEFAULT_NODE_IMAGE
        && agentbox.default_node_image() == crate::config::DEFAULT_NODE_IMAGE;

    // Step 2: Run prompt-injection classification and manifest supply-chain audit in parallel.
    agentbox
        .report_progress("Scanning PR text for prompt injection and auditing manifests")
        .await;
    let pr_text = format!("PR #{}: {}\n\n{}", target.number, meta.title, meta.body);
    let injection_request = InjectionRequest {
        text_content: pr_text,
        source_label: Some(format!("github-pr:{}", target.display_id())),
    };
    let injection_fut = async {
        if maas.has_key() {
            injection::scan(maas, model, timeout.min(120), injection_request).await
        } else {
            injection::scan_local(injection_request)
        }
    };
    let supply_fut = audit_pr_manifests(
        http,
        api_base,
        github_token,
        &target,
        &meta.head_sha,
        &meta.changed_files,
        meta.files_truncated,
        request.osv.then(|| agentbox.osv_api_url()),
    );
    let (injection_scan, (supply_audit, audited_manifests, mut warnings)) = tokio::select! {
        _ = agentbox.cancelled() => bail!("caller cancelled PR verification"),
        res = async { tokio::try_join!(injection_fut, supply_fut) } => res?,
    };
    let mut image = request.image.clone().unwrap_or(detected_image);

    if !injection_scan.model_scanned {
        warnings.push(
            "The PR text was checked with local prompt-injection rules only; set GMI_MAAS_API_KEY to add a model scan.".into(),
        );
    }

    agentbox.report_progress("Running static diff scan").await;
    let diff_scan = scan_pr_patches(&meta.changed_files);

    // Step 3: Fail-closed security gates before provisioning compute.
    let high_static = diff_scan.high_findings().count();
    let blocked_reason = if injection_scan.threat_level == ThreatLevel::Malicious {
        Some("Prompt injection classifier flagged PR description as malicious.".into())
    } else if request.fail_on_supply_risk && matches!(supply_audit.risk_score, RiskScore::High) {
        Some(format!(
            "Supply-chain audit flagged {} high-risk manifest item(s). Review before running.",
            supply_audit.flagged_scripts.len()
        ))
    } else if request.fail_on_supply_risk && high_static > 0 {
        let first: Vec<String> = diff_scan
            .high_findings()
            .take(3)
            .map(|f| format!("{}:{} {}", f.file, f.line, f.rule_id))
            .collect();
        Some(format!(
            "Static diff scan flagged {high_static} high-severity added line(s) ({}). Review before running.",
            first.join(", ")
        ))
    } else {
        agentbox.policy().supply_block(&supply_audit)
    };

    if let Some(reason) = blocked_reason {
        let duration_ms = started.elapsed().as_millis() as u64;
        let receipt = Receipt::from_input_hash(
            "none",
            input_hash,
            &serde_json::json!({
                "status": "blocked",
                "reason": reason,
                "head_sha": meta.head_sha,
                "injection": injection_scan,
                "supply": supply_audit,
                "diff_scan": diff_scan,
                "warnings": warnings,
            }),
            duration_ms,
            None,
        )?;
        return Ok(with_comment(PrVerifyResult {
            status: PrStatus::Blocked,
            verified: false,
            pr: target,
            title: meta.title,
            head_sha: meta.head_sha,
            base_ref: meta.base_ref,
            image,
            blocked_reason: Some(reason),
            injection_scan,
            supply_audit,
            audited_manifests,
            diff_scan,
            warnings,
            command_passed: None,
            tests_passed: None,
            tests_failed: None,
            execution: None,
            evidence_receipt: receipt,
            duration_ms,
            output_compacted: false,
            failure_id: None,
            network_locked_for_tests: false,
            failure_reason: None,
            failure_excerpt: None,
            base_comparison: None,
            pr_comment_markdown: String::new(),
        }));
    }

    if read_node_version {
        agentbox
            .report_progress("Reading the repository's Node.js version")
            .await;
        let repo_node = tokio::select! {
            _ = agentbox.cancelled() => bail!("caller cancelled PR verification"),
            node = repo_node_image(http, api_base, github_token, &target, &meta.head_sha) => node,
        };
        if let Some(node) = repo_node {
            image = node;
        }
    }

    // Step 4: Native shallow git checkout + cached install + auto-build + test inside microVM.
    let (mut execution, network_locked_for_tests) = run_checkout(
        agentbox,
        &request,
        &target,
        Checkout::PrHead(&meta.head_sha),
        &active_file_names,
        &image,
        timeout,
    )
    .await?;

    let custom_command = request.test_command.is_some();
    let combined = format!("{}\n{}", execution.stdout, execution.stderr);
    let (tests_passed, tests_failed) = sandbox::test_counts(&combined);
    let status = run_status(&execution, tests_passed, tests_failed, custom_command);
    let verified = status == PrStatus::Verified;
    let command_passed = execution.passed || status == PrStatus::Unconfirmed;
    let failure_reason = failure_reason(&status, &execution, tests_passed, tests_failed);
    let failure_excerpt = match status {
        PrStatus::Failed => failure_excerpt(&execution.stdout, &execution.stderr, true),
        PrStatus::Unconfirmed => failure_excerpt(&execution.stdout, &execution.stderr, false),
        _ => None,
    };

    // Step 5: After a failure, run the same command and image on the exact base commit in a
    // fresh sandbox, to tell an old failure from one the PR introduced.
    let mut base_cost = None;
    let base_sha = meta.base_sha.as_deref().filter(|sha| *sha != meta.head_sha);
    let base_comparison = match base_sha {
        Some(base_sha) if status == PrStatus::Failed && comparable(&execution) => {
            ensure!(!agentbox.is_cancelled(), "caller cancelled PR verification");
            agentbox
                .report_progress(format!(
                    "Running the same tests on base commit {}",
                    &base_sha[..7]
                ))
                .await;
            let base_run = run_checkout(
                agentbox,
                &request,
                &target,
                Checkout::Base(base_sha),
                &active_file_names,
                &image,
                timeout,
            )
            .await;
            match base_run {
                Ok((base_run, _)) => {
                    base_cost = base_run.est_cost_usd;
                    if let Some(warning) = &base_run.cleanup_warning {
                        warnings.push(format!("Base sandbox: {warning}"));
                    }
                    Some(compare_base(base_sha, &base_run, custom_command))
                }
                Err(_) if agentbox.is_cancelled() => bail!("caller cancelled PR verification"),
                Err(error) => {
                    warnings.push(format!(
                        "The base commit {} could not be run for comparison: {error:#}",
                        &base_sha[..7]
                    ));
                    None
                }
            }
        }
        _ => None,
    };

    let duration_ms = started.elapsed().as_millis() as u64;
    let failure_id = sandbox::execution_failure_id(&execution);
    let cost = match (execution.est_cost_usd, base_cost) {
        (Some(pr), Some(base)) => Some(pr + base),
        (pr, base) => pr.or(base),
    };
    let mut evidence = serde_json::json!({
        "status": status,
        "head_sha": meta.head_sha,
        "execution": execution,
        "tests_passed": tests_passed,
        "tests_failed": tests_failed,
    });
    if let Some(base) = &base_comparison {
        evidence["base_comparison"] = serde_json::to_value(base)?;
    }
    let receipt = Receipt::from_input_hash(
        agentbox.backend_name(),
        input_hash,
        &evidence,
        duration_ms,
        None,
    )?
    .with_outcome(Outcome {
        failure_id: failure_id.clone(),
        ..Default::default()
    })?
    .with_cost(cost)?;
    let output_compacted = sandbox::compact_execution(&mut execution, output_limit);

    Ok(with_comment(PrVerifyResult {
        status,
        verified,
        pr: target,
        title: meta.title,
        head_sha: meta.head_sha,
        base_ref: meta.base_ref,
        image,
        blocked_reason: None,
        injection_scan,
        supply_audit,
        audited_manifests,
        diff_scan,
        warnings,
        command_passed: Some(command_passed),
        tests_passed,
        tests_failed,
        execution: Some(execution),
        evidence_receipt: receipt,
        duration_ms,
        output_compacted,
        failure_id,
        network_locked_for_tests,
        failure_reason,
        failure_excerpt,
        base_comparison,
        pr_comment_markdown: String::new(),
    }))
}

/// Exit code of the verification script when the fetched commit is not the audited SHA.
const HEAD_CHANGED_EXIT: i32 = 86;

fn checkout_failed(run: &ExecutionResult) -> bool {
    run.exit_code == 87
        && [run.stdout.as_str(), run.stderr.as_str()]
            .iter()
            .any(|stream| stream.trim_end().ends_with(script::CHECKOUT_ERROR))
}

fn comparable(run: &ExecutionResult) -> bool {
    !run.provider_failed && run.exit_code != HEAD_CHANGED_EXIT && !checkout_failed(run)
}

/// Runs one pinned checkout in a fresh sandbox with the request's command, network and limits.
async fn run_checkout(
    agentbox: &AgentBox,
    request: &PrVerifyRequest,
    target: &PrTarget,
    checkout: Checkout<'_>,
    changed_files: &[String],
    image: &str,
    timeout: u64,
) -> Result<(ExecutionResult, bool)> {
    if request.lock_network_for_tests {
        let (setup_script, test_script) = script::build_pr_two_phase_scripts(
            target,
            checkout,
            changed_files,
            request.test_command.as_deref(),
            request.build_command.as_deref(),
            request.build_first,
            request.allow_install_scripts,
            agentbox.cache_base_url(),
        );
        agentbox
            .run_two_phase_scripts(setup_script, test_script, true, image.to_owned(), timeout)
            .await
    } else {
        let script = script::build_checkout_script(
            target,
            checkout,
            changed_files,
            request.test_command.as_deref(),
            request.build_command.as_deref(),
            request.build_first,
            request.allow_install_scripts,
            agentbox.cache_base_url(),
        );
        Ok((
            agentbox
                .run_script(script, image.to_owned(), timeout)
                .await?,
            false,
        ))
    }
}

/// A custom command (e.g. `node -e ...`) may print no test summary. The default suite must
/// report at least one passing test. Either way, failed counts, kills and cut-off output never
/// verify, and a zero exit that cannot be confirmed is reported apart from a failure.
fn run_status(
    execution: &ExecutionResult,
    tests_passed: Option<u64>,
    tests_failed: Option<u64>,
    custom_command: bool,
) -> PrStatus {
    // The provider also clears `passed` for truncated streams, even on exit 0.
    let complete = !execution.stdout_truncated && !execution.stderr_truncated;
    if execution.exit_code != 0
        || execution.provider_failed
        || tests_failed.is_some_and(|n| n > 0)
        || (!execution.passed
            && (complete
                || sandbox::killed(&execution.stdout)
                || sandbox::killed(&execution.stderr)))
    {
        return PrStatus::Failed;
    }
    let counted =
        custom_command || (tests_passed.is_some_and(|n| n > 0) && tests_failed == Some(0));
    if complete && counted {
        PrStatus::Verified
    } else {
        PrStatus::Unconfirmed
    }
}

fn failure_reason(
    status: &PrStatus,
    execution: &ExecutionResult,
    tests_passed: Option<u64>,
    tests_failed: Option<u64>,
) -> Option<String> {
    let reason = match status {
        PrStatus::Verified | PrStatus::Blocked => return None,
        PrStatus::Unconfirmed if execution.stdout_truncated || execution.stderr_truncated => {
            "The command exited 0, but its output was cut off, so airgap could not read the test summary.".to_owned()
        }
        PrStatus::Unconfirmed if tests_passed == Some(0) => {
            "The command exited 0, but its test summary reports no passing tests.".to_owned()
        }
        PrStatus::Unconfirmed => {
            "The command exited 0, but airgap did not recognise a test summary, so it could not confirm that tests ran.".to_owned()
        }
        PrStatus::Failed if checkout_failed(execution) => {
            "Git could not check out the audited commit. No tests ran.".into()
        }
        PrStatus::Failed => match (tests_failed, execution.exit_code) {
            (Some(failed), _) if failed > 0 => format!("{failed} test(s) failed."),
            (_, 137) => "The run was killed (exit 137), most likely out of memory.".to_owned(),
            (_, HEAD_CHANGED_EXIT) => {
                "The fetched commit did not match the audited SHA, so nothing was run.".to_owned()
            }
            (_, 0) => "The command exited 0, but its output reports a kill or failed tests.".to_owned(),
            (_, code) => format!("The command exited with code {code}."),
        },
    };
    Some(reason)
}

const EXCERPT_LINES: usize = 8;
const EXCERPT_LINE_CHARS: usize = 200;

/// The last lines of a run that look like errors (or, with `errors_first` false or when none
/// do, its last lines), redacted and with backticks removed so they stay inside a code block.
fn failure_excerpt(stdout: &str, stderr: &str, errors_first: bool) -> Option<String> {
    static ERROR_LINE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:error|errors|fail|failed|failure|failing|not found|cannot|unable|assert\w*|exception|traceback|panicked|denied|refused)\b|✖|✗|×|AIRGAP_ERROR")
            .expect("static regex")
    });
    let lines: Vec<String> = stdout
        .lines()
        .chain(stderr.lines())
        .map(|line| crate::tools::card::clean_line(line).trim().to_owned())
        .filter(|line| !line.is_empty() && !line.starts_with("AIRGAP_INFO"))
        .collect();
    let errors: Vec<&String> = lines
        .iter()
        .filter(|line| ERROR_LINE.is_match(line))
        .collect();
    let picked: Vec<&String> = if errors_first && !errors.is_empty() {
        errors
    } else {
        lines.iter().collect()
    };
    let start = picked.len().saturating_sub(EXCERPT_LINES);
    let text = picked[start..]
        .iter()
        .map(|line| match line.char_indices().nth(EXCERPT_LINE_CHARS) {
            Some((cut, _)) => format!("{}…", &line[..cut]),
            None => (*line).clone(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    if text.is_empty() {
        return None;
    }
    Some(
        crate::tools::secrets::redact(&text)
            .sanitized_text
            .replace('`', "'"),
    )
}

fn compare_base(base_sha: &str, run: &ExecutionResult, custom_command: bool) -> BaseComparison {
    let (tests_passed, tests_failed) =
        sandbox::test_counts(&format!("{}\n{}", run.stdout, run.stderr));
    let status = run_status(run, tests_passed, tests_failed, custom_command);
    let failed = status == PrStatus::Failed && comparable(run);
    BaseComparison {
        base_sha: base_sha.to_owned(),
        exit_code: run.exit_code,
        tests_passed,
        tests_failed,
        base_also_failed: failed,
        failure_excerpt: if failed {
            failure_excerpt(&run.stdout, &run.stderr, true)
        } else {
            None
        },
        status,
    }
}

/// Node majors with official `-bookworm` images that repository hints may select.
const NODE_MAJORS: std::ops::RangeInclusive<u32> = 18..=26;
const MAX_WORKFLOW_FILES: usize = 4;

/// The Node image the repository asks for at `head_sha`, from `.nvmrc`, `.node-version`, a
/// single-major `engines.node`, or the newest Node its GitHub Actions workflows set up. Any
/// fetch failure just leaves the default image.
async fn repo_node_image(
    http: &Client,
    api_base: &str,
    github_token: Option<&str>,
    target: &PrTarget,
    head_sha: &str,
) -> Option<String> {
    let fetch = |path: String| async move {
        let url = contents_url(api_base, target, &path, head_sha).ok()??;
        github_raw_file(http, url.as_str(), github_token)
            .await
            .ok()
            .flatten()
    };
    let (nvmrc, node_version, package) = tokio::join!(
        fetch(".nvmrc".into()),
        fetch(".node-version".into()),
        fetch("package.json".into())
    );
    let mut major = nvmrc
        .as_deref()
        .and_then(node_major_from_version_file)
        .or_else(|| {
            node_version
                .as_deref()
                .and_then(node_major_from_version_file)
        })
        .or_else(|| package.as_deref().and_then(node_major_from_engines));
    if major.is_none() {
        let url = contents_url(api_base, target, ".github/workflows", head_sha).ok()??;
        let listing = github_json(http, url.as_str(), github_token).await.ok()?;
        let mut names: Vec<&str> = listing
            .as_array()?
            .iter()
            .filter(|entry| entry["type"] == "file")
            .filter_map(|entry| entry["name"].as_str())
            .filter(|name| name.ends_with(".yml") || name.ends_with(".yaml"))
            .collect();
        names.sort_unstable();
        names.truncate(MAX_WORKFLOW_FILES);
        let workflows = futures_util::future::join_all(
            names
                .iter()
                .map(|name| fetch(format!(".github/workflows/{name}"))),
        )
        .await;
        major = workflows
            .iter()
            .flatten()
            .filter_map(|text| node_major_from_workflow(text))
            .max();
    }
    major.map(|major| format!("docker.io/library/node:{major}-bookworm"))
}

/// `20`, `v20.11.1`, `20.x` or `lts/iron`; `lts/*`, `node` and unsupported majors give `None`.
fn node_major_from_version_file(text: &str) -> Option<u32> {
    let value = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))?
        .to_ascii_lowercase();
    let major = match value.strip_prefix("lts/") {
        Some("hydrogen") => 18,
        Some("iron") => 20,
        Some("jod") => 22,
        Some("krypton") => 24,
        Some(_) => return None,
        None => leading_major(value.strip_prefix('v').unwrap_or(&value))?,
    };
    NODE_MAJORS.contains(&major).then_some(major)
}

fn leading_major(value: &str) -> Option<u32> {
    static VERSION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^([0-9]+)(?:\.(?:[0-9]+|[xX*])){0,2}$").expect("static regex")
    });
    VERSION.captures(value)?[1].parse().ok()
}

/// `engines.node` that names exactly one major: `20`, `20.x`, `^20.1`, `~20`, `=20`.
fn node_major_from_engines(package_json: &str) -> Option<u32> {
    let value: Value = serde_json::from_str(package_json).ok()?;
    let spec = value.pointer("/engines/node")?.as_str()?.trim();
    let major = leading_major(spec.trim_start_matches(['^', '~', '=', 'v']))?;
    NODE_MAJORS.contains(&major).then_some(major)
}

/// The newest supported Node major a workflow sets up through `node-version`, including the
/// matrix list a `${{ matrix.KEY }}` value refers to.
fn node_major_from_workflow(yaml: &str) -> Option<u32> {
    static MATRIX_REF: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"matrix\.([\w-]+)").expect("static regex"));
    let lines = yaml
        .lines()
        .map(|line| line.split('#').next().unwrap_or("").trim())
        .filter(|line| !line.is_empty());
    // References can follow their lists. Scan twice without rescanning a list per reference.
    let keys: std::collections::HashSet<&str> = lines
        .clone()
        .filter_map(|line| line.trim_start_matches("- ").trim_start().split_once(':'))
        .filter(|(key, _)| key.trim() == "node-version")
        .filter_map(|(_, value)| MATRIX_REF.captures(value)?.get(1).map(|m| m.as_str()))
        .collect();
    let mut in_list = false;
    let mut newest = None;
    for line in lines {
        let item = line.strip_prefix("- ");
        let value = if let Some((key, value)) = item.unwrap_or(line).split_once(':') {
            let wanted = key.trim() == "node-version" || keys.contains(key.trim());
            in_list = wanted && value.trim().is_empty();
            if !wanted {
                continue;
            }
            value.trim()
        } else if let Some(value) = item.filter(|_| in_list) {
            value.trim()
        } else {
            in_list = false;
            continue;
        };
        for item in value.trim_matches(['[', ']']).split(',') {
            newest = newest.max(node_major_from_version_file(
                item.trim().trim_matches(['\'', '"']),
            ));
        }
    }
    newest
}

fn base_summary(base: &BaseComparison) -> String {
    let counts = match (base.tests_passed, base.tests_failed) {
        (Some(passed), Some(failed)) => format!("{passed} passed, {failed} failed"),
        _ => format!("exit code {}", base.exit_code),
    };
    match base.status {
        PrStatus::Failed if !base.base_also_failed => {
            "the provider or checkout failed, so there is no test comparison.".into()
        }
        PrStatus::Failed => format!(
            "the base run also failed ({counts}). The failures may differ."
        ),
        PrStatus::Verified => format!("the base run passed ({counts})."),
        _ => format!(
            "the same command and image exited 0 there, but the result could not be confirmed ({counts})."
        ),
    }
}

fn with_comment(mut result: PrVerifyResult) -> PrVerifyResult {
    result.pr_comment_markdown = pr_comment_markdown(&result);
    result
}

fn check_github_status(response: &reqwest::Response, context: &str) -> Result<()> {
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    let remaining = response
        .headers()
        .get("x-ratelimit-remaining")
        .and_then(|v| v.to_str().ok());
    if status.as_u16() == 429 || (status.as_u16() == 403 && remaining == Some("0")) {
        bail!(
            "GitHub API rate limit exceeded. Set GITHUB_TOKEN or GH_TOKEN to raise limits to 5,000 req/hr."
        );
    }
    if status.as_u16() == 404 {
        bail!(
            "{context} returned HTTP 404: not found, or the repository is private and GITHUB_TOKEN is not set"
        );
    }
    bail!("{context} returned HTTP {}", status.as_u16());
}

async fn github_json(http: &Client, url: &str, github_token: Option<&str>) -> Result<Value> {
    let mut req = http
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(token) = github_token {
        req = req.bearer_auth(token);
    }
    // The path names the repository and PR without the query or a test server's host.
    let endpoint = format!(
        "GitHub API GET {}",
        reqwest::Url::parse(url).map_or_else(|_| "?".to_owned(), |u| u.path().to_owned())
    );
    let response = req
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("{endpoint}: network request failed"))?;
    check_github_status(&response, &endpoint)?;
    response_json(response, &endpoint).await
}

/// `Ok(None)` when the file is larger than the 2 MiB text limit.
async fn github_raw_file(
    http: &Client,
    url: &str,
    github_token: Option<&str>,
) -> Result<Option<String>> {
    let mut req = http
        .get(url)
        .header("Accept", "application/vnd.github.raw+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(token) = github_token {
        req = req.bearer_auth(token);
    }
    let mut response = req
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("GitHub manifest fetch failed"))?;
    check_github_status(&response, "GitHub manifest fetch")?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("GitHub response interrupted")?
    {
        if bytes.len() + chunk.len() > crate::MAX_TEXT_BYTES {
            return Ok(None);
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes)
        .context("manifest is not valid UTF-8")
        .map(Some)
}
async fn fetch_pr_metadata(
    http: &Client,
    api_base: &str,
    github_token: Option<&str>,
    target: &PrTarget,
) -> Result<PrMetadata> {
    let pr_url = format!(
        "{api_base}/repos/{}/{}/pulls/{}",
        target.owner, target.repo, target.number
    );
    let first_files_url = format!("{pr_url}/files?per_page=100&page=1");
    let (pr_json, first_page) = tokio::try_join!(
        github_json(http, &pr_url, github_token),
        github_json(http, &first_files_url, github_token)
    )?;

    let title = pr_json["title"].as_str().unwrap_or("").to_owned();
    let body = pr_json["body"].as_str().unwrap_or("").to_owned();
    let head_sha = pr_json
        .pointer("/head/sha")
        .and_then(Value::as_str)
        .context("GitHub PR response missing head.sha")?
        .to_owned();
    ensure!(
        head_sha.len() == 40 && head_sha.bytes().all(|b| b.is_ascii_hexdigit()),
        "GitHub PR response contained invalid head SHA"
    );
    let base_ref = pr_json
        .pointer("/base/ref")
        .and_then(Value::as_str)
        .unwrap_or("main")
        .to_owned();
    let base_sha = pr_json
        .pointer("/base/sha")
        .and_then(Value::as_str)
        .filter(|sha| sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_owned);
    let language = pr_json
        .pointer("/base/repo/language")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let reported_changed_files = pr_json["changed_files"].as_u64();

    let mut changed_files = Vec::new();
    let mut files_truncated = reported_changed_files.is_some_and(|n| n > MAX_PR_FILES as u64);

    let parse_page = |page_json: &Value, out: &mut Vec<ChangedFile>| -> Result<usize> {
        let items = page_json
            .as_array()
            .context("GitHub PR files response was not an array")?;
        for item in items {
            if let Some(filename) = item.get("filename").and_then(Value::as_str) {
                let removed = item.get("status").and_then(Value::as_str) == Some("removed");
                out.push(ChangedFile {
                    filename: filename.to_owned(),
                    removed,
                    patch: item.get("patch").and_then(Value::as_str).map(str::to_owned),
                });
            }
        }
        Ok(items.len())
    };

    let mut last_count = parse_page(&first_page, &mut changed_files)?;
    for page in 2..=MAX_PR_FILE_PAGES {
        if last_count < 100 {
            break;
        }
        let files_url = format!("{pr_url}/files?per_page=100&page={page}");
        let page_json = github_json(http, &files_url, github_token).await?;
        last_count = parse_page(&page_json, &mut changed_files)?;
    }
    if last_count == 100
        && changed_files.len() >= MAX_PR_FILES
        && reported_changed_files.is_none_or(|n| n > MAX_PR_FILES as u64)
    {
        files_truncated = true;
    }

    Ok(PrMetadata {
        title,
        body,
        head_sha,
        base_ref,
        base_sha,
        language,
        changed_files,
        files_truncated,
    })
}

fn manifest_kind(path: &str) -> Option<ManifestType> {
    if let Some(workflow) = path.strip_prefix(".github/workflows/") {
        if !workflow.contains('/') && (workflow.ends_with(".yml") || workflow.ends_with(".yaml")) {
            return Some(ManifestType::GithubWorkflow);
        }
    }
    let file_name = path.rsplit('/').next().unwrap_or(path);
    match file_name {
        "package.json" => Some(ManifestType::Npm),
        "package-lock.json" | "npm-shrinkwrap.json" => Some(ManifestType::NpmLock),
        "pnpm-lock.yaml" => Some(ManifestType::PnpmLock),
        "yarn.lock" => Some(ManifestType::YarnLock),
        "pyproject.toml" => Some(ManifestType::Pyproject),
        "uv.lock" => Some(ManifestType::UvLock),
        "Makefile" | "makefile" | "GNUmakefile" => Some(ManifestType::Makefile),
        "Cargo.toml" => Some(ManifestType::Cargo),
        name if name == "requirements.txt"
            || (name.starts_with("requirements-") && name.ends_with(".txt")) =>
        {
            Some(ManifestType::Python)
        }
        _ => None,
    }
}

fn is_high_risk_hook_file(path: &str) -> bool {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    matches!(
        file_name,
        ".pnpmfile.cjs"
            | ".pnpmfile.js"
            | "pnpmfile.js"
            | ".yarnrc.yml"
            | ".yarnrc"
            | ".npmrc"
            | "setup.py"
            | "build.rs"
    ) || path == ".cargo/config.toml"
        || path.ends_with("/.cargo/config.toml")
        || path == ".cargo/config"
        || path.ends_with("/.cargo/config")
}

/// Lockfiles past the text limit are common; they get a limitation note instead of failing the PR.
fn is_lockfile(kind: ManifestType) -> bool {
    matches!(
        kind,
        ManifestType::NpmLock
            | ManifestType::PnpmLock
            | ManifestType::YarnLock
            | ManifestType::UvLock
    )
}

/// Contents API URL for `path` at `head_sha`, or `None` when a path segment is unsafe.
fn contents_url(
    api_base: &str,
    target: &PrTarget,
    path: &str,
    head_sha: &str,
) -> Result<Option<reqwest::Url>> {
    let mut url = reqwest::Url::parse(&format!(
        "{api_base}/repos/{}/{}/contents",
        target.owner, target.repo
    ))
    .context("invalid GitHub API base URL")?;
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| anyhow::anyhow!("GitHub API URL cannot be a base"))?;
        for part in path.split('/') {
            if part.is_empty() || part == "." || part == ".." || part.contains('\\') {
                return Ok(None);
            }
            segments.push(part);
        }
    }
    url.query_pairs_mut().append_pair("ref", head_sha);
    Ok(Some(url))
}

/// Whether the PR adds or edits `build.rs` beside `manifest_path`. An unchanged build.rs is
/// base-branch code, so it is left unknown rather than flagged.
fn cargo_build_rs_context(manifest_path: &str, changed_files: &[ChangedFile]) -> Option<bool> {
    let build_rs = match manifest_path.rsplit_once('/') {
        Some((dir, _)) => format!("{dir}/build.rs"),
        None => "build.rs".to_owned(),
    };
    changed_files
        .iter()
        .find(|f| f.filename == build_rs)
        .map(|f| !f.removed)
}

#[allow(clippy::too_many_arguments)]
async fn audit_pr_manifests(
    http: &Client,
    api_base: &str,
    github_token: Option<&str>,
    target: &PrTarget,
    head_sha: &str,
    changed_files: &[ChangedFile],
    files_truncated: bool,
    osv_api_base: Option<&str>,
) -> Result<(SupplyResult, Vec<String>, Vec<String>)> {
    let mut flagged = Vec::new();
    let mut audited = Vec::new();
    let mut notes = String::new();
    let mut warnings = Vec::new();
    let mut osv_requests = Vec::new();

    if files_truncated {
        flagged.push(format!(
            "PR modifies more than {MAX_PR_FILES} files; supply-chain audit cannot inspect all changed files (fail-closed)."
        ));
    }

    for file in changed_files.iter().filter(|f| !f.removed) {
        if is_high_risk_hook_file(&file.filename) {
            audited.push(file.filename.clone());
            flagged.push(format!(
                "{}: high-risk package-manager or build hook file requires review",
                file.filename
            ));
        }
    }

    let active_manifests: Vec<(&str, ManifestType)> = changed_files
        .iter()
        .filter(|f| !f.removed)
        .filter_map(|f| manifest_kind(&f.filename).map(|kind| (f.filename.as_str(), kind)))
        .collect();

    if active_manifests.len() > MAX_MANIFEST_FILES {
        flagged.push(format!(
            "PR modifies {} manifests (limit {MAX_MANIFEST_FILES}); failing closed because uninspected manifests cannot be verified.",
            active_manifests.len()
        ));
    }

    let count = active_manifests.len().min(MAX_MANIFEST_FILES);
    let mut downloads = stream::iter(0..count)
        .map(|i| {
            let path = active_manifests[i].0;
            async move {
                let Some(url) = contents_url(api_base, target, path, head_sha)? else {
                    return Ok::<_, anyhow::Error>(None);
                };
                github_raw_file(http, url.as_str(), github_token)
                    .await
                    .with_context(|| {
                        format!("supply-chain audit failed to fetch manifest `{path}`")
                    })
                    .map(Some)
            }
        })
        .buffered(supply::METADATA_CONCURRENCY)
        .enumerate();
    while let Some((i, download)) = downloads.next().await {
        let (path, kind) = active_manifests[i];
        let Some(content) = download? else {
            flagged.push(format!(
                "{path}: suspicious manifest path segment rejected (fail-closed)"
            ));
            continue;
        };

        let content = match content {
            Some(content) => content,
            None if is_lockfile(kind) => {
                notes.push_str(&format!(
                    " {path}: lockfile larger than 2 MiB was not inspected."
                ));
                continue;
            }
            None => bail!(
                "supply-chain audit failed to fetch manifest `{path}`: manifest exceeds 2 MiB limit"
            ),
        };
        let cargo_build_rs = match kind {
            ManifestType::Cargo => cargo_build_rs_context(path, changed_files),
            _ => None,
        };
        let request = SupplyRequest {
            manifest_type: kind,
            manifest_content: content,
            osv: false,
            cargo_build_rs,
            reputation: false,
        };
        let res = supply::audit(request.clone())?;
        audited.push(path.to_owned());
        for flag in res.flagged_scripts {
            flagged.push(format!("{path}: {flag}"));
        }
        if osv_api_base.is_some() {
            osv_requests.push((path, request));
        }
    }

    let mut advisories = Vec::new();
    let mut osv_queries = 0;
    let mut osv_scanned = false;
    if let Some(osv_base) = osv_api_base {
        let deadline = tokio::time::Instant::now() + OSV_PR_BUDGET;
        let mut complete = true;
        // Share the request budget across batches and their nested advisory lookups.
        let slots = &tokio::sync::Semaphore::new(supply::METADATA_CONCURRENCY);
        let outcomes = stream::iter(0..osv_requests.len())
            .map(|i| {
                let request = &osv_requests[i].1;
                async move {
                    if tokio::time::Instant::now() >= deadline {
                        return None;
                    }
                    let batch = supply::osv_batch(http, osv_base, request, slots);
                    let mut outcome = match tokio::time::timeout_at(deadline, batch).await {
                        Ok(Ok(outcome)) => outcome,
                        Ok(Err(error)) => return Some(Err(error)),
                        Err(_) => return None,
                    };
                    // Batch IDs are enough to block MAL packages even if enrichment fails.
                    let details = supply::osv_details(http, osv_base, &mut outcome, slots);
                    let enriched =
                        matches!(tokio::time::timeout_at(deadline, details).await, Ok(Ok(())));
                    Some(Ok((outcome, enriched)))
                }
            })
            .buffered(supply::METADATA_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;
        // A later manifest may have finished with a blocking finding before an earlier timeout.
        let last_finished = outcomes.iter().rposition(Option::is_some);
        let mut partial = Vec::new();
        for (i, outcome) in outcomes.into_iter().enumerate() {
            let path = osv_requests[i].0;
            match outcome {
                Some(Ok((outcome, enriched))) => {
                    if !enriched {
                        complete = false;
                        warnings.push(format!(
                            "OSV advisory details for `{path}` failed or timed out. Batch IDs were retained without severity or summary."
                        ));
                    }
                    osv_queries += outcome.queries;
                    if !outcome.notes.is_empty() {
                        notes.push_str(&format!(" {path}:{}", outcome.notes));
                    }
                    for advisory in outcome.advisories {
                        if advisory.is_malicious_package() {
                            flagged.push(format!("{path}: {}", advisory.flag()));
                        }
                        if enriched {
                            advisories.push(advisory);
                        } else {
                            partial.push(advisory);
                        }
                    }
                }
                Some(Err(error)) => {
                    complete = false;
                    warnings.push(format!(
                        "OSV advisory lookup for `{path}` failed, so its pinned versions were not checked: {error}"
                    ));
                }
                None if last_finished.is_some_and(|last| i < last) => {
                    complete = false;
                    warnings.push(format!(
                        "OSV advisory lookup for `{path}` did not finish within {} seconds; its pinned versions were not checked.",
                        OSV_PR_BUDGET.as_secs()
                    ));
                }
                None => {
                    complete = false;
                    warnings.push(format!(
                        "OSV advisory lookups did not finish within {} seconds; `{path}` and any later manifests were not checked.",
                        OSV_PR_BUDGET.as_secs()
                    ));
                    break;
                }
            }
        }
        advisories.extend(partial);
        osv_scanned = complete;
    }

    let osv_scope = if osv_api_base.is_some() {
        " OSV.dev advisories are checked for exact pinned versions only; malicious-package (MAL-) advisories block, other advisories are reported."
    } else {
        " OSV.dev advisories were not checked (osv: false)."
    };
    Ok((
        SupplyResult {
            risk_score: if flagged.is_empty() {
                RiskScore::Low
            } else {
                RiskScore::High
            },
            flagged_scripts: flagged,
            limitations: format!(
                "PR diff manifest heuristics only; low does not mean safe. Transitive dependencies are not scanned.{osv_scope}{notes}"
            ),
            advisories,
            osv_scanned,
            osv_queries,
        },
        audited,
        warnings,
    ))
}
/// Scans the added lines of every non-removed file whose patch GitHub returned.
fn scan_pr_patches(changed_files: &[ChangedFile]) -> DiffScanResult {
    let mut scanner = static_scan::Scanner::default();
    let mut missing = 0usize;
    for file in changed_files.iter().filter(|f| !f.removed) {
        match &file.patch {
            Some(patch) => scanner.scan_patch(&file.filename, patch),
            None => missing += 1,
        }
    }
    let mut result = scanner.finish();
    if missing > 0 {
        result.limitations.push_str(&format!(
            " {missing} changed file(s) had no patch text from GitHub (binary or too large) and were not scanned."
        ));
    }
    result
}

fn detect_pr_image(
    changed_files: &[String],
    language: Option<&str>,
    agentbox: &AgentBox,
) -> String {
    if changed_files
        .iter()
        .any(|p| p.ends_with("Cargo.toml") || p.ends_with(".rs"))
    {
        return "docker.io/library/rust:1-bookworm".into();
    }
    if changed_files.iter().any(|p| {
        p.ends_with("package.json")
            || p.ends_with("pnpm-lock.yaml")
            || p.ends_with(".ts")
            || p.ends_with(".tsx")
            || p.ends_with(".js")
            || p.ends_with(".jsx")
            || p.ends_with(".mjs")
            || p.ends_with(".cjs")
    }) {
        return agentbox.default_node_image().to_owned();
    }
    if changed_files
        .iter()
        .any(|p| p.ends_with(".py") || p.ends_with("pyproject.toml"))
    {
        return "docker.io/library/python:3.12-bookworm".into();
    }
    match language.map(|l| l.to_ascii_lowercase()).as_deref() {
        Some("rust") => "docker.io/library/rust:1-bookworm".into(),
        Some("typescript" | "javascript") => agentbox.default_node_image().to_owned(),
        _ => "docker.io/library/python:3.12-bookworm".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn manifest_audit_overlaps_pinned_fetches_and_osv_without_nested_fanout() {
        use axum::{http::Uri, routing::any, Json, Router};
        use serde_json::json;
        use std::sync::{
            atomic::{AtomicUsize, Ordering::SeqCst},
            Arc,
        };
        use tokio::time::{sleep, timeout, Duration};

        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(tokio::sync::Barrier::new(4));
        let handler = {
            let peak = peak.clone();
            move |uri: Uri| {
                let (active, peak, gate) = (active.clone(), peak.clone(), gate.clone());
                async move {
                    peak.fetch_max(active.fetch_add(1, SeqCst) + 1, SeqCst);
                    let response = match uri.path() {
                        "/v1/querybatch" => {
                            gate.wait().await;
                            json!({"results":[{"vulns":[{"id":"MAL-1"},{"id":"MAL-2"}]}]})
                        }
                        "/v1/vulns/MAL-1" | "/v1/vulns/MAL-2" => {
                            sleep(Duration::from_millis(15)).await;
                            json!({})
                        }
                        path => {
                            assert_eq!(uri.query(), Some("ref=abc"));
                            let dir = path.split('/').nth_back(1).unwrap();
                            gate.wait().await;
                            if dir == "a" {
                                sleep(Duration::from_millis(25)).await;
                            }
                            json!({"dependencies":{dir:"1.0.0"}})
                        }
                    };
                    active.fetch_sub(1, SeqCst);
                    Json(response)
                }
            }
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().fallback(any(handler));
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let target = PrTarget {
            owner: "o".into(),
            repo: "r".into(),
            number: 1,
        };
        let files = ["a", "b", "c", "d"].map(|dir| ChangedFile {
            filename: format!("{dir}/package.json"),
            removed: false,
            patch: None,
        });
        let client = crate::gmi::http_client().unwrap();
        let audit = audit_pr_manifests(
            &client,
            &url,
            None,
            &target,
            "abc",
            &files,
            false,
            Some(&url),
        );
        let (result, paths, warnings) = timeout(Duration::from_secs(3), audit)
            .await
            .expect("independent manifests did not overlap")
            .unwrap();
        task.abort();
        assert_eq!(peak.load(SeqCst), 4);
        assert!(warnings.is_empty() && result.osv_scanned);
        assert_eq!(result.osv_queries, 4);
        assert_eq!(paths, files.map(|f| f.filename));
        assert_eq!(result.flagged_scripts.len(), 8);
        for (i, path) in paths.iter().enumerate() {
            for flag in &result.flagged_scripts[2 * i..2 * i + 2] {
                assert!(flag.starts_with(path) && flag.contains("MAL-"));
            }
        }
    }

    #[test]
    fn manifest_kind_covers_lockfiles_build_files_and_root_workflows() {
        let name = |path: &str| {
            manifest_kind(path).map(|kind| match kind {
                ManifestType::Npm => "npm",
                ManifestType::Python => "python",
                ManifestType::Cargo => "cargo",
                ManifestType::NpmLock => "package-lock",
                ManifestType::PnpmLock => "pnpm-lock",
                ManifestType::YarnLock => "yarn-lock",
                ManifestType::Pyproject => "pyproject",
                ManifestType::UvLock => "uv-lock",
                ManifestType::Makefile => "makefile",
                ManifestType::GithubWorkflow => "github-workflow",
            })
        };
        let cases = [
            ("web/package-lock.json", Some("package-lock")),
            ("npm-shrinkwrap.json", Some("package-lock")),
            ("pnpm-lock.yaml", Some("pnpm-lock")),
            ("a/b/yarn.lock", Some("yarn-lock")),
            ("pyproject.toml", Some("pyproject")),
            ("uv.lock", Some("uv-lock")),
            ("GNUmakefile", Some("makefile")),
            ("tools/Makefile", Some("makefile")),
            (".github/workflows/ci.yml", Some("github-workflow")),
            (".github/workflows/release.yaml", Some("github-workflow")),
            ("Cargo.toml", Some("cargo")),
            (".github/workflows/nested/ci.yml", None),
            ("sub/.github/workflows/ci.yml", None),
            (".github/workflows/README.md", None),
            ("src/lib.rs", None),
        ];
        for (path, expected) in cases {
            assert_eq!(name(path), expected, "{path}");
        }
    }
    #[test]
    fn cargo_build_rs_context_uses_the_pr_file_list() {
        let file = |name: &str, removed: bool| ChangedFile {
            filename: name.into(),
            removed,
            patch: None,
        };
        let files = vec![file("crates/a/build.rs", false), file("build.rs", true)];
        assert_eq!(
            cargo_build_rs_context("crates/a/Cargo.toml", &files),
            Some(true)
        );
        assert_eq!(cargo_build_rs_context("Cargo.toml", &files), Some(false));
        assert_eq!(cargo_build_rs_context("crates/b/Cargo.toml", &files), None);
    }

    fn execution(exit_code: i32, stdout: &str, stderr: &str) -> ExecutionResult {
        ExecutionResult {
            exit_code,
            stdout: stdout.into(),
            stderr: stderr.into(),
            duration_ms: 1,
            passed: sandbox::output_passed(exit_code.into(), stdout, stderr),
            provider_failed: false,
            stdout_truncated: false,
            stderr_truncated: false,
            cleanup_warning: None,
            sandbox_note: None,
            est_cost_usd: None,
        }
    }

    fn status_of(run: &ExecutionResult, custom: bool) -> PrStatus {
        let (passed, failed) = sandbox::test_counts(&format!("{}\n{}", run.stdout, run.stderr));
        run_status(run, passed, failed, custom)
    }

    #[test]
    fn exit_zero_without_a_summary_is_unconfirmed_not_failed() {
        let quiet = execution(0, "built ok\n", "");
        assert_eq!(status_of(&quiet, false), PrStatus::Unconfirmed);
        assert_eq!(status_of(&quiet, true), PrStatus::Verified);
        let reason = failure_reason(&PrStatus::Unconfirmed, &quiet, None, None).unwrap();
        assert!(
            reason.contains("did not recognise a test summary"),
            "{reason}"
        );

        let none_ran = execution(0, "Ran 0 tests in 0.000s\n\nOK\n", "");
        assert_eq!(status_of(&none_ran, false), PrStatus::Unconfirmed);
        assert!(
            failure_reason(&PrStatus::Unconfirmed, &none_ran, Some(0), Some(0))
                .unwrap()
                .contains("no passing tests")
        );

        let mut cut = execution(0, "Tests  4 passed (4)\n", "");
        cut.stdout_truncated = true;
        cut.passed = false;
        assert_eq!(status_of(&cut, true), PrStatus::Unconfirmed);
        assert_eq!(status_of(&cut, false), PrStatus::Unconfirmed);
        cut.stderr = "Killed".into();
        assert_eq!(status_of(&cut, false), PrStatus::Failed);
        cut.stderr = "Tests  1 failed (1)\n".into();
        assert_eq!(status_of(&cut, false), PrStatus::Failed);
        cut.stderr.clear();
        cut.provider_failed = true;
        assert_eq!(status_of(&cut, false), PrStatus::Failed);

        let prefixed = execution(
            0,
            ". test:coverage: # pass 32\n. test:coverage: # fail 0\n",
            "",
        );
        assert_eq!(status_of(&prefixed, false), PrStatus::Verified);

        let failed = execution(1, "Tests  1 failed | 2 passed (3)\n", "");
        assert_eq!(status_of(&failed, false), PrStatus::Failed);
        assert_eq!(
            failure_reason(&PrStatus::Failed, &failed, Some(2), Some(1)).as_deref(),
            Some("1 test(s) failed.")
        );
        let crashed = execution(127, "", "sh: 1: pytest: not found\n");
        assert_eq!(status_of(&crashed, false), PrStatus::Failed);
        assert_eq!(
            failure_reason(&PrStatus::Failed, &crashed, None, None).as_deref(),
            Some("The command exited with code 127.")
        );
    }

    #[test]
    #[cfg(unix)]
    fn failed_git_fetch_is_not_a_failed_base_test() {
        let target = PrTarget {
            owner: "o".into(),
            repo: "r".into(),
            number: 7,
        };
        let sha = "a".repeat(40);
        let script = script::build_checkout_script(
            &target,
            Checkout::Base(&sha),
            &[],
            Some("true"),
            None,
            None,
            false,
            None,
        );
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let script = script
            .replace("/workspace", root)
            .replace("/root/tmp", root);
        let run = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                "git() {{ if [ \"$1\" = fetch ]; then exit 128; fi; }}\n{script}"
            ))
            .current_dir(dir.path())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&run.stderr);
        let result = execution(run.status.code().unwrap(), "", &stderr);
        assert!(!run.status.success());
        assert!(
            !compare_base(&sha, &result, true).base_also_failed,
            "{stderr}"
        );
    }

    #[test]
    fn base_infrastructure_errors_are_not_test_failures() {
        let mut provider = execution(1, "", "provider unavailable");
        provider.provider_failed = true;
        let mismatch = execution(HEAD_CHANGED_EXIT, "", "checkout changed");
        for run in [provider, mismatch] {
            let comparison = compare_base("aaaaaaaa", &run, false);
            assert!(!comparison.base_also_failed);
            assert!(!base_summary(&comparison).contains("predate"));
        }
    }

    #[test]
    fn failure_excerpt_keeps_the_last_error_lines_safe_for_markdown() {
        let token = ["ghp_", "excerptT0k3nR4nd0m", "000000000000000"].concat();
        let stdout = format!(
            "\x1b[32m✔ adds\x1b[0m\nAIRGAP_INFO: running full test suite\n✖ subtracts\nError: expected 3 to equal `4`\nAuthorization uses {token}\nall done\n"
        );
        let excerpt = failure_excerpt(&stdout, "npm ERR! Test failed.\n", true).unwrap();
        assert_eq!(excerpt.lines().next(), Some("✖ subtracts"));
        assert!(
            excerpt.contains("Error: expected 3 to equal '4'"),
            "{excerpt}"
        );
        assert!(excerpt.ends_with("npm ERR! Test failed."), "{excerpt}");
        assert!(!excerpt.contains("all done") && !excerpt.contains("AIRGAP_INFO"));
        assert!(!excerpt.contains('`') && !excerpt.contains('\x1b'));

        let secret = failure_excerpt(&format!("Error: bad token {token}\n"), "", true).unwrap();
        assert!(!secret.contains(&token));

        let long = format!("Error: {}\n", "word ".repeat(100));
        let many: String = (0..20).map(|i| format!("error {i}\n")).collect();
        let excerpt = failure_excerpt(&format!("{long}{many}"), "", true).unwrap();
        assert_eq!(excerpt.lines().count(), EXCERPT_LINES);
        assert!(excerpt.starts_with("error 12"));
        let short = failure_excerpt(&long, "", true).unwrap();
        assert_eq!(short.chars().count(), EXCERPT_LINE_CHARS + 1);
        // Without errors_first, the last lines are kept as they are.
        assert_eq!(
            failure_excerpt("one\ntwo error\nthree\n", "", false).as_deref(),
            Some("one\ntwo error\nthree")
        );
        assert_eq!(failure_excerpt("\n  \n", "", true), None);
    }

    #[test]
    fn node_major_comes_from_version_files_engines_and_workflows() {
        assert_eq!(node_major_from_version_file("v20.11.1\n"), Some(20));
        assert_eq!(node_major_from_version_file("# pin\n18\n"), Some(18));
        assert_eq!(node_major_from_version_file("lts/iron"), Some(20));
        assert_eq!(node_major_from_version_file("22.x"), Some(22));
        for unsupported in ["lts/*", "node", "14", "99", "20abc", ""] {
            assert_eq!(
                node_major_from_version_file(unsupported),
                None,
                "{unsupported}"
            );
        }
        assert_eq!(
            node_major_from_engines(r#"{"engines":{"node":"^20.1.0"}}"#),
            Some(20)
        );
        assert_eq!(
            node_major_from_engines(r#"{"engines":{"node":"18.x"}}"#),
            Some(18)
        );
        for range in [">=6", "^22 || ^24 || >=26", ">=18 <21", "18.x || 20.x", "*"] {
            let json = format!(r#"{{"engines":{{"node":"{range}"}}}}"#);
            assert_eq!(node_major_from_engines(&json), None, "{range}");
        }
        assert_eq!(node_major_from_engines("not json"), None);

        let clsx = "jobs:\n  test:\n    strategy:\n      matrix:\n        nodejs: [8, 10, 12, 14, 16, 18]\n    steps:\n    - uses: actions/setup-node@v3\n      with:\n        node-version: ${{ matrix.nodejs }}\n";
        assert_eq!(node_major_from_workflow(clsx), Some(18));
        let listed = "    strategy:\n      matrix:\n        node:\n          - 20\n          - '22.x'\n    steps:\n      - uses: actions/setup-node@v4\n        with:\n          node-version: ${{ matrix.node }} # from matrix\n";
        assert_eq!(node_major_from_workflow(listed), Some(22));
        let matrix = "matrix:\n  node:\n    - 18\n    # next LTS\n    - 22\n";
        let steps = "  - node-version: ${{ matrix.node }}\n".repeat(1000);
        assert_eq!(
            node_major_from_workflow(&format!("{matrix}{steps}")),
            Some(22)
        );
        assert_eq!(
            node_major_from_workflow("      - with:\n          node-version: '20'\n"),
            Some(20)
        );
        assert_eq!(
            node_major_from_workflow("        node-version-file: .nvmrc\n        nodejs: 22\n"),
            None
        );
    }

    #[tokio::test]
    async fn repo_node_image_prefers_version_files_then_workflows() {
        use wiremock::{
            matchers::{method, path, query_param},
            Mock, MockServer, ResponseTemplate,
        };
        let target = PrTarget {
            owner: "o".into(),
            repo: "r".into(),
            number: 1,
        };
        let client = crate::gmi::http_client().unwrap();

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/contents/.nvmrc"))
            .and(query_param("ref", "abc"))
            .respond_with(ResponseTemplate::new(200).set_body_string("v20.11.0\n"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/contents/.github/workflows"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        assert_eq!(
            repo_node_image(&client, &server.uri(), None, &target, "abc")
                .await
                .as_deref(),
            Some("docker.io/library/node:20-bookworm")
        );

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/contents/package.json"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(r#"{"engines":{"node":">=6"}}"#),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/contents/.github/workflows"))
            .and(query_param("ref", "abc"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"name": "ci.yml", "type": "file"},
                {"name": "README.md", "type": "file"},
                {"name": "nested", "type": "dir"}
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/contents/.github/workflows/ci.yml"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "matrix:\n  nodejs: [8, 10, 12, 14, 16, 18]\nnode-version: ${{ matrix.nodejs }}\n",
            ))
            .expect(1)
            .mount(&server)
            .await;
        assert_eq!(
            repo_node_image(&client, &server.uri(), None, &target, "abc")
                .await
                .as_deref(),
            Some("docker.io/library/node:18-bookworm")
        );

        // Nothing found, or GitHub unreachable: keep the default image.
        let server = MockServer::start().await;
        assert_eq!(
            repo_node_image(&client, &server.uri(), None, &target, "abc").await,
            None
        );
    }

    #[test]
    fn base_checkout_fetches_the_exact_base_sha() {
        let target = PrTarget {
            owner: "o".into(),
            repo: "r".into(),
            number: 5,
        };
        let base = "fedcba9876543210fedcba9876543210fedcba98";
        let script = script::build_checkout_script(
            &target,
            Checkout::Base(base),
            &[],
            Some("npm test"),
            None,
            None,
            false,
            None,
        );
        assert!(script.contains(&format!("origin '{base}:refs/heads/pr-verify'")));
        assert!(script.contains(&format!("EXPECTED_SHA='{base}'")));
        assert!(script.contains("fetched base commit does not match the PR base SHA"));
        assert!(!script.contains("pull/5/head"));
        assert!(script.contains("--ignore-scripts"));
        let (setup, test) = script::build_pr_two_phase_scripts(
            &target,
            Checkout::Base(base),
            &[],
            Some("npm test"),
            None,
            None,
            false,
            None,
        );
        assert!(setup.contains(&format!("origin '{base}:refs/heads/pr-verify'")));
        assert!(setup.contains("dependency-groups"));
        assert!(test.contains("exec sh -c 'npm test'"));
    }

    #[test]
    fn contents_url_rejects_unsafe_segments_and_encodes_the_rest() {
        let target = PrTarget {
            owner: "o".into(),
            repo: "r".into(),
            number: 1,
        };
        let url = contents_url("https://api.github.com", &target, "my app/uv.lock", "abc")
            .unwrap()
            .unwrap();
        assert_eq!(
            url.as_str(),
            "https://api.github.com/repos/o/r/contents/my%20app/uv.lock?ref=abc"
        );
        assert!(
            contents_url("https://api.github.com", &target, "../uv.lock", "abc")
                .unwrap()
                .is_none()
        );
    }
}
