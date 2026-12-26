//! Policy files: a system policy (`/etc/airgap/policy.toml`, or
//! `%ProgramData%\airgap\policy.toml` on Windows) and a repository `.airgap.toml`. The system
//! policy wins: a repository file can only tighten it. Any invalid policy fails closed.

use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;

use crate::{
    config::Backend,
    network::{NetworkMode, NetworkPolicy},
    tools::supply::SupplyResult,
};

pub const REPO_FILE: &str = ".airgap.toml";
const MAX_POLICY_BYTES: u64 = 64 * 1024;

/// How much egress a run may have, from least to most.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkLevel {
    None,
    Allowlist,
    Open,
}

impl NetworkLevel {
    pub fn of(policy: &NetworkPolicy) -> Self {
        match policy {
            NetworkPolicy::Mode(NetworkMode::None) => Self::None,
            NetworkPolicy::Allow(_) => Self::Allowlist,
            NetworkPolicy::Mode(NetworkMode::Open) => Self::Open,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Allowlist => "allowlist",
            Self::Open => "open",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn name(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Reads OSV and GitHub advisory labels. Unknown labels count as high so they still block.
    pub fn from_label(label: &str) -> Self {
        match label.trim().to_ascii_lowercase().as_str() {
            "low" => Self::Low,
            "medium" | "moderate" => Self::Medium,
            "critical" => Self::Critical,
            _ => Self::High,
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    allowed_backends: Option<Vec<String>>,
    network: Option<NetworkSection>,
    require_signed_receipts: Option<bool>,
    block_on_supply_severity: Option<Severity>,
    max_timeout_seconds: Option<u64>,
    monthly_budget_usd: Option<f64>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct NetworkSection {
    default: Option<NetworkMode>,
    max: Option<NetworkLevel>,
}

/// The effective policy after merging the system and repository files.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Policy {
    pub allowed_backends: Option<Vec<Backend>>,
    pub network_default: Option<NetworkMode>,
    pub network_max: Option<NetworkLevel>,
    pub require_signed_receipts: bool,
    pub block_on_supply_severity: Option<Severity>,
    pub max_timeout_seconds: Option<u64>,
    pub monthly_budget_usd: Option<f64>,
    /// Files that contributed, for error messages.
    pub sources: Vec<PathBuf>,
}

impl Policy {
    pub fn parse(text: &str, source: &Path) -> Result<Self> {
        let label = source.display();
        let file: PolicyFile =
            toml::from_str(text).with_context(|| format!("invalid policy file {label}"))?;
        let allowed_backends = match file.allowed_backends {
            None => None,
            Some(names) => Some(
                names
                    .iter()
                    .map(|name| match name.trim().to_ascii_lowercase().as_str() {
                        "agentbox" | "gmi" => Ok(Backend::AgentBox),
                        "e2b" => Ok(Backend::E2b),
                        "daytona" => Ok(Backend::Daytona),
                        "runloop" => Ok(Backend::Runloop),
                        "blaxel" => Ok(Backend::Blaxel),
                        "vercel" => Ok(Backend::Vercel),
                        "instabox" => Ok(Backend::InstaBox),
                        "docker" => Ok(Backend::Docker),
                        "podman" => Ok(Backend::Podman),
                        "apple" => Ok(Backend::Apple),
                        "ssh" => Ok(Backend::Ssh),
                        _ => bail!(
                            "policy {label}: allowed_backends entry {name:?} must be agentbox, e2b, daytona, runloop, blaxel, vercel, instabox, docker, podman, apple or ssh"
                        ),
                    })
                    .collect::<Result<Vec<_>>>()?,
            ),
        };
        let network = file.network.unwrap_or_default();
        if let (Some(default), Some(max)) = (network.default, network.max) {
            ensure!(
                NetworkLevel::of(&NetworkPolicy::Mode(default)) <= max,
                "policy {label}: network.default is wider than network.max"
            );
        }
        if let Some(seconds) = file.max_timeout_seconds {
            ensure!(
                (1..=1800).contains(&seconds),
                "policy {label}: max_timeout_seconds must be between 1 and 1800"
            );
        }
        if let Some(budget) = file.monthly_budget_usd {
            ensure!(
                budget.is_finite() && budget >= 0.0,
                "policy {label}: monthly_budget_usd must be a non-negative number"
            );
        }
        Ok(Self {
            allowed_backends,
            network_default: network.default,
            network_max: network.max,
            require_signed_receipts: file.require_signed_receipts.unwrap_or(false),
            block_on_supply_severity: file.block_on_supply_severity,
            max_timeout_seconds: file.max_timeout_seconds,
            monthly_budget_usd: file.monthly_budget_usd,
            sources: vec![source.to_path_buf()],
        })
    }

    /// Combines two policies, keeping the stricter value of every key.
    pub fn tighten(self, other: Self) -> Self {
        fn min<T: PartialOrd>(a: Option<T>, b: Option<T>) -> Option<T> {
            match (a, b) {
                (Some(a), Some(b)) => Some(if b < a { b } else { a }),
                (a, b) => a.or(b),
            }
        }
        let allowed_backends = match (self.allowed_backends, other.allowed_backends) {
            (Some(a), Some(b)) => Some(a.into_iter().filter(|x| b.contains(x)).collect()),
            (a, b) => a.or(b),
        };
        let network_default = match (self.network_default, other.network_default) {
            (Some(NetworkMode::None), _) | (_, Some(NetworkMode::None)) => Some(NetworkMode::None),
            (a, b) => a.or(b),
        };
        let mut sources = self.sources;
        sources.extend(other.sources);
        Self {
            allowed_backends,
            network_default,
            network_max: min(self.network_max, other.network_max),
            require_signed_receipts: self.require_signed_receipts || other.require_signed_receipts,
            block_on_supply_severity: min(
                self.block_on_supply_severity,
                other.block_on_supply_severity,
            ),
            max_timeout_seconds: min(self.max_timeout_seconds, other.max_timeout_seconds),
            monthly_budget_usd: min(self.monthly_budget_usd, other.monthly_budget_usd),
            sources,
        }
    }

    /// Reads the system policy, then the first `.airgap.toml` in `cwd` or its four parents.
    pub fn load(system: Option<&Path>, cwd: &Path) -> Result<Self> {
        let mut policy = Self::default();
        if let Some(path) = system {
            if let Some(found) = read_policy(path)? {
                policy = policy.tighten(found);
            }
        }
        for dir in cwd.ancestors().take(5) {
            if let Some(found) = read_policy(&dir.join(REPO_FILE))? {
                policy = policy.tighten(found);
                break;
            }
        }
        Ok(policy)
    }

    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    /// Names the policy files for error messages.
    pub fn label(&self) -> String {
        if self.sources.is_empty() {
            return "policy".into();
        }
        let files: Vec<String> = self
            .sources
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        format!("policy {}", files.join(" + "))
    }

    pub fn check_backend(&self, backend: Backend) -> Result<()> {
        if let Some(allowed) = &self.allowed_backends {
            ensure!(
                allowed.contains(&backend),
                "{} does not allow the {} backend (allowed: {})",
                self.label(),
                backend.name(),
                if allowed.is_empty() {
                    "none".to_owned()
                } else {
                    allowed
                        .iter()
                        .map(|b| b.name())
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            );
        }
        Ok(())
    }

    /// The egress policy for a run that does not ask for one.
    pub fn default_network(&self) -> NetworkPolicy {
        let mode = self.network_default.unwrap_or(NetworkMode::Open);
        if mode == NetworkMode::Open && self.network_max.is_some_and(|m| m < NetworkLevel::Open) {
            return NetworkPolicy::Mode(NetworkMode::None);
        }
        NetworkPolicy::Mode(mode)
    }

    pub fn check_network(&self, network: &NetworkPolicy) -> Result<()> {
        if let Some(max) = self.network_max {
            let level = NetworkLevel::of(network);
            ensure!(
                level <= max,
                "{} caps network at \"{}\"; the run asked for \"{}\"",
                self.label(),
                max.name(),
                level.name()
            );
        }
        Ok(())
    }

    pub fn check_timeout(&self, seconds: u64) -> Result<()> {
        if let Some(max) = self.max_timeout_seconds {
            ensure!(
                seconds <= max,
                "{} caps the timeout at {max} seconds; the run asked for {seconds}",
                self.label()
            );
        }
        Ok(())
    }

    /// A block reason when a supply audit has a finding at or above `block_on_supply_severity`.
    /// Flagged manifest items count as high; advisories use their own severity.
    pub fn supply_block(&self, audit: &SupplyResult) -> Option<String> {
        let threshold = self.block_on_supply_severity?;
        let worst = audit
            .advisories
            .iter()
            .map(|advisory| Severity::from_label(&advisory.severity))
            .chain((!audit.flagged_scripts.is_empty()).then_some(Severity::High))
            .max()?;
        (worst >= threshold).then(|| {
            format!(
                "{} blocks supply-chain findings at {} or above; the audit found {}.",
                self.label(),
                threshold.name(),
                worst.name()
            )
        })
    }
}

/// System policy location; administrators own it, so no environment variable overrides it.
pub fn system_policy_path() -> Option<PathBuf> {
    if cfg!(windows) {
        let root = std::env::var_os("ProgramData")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        Some(root.join("airgap").join("policy.toml"))
    } else {
        Some(PathBuf::from("/etc/airgap/policy.toml"))
    }
}

fn read_policy(path: &Path) -> Result<Option<Policy>> {
    let label = path.display();
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => bail!("cannot read policy file {label}"),
    };
    ensure!(metadata.is_file(), "policy {label} is not a regular file");
    ensure!(
        metadata.len() <= MAX_POLICY_BYTES,
        "policy {label} exceeds 64 KiB"
    );
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read policy file {label}"))?;
    Policy::parse(&text, path).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::supply::{Advisory, RiskScore};

    fn parse(text: &str) -> Result<Policy> {
        Policy::parse(text, Path::new("test.toml"))
    }

    fn supply(flagged: usize, advisories: &[&str]) -> SupplyResult {
        SupplyResult {
            risk_score: if flagged > 0 {
                RiskScore::High
            } else {
                RiskScore::Low
            },
            flagged_scripts: vec!["postinstall".into(); flagged],
            limitations: String::new(),
            advisories: advisories
                .iter()
                .map(|severity| Advisory {
                    ecosystem: "npm".into(),
                    package: "left-pad".into(),
                    version: "1.0.0".into(),
                    id: "GHSA-x".into(),
                    severity: (*severity).into(),
                    summary: None,
                })
                .collect(),
            osv_scanned: true,
            osv_queries: 1,
        }
    }

    #[test]
    fn parses_every_key() {
        let policy = parse(
            r#"
allowed_backends = ["e2b", "docker"]
require_signed_receipts = true
block_on_supply_severity = "medium"
max_timeout_seconds = 600
monthly_budget_usd = 25.5

[network]
default = "none"
max = "allowlist"
"#,
        )
        .unwrap();
        assert_eq!(
            policy.allowed_backends,
            Some(vec![Backend::E2b, Backend::Docker])
        );
        assert_eq!(policy.network_default, Some(NetworkMode::None));
        assert_eq!(policy.network_max, Some(NetworkLevel::Allowlist));
        assert!(policy.require_signed_receipts);
        assert_eq!(policy.block_on_supply_severity, Some(Severity::Medium));
        assert_eq!(policy.max_timeout_seconds, Some(600));
        assert_eq!(policy.monthly_budget_usd, Some(25.5));
        assert_eq!(
            parse("").unwrap(),
            Policy {
                sources: vec![PathBuf::from("test.toml")],
                ..Policy::default()
            }
        );
    }

    #[test]
    fn invalid_policies_fail_closed_with_the_file_name() {
        for bad in [
            "unknown_key = 1",
            "allowed_backends = [\"vmware\"]",
            "max_timeout_seconds = 0",
            "max_timeout_seconds = 4000",
            "monthly_budget_usd = -1",
            "monthly_budget_usd = nan",
            "block_on_supply_severity = \"severe\"",
            "[network]\nmax = \"wide\"",
            "[network]\ndefault = \"open\"\nmax = \"none\"",
            "[network]\nextra = true",
            "not toml",
        ] {
            let error = format!("{:#}", parse(bad).unwrap_err());
            assert!(error.contains("test.toml"), "{bad}: {error}");
        }
    }

    #[test]
    fn the_repository_file_can_only_tighten_the_system_policy() {
        let system = parse(
            "allowed_backends = [\"agentbox\", \"e2b\"]\nmax_timeout_seconds = 600\nmonthly_budget_usd = 10\nblock_on_supply_severity = \"high\"\n[network]\nmax = \"allowlist\"",
        )
        .unwrap();
        let repo = parse(
            "allowed_backends = [\"e2b\", \"docker\"]\nmax_timeout_seconds = 1800\nmonthly_budget_usd = 50\nrequire_signed_receipts = false\nblock_on_supply_severity = \"low\"\n[network]\nmax = \"open\"\ndefault = \"open\"",
        )
        .unwrap();
        let merged = system.tighten(repo);
        assert_eq!(merged.allowed_backends, Some(vec![Backend::E2b]));
        assert_eq!(merged.max_timeout_seconds, Some(600));
        assert_eq!(merged.monthly_budget_usd, Some(10.0));
        assert_eq!(merged.network_max, Some(NetworkLevel::Allowlist));
        assert_eq!(merged.block_on_supply_severity, Some(Severity::Low));
        assert!(!merged.require_signed_receipts);
        // An open default above an allowlist cap starts runs with no network.
        assert_eq!(
            merged.default_network(),
            NetworkPolicy::Mode(NetworkMode::None)
        );
        assert_eq!(merged.sources.len(), 2);

        let signed = parse("require_signed_receipts = true").unwrap();
        assert!(signed.tighten(parse("").unwrap()).require_signed_receipts);
    }

    #[test]
    fn checks_backend_network_and_timeout() {
        let policy = parse(
            "allowed_backends = [\"e2b\"]\nmax_timeout_seconds = 300\n[network]\nmax = \"none\"",
        )
        .unwrap();
        assert!(policy.check_backend(Backend::E2b).is_ok());
        let error = policy.check_backend(Backend::AgentBox).unwrap_err();
        assert!(error.to_string().contains("test.toml"), "{error}");
        assert!(error.to_string().contains("agentbox"), "{error}");
        assert!(policy
            .check_network(&NetworkPolicy::Mode(NetworkMode::None))
            .is_ok());
        assert!(policy.check_network(&NetworkPolicy::default()).is_err());
        assert!(policy.check_timeout(300).is_ok());
        assert!(policy.check_timeout(301).is_err());
        assert_eq!(
            Policy::default().default_network(),
            NetworkPolicy::default()
        );
        assert!(Policy::default().check_timeout(1800).is_ok());
        assert!(Policy::default()
            .check_network(&NetworkPolicy::default())
            .is_ok());
    }

    #[test]
    fn supply_severity_threshold_blocks_at_or_above() {
        let high = parse("block_on_supply_severity = \"high\"").unwrap();
        assert!(high.supply_block(&supply(1, &[])).is_some());
        assert!(high.supply_block(&supply(0, &["MODERATE"])).is_none());
        assert!(high.supply_block(&supply(0, &["CRITICAL"])).is_some());
        assert!(high.supply_block(&supply(0, &[])).is_none());
        let critical = parse("block_on_supply_severity = \"critical\"").unwrap();
        assert!(critical.supply_block(&supply(1, &[])).is_none());
        let low = parse("block_on_supply_severity = \"low\"").unwrap();
        assert!(low.supply_block(&supply(0, &["LOW"])).is_some());
        assert!(Policy::default().supply_block(&supply(3, &[])).is_none());
        assert_eq!(Severity::from_label("unrated"), Severity::High);
    }

    #[test]
    fn loads_the_system_file_then_the_nearest_repository_file() {
        let temp = tempfile::tempdir().unwrap();
        let system = temp.path().join("system.toml");
        std::fs::write(&system, "max_timeout_seconds = 900").unwrap();
        let repo = temp.path().join("repo");
        let child = repo.join("src");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::write(repo.join(REPO_FILE), "max_timeout_seconds = 60").unwrap();
        let policy = Policy::load(Some(system.as_path()), &child).unwrap();
        assert_eq!(policy.max_timeout_seconds, Some(60));
        assert_eq!(policy.sources.len(), 2);

        let missing =
            Policy::load(Some(temp.path().join("absent.toml").as_path()), temp.path()).unwrap();
        assert!(missing.is_empty());

        std::fs::write(repo.join(REPO_FILE), "max_timeout_seconds = \"x\"").unwrap();
        assert!(Policy::load(Some(system.as_path()), &child).is_err());
        std::fs::remove_file(repo.join(REPO_FILE)).unwrap();
        std::fs::create_dir(repo.join(REPO_FILE)).unwrap();
        assert!(Policy::load(None, &child).is_err());
    }
}
