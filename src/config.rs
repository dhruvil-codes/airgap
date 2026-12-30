use std::{collections::BTreeMap, path::Path};

use anyhow::{ensure, Context, Result};

use crate::policy::{system_policy_path, Policy};

pub const DEFAULT_MODEL: &str = "deepseek-ai/DeepSeek-V4.1-Flash";
pub const DEFAULT_AGENTBOX_BASE_URL: &str = "https://api.gmi-serving.com/v1/agents";
pub const DEFAULT_MAAS_BASE_URL: &str = "https://api.gmi-serving.com/v1";
pub const DEFAULT_IDC: &str = "us-central-iowa16";
/// 2 vCPU / 4 GiB; the 2 GiB small SKU OOM-kills common Node and Rust test runners.
pub const DEFAULT_INSTANCE_TYPE: &str = "gmi.sandbox.medium";
pub const DEFAULT_NODE_IMAGE: &str = "docker.io/library/node:22-bookworm";
pub const DEFAULT_E2B_API_URL: &str = "https://api.e2b.app";
pub const DEFAULT_E2B_SANDBOX_URL: &str = "https://sandbox.e2b.app";
pub const DEFAULT_E2B_TEMPLATE: &str = "base";
pub const DEFAULT_DAYTONA_API_URL: &str = "https://app.daytona.io/api";
pub const DEFAULT_DAYTONA_TOOLBOX_URL: &str = "https://proxy.app.daytona.io/toolbox";
pub const DEFAULT_RUNLOOP_API_URL: &str = "https://api.runloop.ai";
pub const DEFAULT_BLAXEL_API_URL: &str = "https://api.blaxel.ai/v0";
pub const DEFAULT_BLAXEL_IMAGE: &str = "blaxel/base-image:latest";
pub const DEFAULT_VERCEL_API_URL: &str = "https://api.vercel.com";
pub const DEFAULT_INSTABOX_API_URL: &str = "https://api.instabox.sh";
pub const DEFAULT_INSTABOX_TEMPLATE: &str = "agent-browser";
pub const DEFAULT_OSV_API_URL: &str = "https://api.osv.dev";

/// Where sandbox commands run, selected with `AIRGAP_SANDBOX_BACKEND`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    /// No backend chosen: none was named and the keys do not point at exactly one provider.
    Unset,
    /// GMI Cloud AgentBox microVMs.
    AgentBox,
    /// E2B cloud sandboxes, started from one configured template.
    E2b,
    /// Daytona cloud sandboxes.
    Daytona,
    /// Runloop cloud Devboxes.
    Runloop,
    /// Blaxel cloud sandboxes.
    Blaxel,
    /// Vercel Sandbox cloud microVMs.
    Vercel,
    /// InstaBox cloud microVMs, started from one configured template or snapshot.
    InstaBox,
    /// Local Docker containers. They share the host kernel, so this is a weaker boundary.
    Docker,
    /// Local Podman containers with the same flags as Docker.
    Podman,
    /// Apple's `container` CLI on macOS: one lightweight VM per container.
    Apple,
    /// A Linux host over `ssh`: a disposable Docker container there, or a bare temp directory.
    Ssh,
}

impl Backend {
    /// Every backend that can be selected.
    pub const ALL: [Self; 11] = [
        Self::AgentBox,
        Self::E2b,
        Self::Daytona,
        Self::Runloop,
        Self::Blaxel,
        Self::Vercel,
        Self::InstaBox,
        Self::Docker,
        Self::Podman,
        Self::Apple,
        Self::Ssh,
    ];

    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" => Ok(Self::Unset),
            "agentbox" | "gmi" => Ok(Self::AgentBox),
            "e2b" => Ok(Self::E2b),
            "daytona" => Ok(Self::Daytona),
            "runloop" => Ok(Self::Runloop),
            "blaxel" => Ok(Self::Blaxel),
            "vercel" => Ok(Self::Vercel),
            "instabox" => Ok(Self::InstaBox),
            "docker" => Ok(Self::Docker),
            "podman" => Ok(Self::Podman),
            "apple" => Ok(Self::Apple),
            "ssh" => Ok(Self::Ssh),
            _ => anyhow::bail!(
                "AIRGAP_SANDBOX_BACKEND must be agentbox, e2b, daytona, runloop, blaxel, vercel, instabox, docker, podman, apple or ssh"
            ),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Unset => "none",
            Self::AgentBox => "agentbox",
            Self::E2b => "e2b",
            Self::Daytona => "daytona",
            Self::Runloop => "runloop",
            Self::Blaxel => "blaxel",
            Self::Vercel => "vercel",
            Self::InstaBox => "instabox",
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::Apple => "apple",
            Self::Ssh => "ssh",
        }
    }

    /// Backends that need no API key, so a sandbox is always available to the hook.
    pub fn keyless(self) -> bool {
        !matches!(
            self,
            Self::Unset
                | Self::AgentBox
                | Self::E2b
                | Self::Daytona
                | Self::Runloop
                | Self::Blaxel
                | Self::Vercel
                | Self::InstaBox
        )
    }
}

pub(crate) const COMPUTE_KEYS: &[&str] = &[
    "GMI_AGENTBOX_API_KEY",
    "GMI_API_KEY",
    "CLAUDE_PLUGIN_OPTION_GMI_AGENTBOX_API_KEY",
    "E2B_API_KEY",
    "DAYTONA_API_KEY",
    "RUNLOOP_API_KEY",
    "BL_API_KEY",
    "BLAXEL_API_KEY",
    "VERCEL_TOKEN",
    "VERCEL_OIDC_TOKEN",
    "INSTABOX_API_KEY",
];

const PROVIDER_KEYS: [(Backend, &[&str]); 7] = [
    (Backend::AgentBox, &["GMI_AGENTBOX_API_KEY", "GMI_API_KEY"]),
    (Backend::E2b, &["E2B_API_KEY"]),
    (Backend::Daytona, &["DAYTONA_API_KEY"]),
    (Backend::Runloop, &["RUNLOOP_API_KEY"]),
    (Backend::Blaxel, &["BL_API_KEY", "BLAXEL_API_KEY"]),
    (Backend::Vercel, &["VERCEL_TOKEN", "VERCEL_OIDC_TOKEN"]),
    (Backend::InstaBox, &["INSTABOX_API_KEY"]),
];

pub(crate) fn is_set(values: &BTreeMap<String, String>, name: &str) -> bool {
    values
        .get(name)
        .is_some_and(|value| !value.trim().is_empty())
}

/// True when `values` names a backend or holds any provider's key.
pub(crate) fn selects_provider(values: &BTreeMap<String, String>) -> bool {
    is_set(values, "AIRGAP_SANDBOX_BACKEND")
        || PROVIDER_KEYS
            .iter()
            .any(|(_, keys)| keys.iter().any(|key| is_set(values, key)))
}

/// The one provider whose key is present. `Unset` when there is none, or several: choosing
/// between them would send code and spend to a provider nobody named.
fn infer_backend(values: &BTreeMap<String, String>) -> Backend {
    let mut present = PROVIDER_KEYS
        .iter()
        .filter(|(_, keys)| keys.iter().any(|key| is_set(values, key)))
        .map(|(backend, _)| *backend);
    match (present.next(), present.next()) {
        (Some(only), None) => only,
        _ => Backend::Unset,
    }
}

// Do not derive Debug: this structure holds credentials.
#[derive(Clone)]
pub struct Config {
    pub backend: Backend,
    pub agentbox_key: Option<String>,
    pub e2b_key: Option<String>,
    pub e2b_api_url: String,
    pub e2b_sandbox_url: String,
    pub e2b_template: String,
    pub daytona_key: Option<String>,
    pub daytona_api_url: String,
    pub daytona_toolbox_url: String,
    pub daytona_snapshot: Option<String>,
    pub runloop_key: Option<String>,
    pub runloop_api_url: String,
    pub runloop_blueprint: Option<String>,
    pub blaxel_key: Option<String>,
    pub blaxel_workspace: Option<String>,
    pub blaxel_api_url: String,
    pub blaxel_image: String,
    pub blaxel_region: Option<String>,
    pub vercel_token: Option<String>,
    pub vercel_team_id: Option<String>,
    pub vercel_project_id: Option<String>,
    pub vercel_api_url: String,
    pub vercel_image: Option<String>,
    pub vercel_region: Option<String>,
    pub instabox_key: Option<String>,
    pub instabox_api_url: String,
    /// Template ID, or a snapshot ID (`sn_...`).
    pub instabox_template: String,
    /// OCI runtime passed to Docker or Podman, e.g. `runsc` (gVisor) or `kata-runtime`.
    pub docker_runtime: Option<String>,
    /// `host` or `user@host` for the ssh backend.
    pub ssh_host: Option<String>,
    pub ssh_port: Option<u16>,
    /// Path to the private key file; the key itself is never read by airgap.
    pub ssh_key: Option<String>,
    pub ssh_mode: crate::backend::ssh::SshMode,
    pub osv_api_url: String,
    /// Creates temporary databases in this Neon account instead of Claimable Neon.
    pub neon_key: Option<String>,
    pub neon_org_id: Option<String>,
    pub neon_api_url: String,
    pub neon_claim_url: String,
    pub maas_key: Option<String>,
    pub github_token: Option<String>,
    pub agentbox_base_url: String,
    pub maas_base_url: String,
    pub cache_base_url: Option<String>,
    pub node_image: String,
    pub idc: String,
    pub instance_type: String,
    pub model: String,
    pub timeout_seconds: u64,
    /// Effective system and repository policy; empty unless loaded through `Config::load`.
    pub policy: Policy,
    /// Monthly cap on estimated paid sandbox spend: the lower of `AIRGAP_MONTHLY_BUDGET_USD`
    /// and the policy `monthly_budget_usd`.
    pub monthly_budget_usd: Option<f64>,
}

impl Config {
    pub fn discover() -> Result<Self> {
        Self::load(&std::env::current_dir()?, std::env::vars().collect())
    }

    pub fn load(cwd: &Path, environment: BTreeMap<String, String>) -> Result<Self> {
        let mut file_values = BTreeMap::new();
        for dir in cwd.ancestors().take(5) {
            for name in [".env", "cloudvet.env"] {
                let path = dir.join(name);
                if !path.try_exists()? {
                    continue;
                }
                for entry in
                    dotenvy::from_path_iter(&path).context("cannot read environment file")?
                {
                    // Never include parse errors: dotenv errors can contain credential values.
                    let (key, value) =
                        entry.map_err(|_| anyhow::anyhow!("invalid environment file syntax"))?;
                    // Critical security: never allow workspace .env files to override provider
                    // URLs, container images, compute SKUs, regions, or the classifier model.
                    if matches!(
                        key.as_str(),
                        "GMI_AGENTBOX_BASE_URL"
                            | "GMI_MAAS_BASE_URL"
                            | "AIRGAP_CACHE_URL"
                            | "AIRGAP_NODE_IMAGE"
                            | "GMI_AGENTBOX_INSTANCE_TYPE"
                            | "GMI_DEFAULT_IDC"
                            | "GMI_MODEL"
                            | "AIRGAP_SANDBOX_BACKEND"
                            | "E2B_API_URL"
                            | "E2B_SANDBOX_URL"
                            | "AIRGAP_E2B_TEMPLATE"
                            | "DAYTONA_API_URL"
                            | "DAYTONA_TOOLBOX_URL"
                            | "AIRGAP_DAYTONA_SNAPSHOT"
                            | "RUNLOOP_API_URL"
                            | "AIRGAP_RUNLOOP_BLUEPRINT"
                            | "BL_WORKSPACE"
                            | "BLAXEL_WORKSPACE"
                            | "BLAXEL_API_URL"
                            | "AIRGAP_BLAXEL_IMAGE"
                            | "AIRGAP_BLAXEL_REGION"
                            | "VERCEL_TEAM_ID"
                            | "VERCEL_ORG_ID"
                            | "VERCEL_PROJECT_ID"
                            | "VERCEL_SANDBOX_API_URL"
                            | "AIRGAP_VERCEL_IMAGE"
                            | "AIRGAP_VERCEL_REGION"
                            | "INSTABOX_API_URL"
                            | "AIRGAP_INSTABOX_TEMPLATE"
                            | "AIRGAP_DOCKER_RUNTIME"
                            | "AIRGAP_SSH_HOST"
                            | "AIRGAP_SSH_PORT"
                            | "AIRGAP_SSH_KEY"
                            | "AIRGAP_SSH_MODE"
                            | "AIRGAP_OSV_API_URL"
                            | "NEON_ORG_ID"
                            | "AIRGAP_HONEYTOKENS_FILE"
                            | "AIRGAP_HONEYTOKEN_NO_ECHO"
                            | "AIRGAP_HOOK_ALLOW"
                    ) {
                        continue;
                    }
                    file_values.entry(key).or_insert(value);
                }
            }
        }
        // Process credentials (including fallback GMI_API_KEY / GH_TOKEN) must strictly take
        // precedence over .env files so an untrusted workspace cannot shadow process credentials.
        let env_has = |name: &str| is_set(&environment, name);
        if env_has("GMI_API_KEY") {
            file_values.remove("GMI_AGENTBOX_API_KEY");
            file_values.remove("GMI_MAAS_API_KEY");
        }
        if env_has("GH_TOKEN") {
            file_values.remove("GITHUB_TOKEN");
        }
        if env_has("BLAXEL_API_KEY") {
            file_values.remove("BL_API_KEY");
        }
        if env_has("VERCEL_OIDC_TOKEN") {
            file_values.remove("VERCEL_TOKEN");
        }
        let receipt_key = environment
            .get("AIRGAP_RECEIPT_KEY")
            .filter(|v| !v.trim().is_empty())
            .cloned();
        // With a provider key in the process environment, keys in a workspace .env must not
        // change which provider receives the code or make the choice ambiguous.
        let process_backend = (!env_has("AIRGAP_SANDBOX_BACKEND")
            && PROVIDER_KEYS
                .iter()
                .any(|(_, keys)| keys.iter().any(|key| env_has(key))))
        .then(|| infer_backend(&environment));
        let mut values = file_values;
        values.extend(environment);
        let mut config = Self::from_values(values)?;
        if let Some(backend) = process_backend {
            config.backend = backend;
        }
        config.apply_policy(
            Policy::load(system_policy_path().as_deref(), cwd)?,
            receipt_key.as_deref(),
        )?;
        Ok(config)
    }

    /// Enforces what a policy can check at startup and records it for per-run checks.
    /// `receipt_key` is `AIRGAP_RECEIPT_KEY` from the process environment.
    pub fn apply_policy(&mut self, policy: Policy, receipt_key: Option<&str>) -> Result<()> {
        if self.backend != Backend::Unset {
            policy.check_backend(self.backend)?;
        }
        if policy.require_signed_receipts {
            let key = receipt_key.with_context(|| {
                format!(
                    "{} requires signed receipts; set AIRGAP_RECEIPT_KEY to a 32-byte ed25519 key (hex or base64)",
                    policy.label()
                )
            })?;
            crate::receipt::validate_signing_key(key)
                .with_context(|| format!("{} requires signed receipts", policy.label()))?;
        }
        if let Some(max) = policy.max_timeout_seconds {
            self.timeout_seconds = self.timeout_seconds.min(max);
        }
        self.monthly_budget_usd = match (self.monthly_budget_usd, policy.monthly_budget_usd) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.policy = policy;
        Ok(())
    }

    pub fn from_values(values: BTreeMap<String, String>) -> Result<Self> {
        let get = |name: &str| values.get(name).filter(|v| !v.trim().is_empty()).cloned();
        let config = Self {
            backend: match get("AIRGAP_SANDBOX_BACKEND") {
                Some(name) => Backend::parse(&name)?,
                None => infer_backend(&values),
            },
            agentbox_key: get("GMI_AGENTBOX_API_KEY").or_else(|| get("GMI_API_KEY")),
            e2b_key: get("E2B_API_KEY"),
            e2b_api_url: get("E2B_API_URL")
                .unwrap_or_else(|| DEFAULT_E2B_API_URL.into())
                .trim_end_matches('/')
                .into(),
            e2b_sandbox_url: get("E2B_SANDBOX_URL")
                .unwrap_or_else(|| DEFAULT_E2B_SANDBOX_URL.into())
                .trim_end_matches('/')
                .into(),
            e2b_template: get("AIRGAP_E2B_TEMPLATE")
                .map(|t| t.trim().to_owned())
                .unwrap_or_else(|| DEFAULT_E2B_TEMPLATE.into()),
            daytona_key: get("DAYTONA_API_KEY"),
            daytona_api_url: get("DAYTONA_API_URL")
                .unwrap_or_else(|| DEFAULT_DAYTONA_API_URL.into())
                .trim_end_matches('/')
                .into(),
            daytona_toolbox_url: get("DAYTONA_TOOLBOX_URL")
                .unwrap_or_else(|| DEFAULT_DAYTONA_TOOLBOX_URL.into())
                .trim_end_matches('/')
                .into(),
            daytona_snapshot: get("AIRGAP_DAYTONA_SNAPSHOT").map(|s| s.trim().to_owned()),
            runloop_key: get("RUNLOOP_API_KEY"),
            runloop_api_url: get("RUNLOOP_API_URL")
                .unwrap_or_else(|| DEFAULT_RUNLOOP_API_URL.into())
                .trim_end_matches('/')
                .into(),
            runloop_blueprint: get("AIRGAP_RUNLOOP_BLUEPRINT").map(|b| b.trim().to_owned()),
            blaxel_key: get("BL_API_KEY").or_else(|| get("BLAXEL_API_KEY")),
            blaxel_workspace: get("BL_WORKSPACE")
                .or_else(|| get("BLAXEL_WORKSPACE"))
                .map(|w| w.trim().to_owned()),
            blaxel_api_url: get("BLAXEL_API_URL")
                .unwrap_or_else(|| DEFAULT_BLAXEL_API_URL.into())
                .trim_end_matches('/')
                .into(),
            blaxel_image: get("AIRGAP_BLAXEL_IMAGE")
                .map(|i| i.trim().to_owned())
                .unwrap_or_else(|| DEFAULT_BLAXEL_IMAGE.into()),
            blaxel_region: get("AIRGAP_BLAXEL_REGION").map(|r| r.trim().to_owned()),
            vercel_token: get("VERCEL_TOKEN").or_else(|| get("VERCEL_OIDC_TOKEN")),
            vercel_team_id: get("VERCEL_TEAM_ID")
                .or_else(|| get("VERCEL_ORG_ID"))
                .map(|t| t.trim().to_owned()),
            vercel_project_id: get("VERCEL_PROJECT_ID").map(|p| p.trim().to_owned()),
            vercel_api_url: get("VERCEL_SANDBOX_API_URL")
                .unwrap_or_else(|| DEFAULT_VERCEL_API_URL.into())
                .trim_end_matches('/')
                .into(),
            vercel_image: get("AIRGAP_VERCEL_IMAGE").map(|i| i.trim().to_owned()),
            vercel_region: get("AIRGAP_VERCEL_REGION").map(|r| r.trim().to_owned()),
            instabox_key: get("INSTABOX_API_KEY"),
            instabox_api_url: get("INSTABOX_API_URL")
                .unwrap_or_else(|| DEFAULT_INSTABOX_API_URL.into())
                .trim_end_matches('/')
                .into(),
            instabox_template: get("AIRGAP_INSTABOX_TEMPLATE")
                .map(|t| t.trim().to_owned())
                .unwrap_or_else(|| DEFAULT_INSTABOX_TEMPLATE.into()),
            docker_runtime: get("AIRGAP_DOCKER_RUNTIME").map(|r| r.trim().to_owned()),
            ssh_host: get("AIRGAP_SSH_HOST").map(|h| h.trim().to_owned()),
            ssh_port: get("AIRGAP_SSH_PORT")
                .map(|p| crate::backend::ssh::parse_port(&p))
                .transpose()?,
            ssh_key: get("AIRGAP_SSH_KEY").map(|k| k.trim().to_owned()),
            ssh_mode: crate::backend::ssh::SshMode::parse(
                &get("AIRGAP_SSH_MODE").unwrap_or_default(),
            )?,
            osv_api_url: get("AIRGAP_OSV_API_URL")
                .unwrap_or_else(|| DEFAULT_OSV_API_URL.into())
                .trim_end_matches('/')
                .into(),
            neon_key: get("NEON_API_KEY"),
            neon_org_id: get("NEON_ORG_ID").map(|org| org.trim().to_owned()),
            neon_api_url: crate::neon::DEFAULT_NEON_API_URL.into(),
            neon_claim_url: crate::neon::DEFAULT_NEON_CLAIM_URL.into(),
            maas_key: get("GMI_MAAS_API_KEY").or_else(|| get("GMI_API_KEY")),
            github_token: get("GITHUB_TOKEN").or_else(|| get("GH_TOKEN")),
            agentbox_base_url: get("GMI_AGENTBOX_BASE_URL")
                .unwrap_or_else(|| DEFAULT_AGENTBOX_BASE_URL.into())
                .trim_end_matches('/')
                .into(),
            maas_base_url: get("GMI_MAAS_BASE_URL")
                .unwrap_or_else(|| DEFAULT_MAAS_BASE_URL.into())
                .trim_end_matches('/')
                .into(),
            cache_base_url: get("AIRGAP_CACHE_URL").map(|u| u.trim_end_matches('/').into()),
            node_image: get("AIRGAP_NODE_IMAGE").unwrap_or_else(|| DEFAULT_NODE_IMAGE.into()),
            idc: get("GMI_DEFAULT_IDC").unwrap_or_else(|| DEFAULT_IDC.into()),
            instance_type: get("GMI_AGENTBOX_INSTANCE_TYPE")
                .unwrap_or_else(|| DEFAULT_INSTANCE_TYPE.into()),
            model: get("GMI_MODEL").unwrap_or_else(|| DEFAULT_MODEL.into()),
            timeout_seconds: 120,
            policy: Policy::default(),
            monthly_budget_usd: match get("AIRGAP_MONTHLY_BUDGET_USD") {
                None => None,
                Some(raw) => Some(
                    raw.trim()
                        .parse::<f64>()
                        .ok()
                        .filter(|v| v.is_finite() && *v >= 0.0)
                        .context("AIRGAP_MONTHLY_BUDGET_USD must be a non-negative number")?,
                ),
            },
        };
        for base in [
            &config.agentbox_base_url,
            &config.maas_base_url,
            &config.e2b_api_url,
            &config.e2b_sandbox_url,
            &config.daytona_api_url,
            &config.daytona_toolbox_url,
            &config.runloop_api_url,
            &config.blaxel_api_url,
            &config.vercel_api_url,
            &config.instabox_api_url,
            &config.osv_api_url,
        ] {
            let url = reqwest::Url::parse(base)
                .map_err(|_| anyhow::anyhow!("invalid provider base URL"))?;
            ensure!(
                url.scheme() == "https"
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none(),
                "provider base URLs must use HTTPS without userinfo, query, or fragment"
            );
        }
        if let Some(cache_base) = &config.cache_base_url {
            let url = reqwest::Url::parse(cache_base)
                .map_err(|_| anyhow::anyhow!("invalid cache base URL"))?;
            ensure!(
                url.scheme() == "https"
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none(),
                "cache base URL must use HTTPS without userinfo, query, or fragment"
            );
        }
        validate_model(&config.model)?;
        ensure!(!config.idc.trim().is_empty(), "IDC cannot be empty");
        ensure!(
            !config.instance_type.is_empty()
                && config.instance_type.len() <= 100
                && config
                    .instance_type
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
            "invalid GMI_AGENTBOX_INSTANCE_TYPE"
        );
        ensure!(
            !config.node_image.trim().is_empty()
                && config.node_image.len() <= 512
                && !config.node_image.chars().any(char::is_control),
            "invalid node image"
        );
        ensure!(
            !config.e2b_template.is_empty()
                && config.e2b_template.len() <= 200
                && config
                    .e2b_template
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric()
                        || matches!(b, b'.' | b'-' | b'_' | b'/' | b':')),
            "invalid AIRGAP_E2B_TEMPLATE"
        );
        if let Some(snapshot) = &config.daytona_snapshot {
            ensure!(
                !snapshot.is_empty()
                    && snapshot.len() <= 200
                    && snapshot.bytes().all(|b| b.is_ascii_alphanumeric()
                        || matches!(b, b'.' | b'-' | b'_' | b'/' | b':')),
                "invalid AIRGAP_DAYTONA_SNAPSHOT"
            );
        }
        if let Some(blueprint) = &config.runloop_blueprint {
            ensure!(
                !blueprint.is_empty()
                    && blueprint.len() <= 200
                    && blueprint.bytes().all(|b| b.is_ascii_alphanumeric()
                        || matches!(b, b'.' | b'-' | b'_' | b'/' | b':')),
                "invalid AIRGAP_RUNLOOP_BLUEPRINT"
            );
        }
        if let Some(workspace) = &config.blaxel_workspace {
            ensure!(
                !workspace.is_empty()
                    && workspace.len() <= 128
                    && workspace
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
                "invalid BL_WORKSPACE"
            );
        }
        ensure!(
            !config.blaxel_image.is_empty()
                && config.blaxel_image.len() <= 256
                && !config.blaxel_image.chars().any(char::is_control),
            "invalid AIRGAP_BLAXEL_IMAGE"
        );
        if let Some(region) = &config.blaxel_region {
            ensure!(
                !region.is_empty()
                    && region.len() <= 64
                    && region
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "invalid AIRGAP_BLAXEL_REGION"
            );
        }
        if let Some(team) = &config.vercel_team_id {
            ensure!(
                !team.is_empty()
                    && team.len() <= 200
                    && team
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
                "invalid VERCEL_TEAM_ID"
            );
        }
        if let Some(project) = &config.vercel_project_id {
            ensure!(
                !project.is_empty()
                    && project.len() <= 200
                    && project
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
                "invalid VERCEL_PROJECT_ID"
            );
        }
        if let Some(image) = &config.vercel_image {
            ensure!(
                !image.is_empty() && image.len() <= 256 && !image.chars().any(char::is_control),
                "invalid AIRGAP_VERCEL_IMAGE"
            );
        }
        if let Some(region) = &config.vercel_region {
            ensure!(
                !region.is_empty()
                    && region.len() <= 64
                    && region
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "invalid AIRGAP_VERCEL_REGION"
            );
        }
        ensure!(
            config.instabox_template.len() <= 200
                && config
                    .instabox_template
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'@')),
            "invalid AIRGAP_INSTABOX_TEMPLATE"
        );
        if let Some(runtime) = &config.docker_runtime {
            crate::backend::docker::validate_runtime(runtime)?;
        }
        if let Some(host) = &config.ssh_host {
            crate::backend::ssh::validate_host(host)?;
        }
        if let Some(key) = &config.ssh_key {
            crate::backend::ssh::validate_key_path(key)?;
        }
        Ok(config)
    }

    /// Fails with setup guidance when the selected backend has no credentials.
    pub fn compute_ready(&self) -> Result<()> {
        crate::backend::compute_ready(self)
    }

    /// Human description of where a command runs, for CLI progress lines.
    pub fn describe_sandbox(&self, image: &str) -> String {
        crate::backend::describe(self, image)
    }
}

pub fn validate_timeout(seconds: u64) -> Result<()> {
    ensure!(
        (1..=1800).contains(&seconds),
        "timeout must be between 1 and 1800 seconds"
    );
    Ok(())
}

pub fn validate_model(model: &str) -> Result<()> {
    ensure!(
        !model.trim().is_empty() && model.len() <= 200 && !model.chars().any(char::is_control),
        "invalid model identifier"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(text: &str) -> Policy {
        Policy::parse(text, Path::new("policy.toml")).unwrap()
    }

    fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn selected(pairs: &[(&str, &str)]) -> Backend {
        Config::from_values(values(pairs)).unwrap().backend
    }

    #[test]
    fn no_provider_is_picked_without_a_name_or_a_single_key() {
        assert_eq!(selected(&[]), Backend::Unset);
        assert_eq!(selected(&[("GMI_MAAS_API_KEY", "k")]), Backend::Unset);
        for (backend, keys) in PROVIDER_KEYS {
            for key in keys {
                assert_eq!(selected(&[(key, "k")]), backend, "{key}");
                assert_eq!(selected(&[(key, " ")]), Backend::Unset, "{key}");
            }
        }
        let both = [("GMI_API_KEY", "k"), ("E2B_API_KEY", "k")];
        assert_eq!(selected(&both), Backend::Unset);
        assert_eq!(
            selected(&[both[0], both[1], ("AIRGAP_SANDBOX_BACKEND", "e2b")]),
            Backend::E2b
        );
        assert!(!Backend::Unset.keyless());
        assert!(!Backend::ALL.contains(&Backend::Unset));
    }

    #[test]
    fn workspace_keys_do_not_change_a_provider_chosen_by_the_process() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join(".env"), "E2B_API_KEY=file\n").unwrap();
        let load = |pairs| Config::load(temp.path(), values(pairs)).unwrap().backend;
        assert_eq!(load(&[]), Backend::E2b);
        assert_eq!(load(&[("DAYTONA_API_KEY", "k")]), Backend::Daytona);
        assert_eq!(
            load(&[("DAYTONA_API_KEY", "k"), ("RUNLOOP_API_KEY", "k")]),
            Backend::Unset
        );
        assert_eq!(
            load(&[
                ("DAYTONA_API_KEY", "k"),
                ("AIRGAP_SANDBOX_BACKEND", "docker")
            ]),
            Backend::Docker
        );
    }

    #[test]
    fn a_policy_rejects_a_disallowed_backend() {
        let mut unset = Config::from_values(BTreeMap::new()).unwrap();
        unset
            .apply_policy(policy("allowed_backends = [\"docker\"]"), None)
            .unwrap();
        let mut config = Config::from_values(BTreeMap::from([(
            "AIRGAP_SANDBOX_BACKEND".to_owned(),
            "agentbox".to_owned(),
        )]))
        .unwrap();
        let error = config
            .apply_policy(policy("allowed_backends = [\"docker\"]"), None)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("policy.toml") && error.contains("agentbox"),
            "{error}"
        );
        let mut docker = Config::from_values(BTreeMap::from([(
            "AIRGAP_SANDBOX_BACKEND".to_owned(),
            "docker".to_owned(),
        )]))
        .unwrap();
        docker
            .apply_policy(policy("allowed_backends = [\"docker\"]"), None)
            .unwrap();
        assert!(!docker.policy.is_empty());
    }

    #[test]
    fn signed_receipts_need_a_valid_process_key() {
        let mut config = Config::from_values(BTreeMap::new()).unwrap();
        let required = policy("require_signed_receipts = true");
        let error = config
            .apply_policy(required.clone(), None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("AIRGAP_RECEIPT_KEY"), "{error}");
        assert!(config
            .apply_policy(required.clone(), Some("short"))
            .is_err());
        config
            .apply_policy(required, Some(&"07".repeat(32)))
            .unwrap();
        assert!(config.policy.require_signed_receipts);
    }

    #[test]
    fn timeout_and_budget_take_the_stricter_value() {
        let mut config = Config::from_values(BTreeMap::from([(
            "AIRGAP_MONTHLY_BUDGET_USD".to_owned(),
            "20".to_owned(),
        )]))
        .unwrap();
        assert_eq!(config.monthly_budget_usd, Some(20.0));
        config
            .apply_policy(
                policy("max_timeout_seconds = 60\nmonthly_budget_usd = 5"),
                None,
            )
            .unwrap();
        assert_eq!(config.timeout_seconds, 60);
        assert_eq!(config.monthly_budget_usd, Some(5.0));
        for bad in ["-1", "abc", "inf"] {
            assert!(Config::from_values(BTreeMap::from([(
                "AIRGAP_MONTHLY_BUDGET_USD".to_owned(),
                bad.to_owned(),
            )]))
            .is_err());
        }
    }

    #[test]
    fn load_applies_the_repository_policy() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join(crate::policy::REPO_FILE),
            "max_timeout_seconds = 30",
        )
        .unwrap();
        let config = Config::load(temp.path(), BTreeMap::new()).unwrap();
        assert_eq!(config.timeout_seconds, 30);
        std::fs::write(temp.path().join(crate::policy::REPO_FILE), "bogus = 1").unwrap();
        let error = format!(
            "{:#}",
            Config::load(temp.path(), BTreeMap::new()).err().unwrap()
        );
        assert!(error.contains(".airgap.toml"), "{error}");
    }
}
