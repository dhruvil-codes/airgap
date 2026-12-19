use std::{collections::BTreeMap, path::Path};

use anyhow::{ensure, Context, Result};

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
pub const DEFAULT_OSV_API_URL: &str = "https://api.osv.dev";

/// Where sandbox commands run, selected with `AIRGAP_SANDBOX_BACKEND`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    /// GMI Cloud AgentBox microVMs (default).
    AgentBox,
    /// E2B cloud sandboxes, started from one configured template.
    E2b,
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
    pub const ALL: [Self; 6] = [
        Self::AgentBox,
        Self::E2b,
        Self::Docker,
        Self::Podman,
        Self::Apple,
        Self::Ssh,
    ];

    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "agentbox" | "gmi" => Ok(Self::AgentBox),
            "e2b" => Ok(Self::E2b),
            "docker" => Ok(Self::Docker),
            "podman" => Ok(Self::Podman),
            "apple" => Ok(Self::Apple),
            "ssh" => Ok(Self::Ssh),
            _ => anyhow::bail!(
                "AIRGAP_SANDBOX_BACKEND must be agentbox, e2b, docker, podman, apple or ssh"
            ),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::AgentBox => "agentbox",
            Self::E2b => "e2b",
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::Apple => "apple",
            Self::Ssh => "ssh",
        }
    }

    /// Backends that need no API key, so a sandbox is always available to the hook.
    pub fn keyless(self) -> bool {
        !matches!(self, Self::AgentBox | Self::E2b)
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
    /// OCI runtime passed to Docker or Podman, e.g. `runsc` (gVisor) or `kata-runtime`.
    pub docker_runtime: Option<String>,
    /// `host` or `user@host` for the ssh backend.
    pub ssh_host: Option<String>,
    pub ssh_port: Option<u16>,
    /// Path to the private key file; the key itself is never read by airgap.
    pub ssh_key: Option<String>,
    pub ssh_mode: crate::backend::ssh::SshMode,
    pub osv_api_url: String,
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
                            | "AIRGAP_DOCKER_RUNTIME"
                            | "AIRGAP_SSH_HOST"
                            | "AIRGAP_SSH_PORT"
                            | "AIRGAP_SSH_KEY"
                            | "AIRGAP_SSH_MODE"
                            | "AIRGAP_OSV_API_URL"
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
        let env_has = |name: &str| environment.get(name).is_some_and(|v| !v.trim().is_empty());
        if env_has("GMI_API_KEY") {
            file_values.remove("GMI_AGENTBOX_API_KEY");
            file_values.remove("GMI_MAAS_API_KEY");
        }
        if env_has("GH_TOKEN") {
            file_values.remove("GITHUB_TOKEN");
        }
        let mut values = file_values;
        values.extend(environment);
        Self::from_values(values)
    }

    pub fn from_values(values: BTreeMap<String, String>) -> Result<Self> {
        let get = |name: &str| values.get(name).filter(|v| !v.trim().is_empty()).cloned();
        let config = Self {
            backend: Backend::parse(&get("AIRGAP_SANDBOX_BACKEND").unwrap_or_default())?,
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
        };
        for base in [
            &config.agentbox_base_url,
            &config.maas_base_url,
            &config.e2b_api_url,
            &config.e2b_sandbox_url,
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
