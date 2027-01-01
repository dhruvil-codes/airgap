use rmcp::schemars;
use serde::{Deserialize, Serialize};

#[derive(Clone)]
pub struct RuntimeConfig {
    pub model: String,
    pub timeout_seconds: u64,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigureRequest {
    /// GMI model identifier used by airgap_scan_injection and airgap_audit_repo. Omit to keep the current one.
    pub model: Option<String>,
    /// Default execution timeout in seconds for later sandbox calls (1..=1800). Omit to keep the current one.
    #[schemars(range(min = 1, max = 1800))]
    pub timeout_seconds: Option<u64>,
}

#[derive(Serialize, schemars::JsonSchema)]
pub struct ConfigureResult {
    pub status: &'static str,
    pub active_model: String,
    pub timeout_seconds: u64,
}

/// Which credentials are set. Booleans only: values never leave the server.
#[derive(Serialize, schemars::JsonSchema)]
pub struct KeysPresent {
    pub agentbox: bool,
    pub maas: bool,
    pub e2b: bool,
    pub daytona: bool,
    pub runloop: bool,
    pub blaxel: bool,
    pub vercel: bool,
    pub instabox: bool,
    pub github: bool,
    pub neon: bool,
}

#[derive(Serialize, schemars::JsonSchema)]
pub struct ConfigCheck {
    pub version: &'static str,
    pub active_backend: &'static str,
    pub supported_backends: Vec<&'static str>,
    /// True when the active backend has the credentials it needs to start a sandbox.
    pub sandbox_ready: bool,
    /// What to do when `sandbox_ready` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<&'static str>,
    pub honeypot_active: bool,
    pub honeypot_tokens: usize,
    pub keys_present: KeysPresent,
    pub active_model: String,
    pub timeout_seconds: u64,
}

pub fn check(
    config: &crate::config::Config,
    honeytokens: &crate::honeypot::Honeytokens,
    state: &RuntimeConfig,
) -> ConfigCheck {
    let sandbox_ready = config.compute_ready().is_ok();
    ConfigCheck {
        version: env!("CARGO_PKG_VERSION"),
        active_backend: config.backend.name(),
        supported_backends: crate::config::Backend::ALL
            .iter()
            .map(|backend| backend.name())
            .collect(),
        sandbox_ready,
        next_step: (!sandbox_ready).then_some(if config.backend == crate::config::Backend::Unset {
            super::CHOOSE_PROVIDER
        } else {
            super::CONNECT_PROVIDER
        }),
        honeypot_active: !honeytokens.is_empty(),
        honeypot_tokens: honeytokens.len(),
        keys_present: KeysPresent {
            agentbox: config.agentbox_key.is_some(),
            maas: config.maas_key.is_some(),
            e2b: config.e2b_key.is_some(),
            daytona: config.daytona_key.is_some(),
            runloop: config.runloop_key.is_some(),
            blaxel: config.blaxel_key.is_some(),
            vercel: config.vercel_token.is_some(),
            instabox: config.instabox_key.is_some(),
            github: config.github_token.is_some(),
            neon: config.neon_key.is_some(),
        },
        active_model: state.model.clone(),
        timeout_seconds: state.timeout_seconds,
    }
}

pub fn configure(
    state: &mut RuntimeConfig,
    request: ConfigureRequest,
) -> anyhow::Result<ConfigureResult> {
    if let Some(model) = &request.model {
        crate::config::validate_model(model)?;
    }
    if let Some(seconds) = request.timeout_seconds {
        crate::config::validate_timeout(seconds)?;
    }
    if let Some(model) = request.model {
        state.model = model;
    }
    if let Some(seconds) = request.timeout_seconds {
        state.timeout_seconds = seconds;
    }
    Ok(ConfigureResult {
        status: "configured",
        active_model: state.model.clone(),
        timeout_seconds: state.timeout_seconds,
    })
}
