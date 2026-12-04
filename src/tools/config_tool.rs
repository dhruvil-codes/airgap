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

#[derive(Serialize)]
pub struct ConfigureResult {
    pub status: &'static str,
    pub active_model: String,
    pub timeout_seconds: u64,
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
