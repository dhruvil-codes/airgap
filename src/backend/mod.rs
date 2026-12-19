//! Sandbox providers other than GMI AgentBox. `AgentBox` keeps the job orchestration
//! (slots, kept sandboxes, cancellation, cleanup) and calls these for the provider steps.
//!
//! Each provider is one module plus one arm in every dispatch function below. GMI
//! AgentBox steps need the orchestrator's template cache, so they stay in
//! `gmi::agentbox` and the async functions here reject `Backend::AgentBox`.

pub mod docker;
pub mod e2b;

use anyhow::{bail, ensure, Result};
use reqwest::Client;

use crate::{
    config::{Backend, Config},
    network::{NetworkMode, NetworkPolicy},
};

/// Per-stream output kept from a command; the rest is drained and dropped.
pub const MAX_STREAM_BYTES: usize = 1024 * 1024;

const AGENTBOX_IN_ORCHESTRATOR: &str = "GMI AgentBox sandbox steps run in gmi::agentbox";

/// A provider sandbox. Do not derive Debug: `token` is a credential.
#[derive(Clone)]
pub struct SandboxHandle {
    pub id: String,
    pub token: Option<String>,
}

/// A finished command before redaction and pass/fail evaluation.
#[derive(Default)]
pub struct RawOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

pub(crate) fn push_capped(buffer: &mut Vec<u8>, truncated: &mut bool, data: &[u8]) {
    let room = MAX_STREAM_BYTES.saturating_sub(buffer.len());
    if data.len() > room {
        *truncated = true;
    }
    buffer.extend_from_slice(&data[..data.len().min(room)]);
}

/// Fails when `backend` cannot enforce `network`, so no sandbox starts with more egress
/// than the caller asked for.
pub fn check_network(backend: Backend, network: &NetworkPolicy) -> Result<()> {
    match (backend, network) {
        (_, NetworkPolicy::Mode(NetworkMode::Open)) => Ok(()),
        (Backend::AgentBox, _) => bail!(
            "GMI AgentBox does not expose egress control; set AIRGAP_SANDBOX_BACKEND=e2b or docker, or omit network"
        ),
        (Backend::Docker, NetworkPolicy::Allow(_)) => bail!(
            "the Docker backend cannot enforce an egress allowlist; use network \"none\" or the E2B backend"
        ),
        (Backend::E2b | Backend::Docker, _) => Ok(()),
    }
}

/// Starts a sandbox that lives for at most `lifetime_secs`.
pub async fn launch(
    client: &Client,
    config: &Config,
    image: &str,
    lifetime_secs: u64,
    network: &NetworkPolicy,
) -> Result<SandboxHandle> {
    match config.backend {
        Backend::AgentBox => bail!(AGENTBOX_IN_ORCHESTRATOR),
        Backend::E2b => e2b::create(client, config, lifetime_secs, network).await,
        Backend::Docker => docker::launch(image, lifetime_secs, network).await,
    }
}

/// Waits until a launched sandbox accepts uploads and commands.
pub async fn wait_ready(config: &Config, _sandbox: &SandboxHandle) -> Result<()> {
    match config.backend {
        Backend::AgentBox => bail!(AGENTBOX_IN_ORCHESTRATOR),
        // E2B and Docker return only once the sandbox runs.
        Backend::E2b | Backend::Docker => Ok(()),
    }
}

pub async fn upload(
    client: &Client,
    config: &Config,
    sandbox: &SandboxHandle,
    remote_path: &str,
    file_name: &str,
    mime: &str,
    bytes: Vec<u8>,
) -> Result<()> {
    match config.backend {
        Backend::AgentBox => bail!(AGENTBOX_IN_ORCHESTRATOR),
        Backend::E2b => {
            e2b::upload(client, config, sandbox, remote_path, file_name, mime, bytes).await
        }
        Backend::Docker => docker::upload(sandbox, remote_path, bytes).await,
    }
}

/// Runs `command` with `sh -c`, killing it after `seconds`.
pub async fn execute(
    client: &Client,
    config: &Config,
    sandbox: &SandboxHandle,
    command: String,
    seconds: u64,
) -> Result<RawOutput> {
    match config.backend {
        Backend::AgentBox => bail!(AGENTBOX_IN_ORCHESTRATOR),
        Backend::E2b => e2b::execute(client, config, sandbox, command, seconds).await,
        Backend::Docker => docker::execute(sandbox, command, seconds).await,
    }
}

pub async fn delete(client: &Client, config: &Config, sandbox: &SandboxHandle) -> Result<()> {
    match config.backend {
        Backend::AgentBox => bail!(AGENTBOX_IN_ORCHESTRATOR),
        Backend::E2b => e2b::delete(client, config, sandbox).await,
        Backend::Docker => docker::delete(sandbox).await,
    }
}

/// True when the provider answers with the configured credentials. AgentBox eligibility
/// is checked by `doctor` itself.
pub async fn reachable(client: &Client, config: &Config) -> bool {
    match config.backend {
        Backend::AgentBox => false,
        Backend::E2b => e2b::reachable(client, config).await,
        Backend::Docker => docker::reachable().await,
    }
}

/// Fails with setup guidance when the selected backend is missing what it needs.
pub fn compute_ready(config: &Config) -> Result<()> {
    match config.backend {
        Backend::AgentBox => ensure!(
            config.agentbox_key.is_some(),
            "set GMI_AGENTBOX_API_KEY (compute scope) or GMI_API_KEY"
        ),
        Backend::E2b => ensure!(
            config.e2b_key.is_some(),
            "set E2B_API_KEY for AIRGAP_SANDBOX_BACKEND=e2b"
        ),
        Backend::Docker => {}
    }
    Ok(())
}

/// Human description of where a command runs, for CLI progress lines.
pub fn describe(config: &Config, image: &str) -> String {
    match config.backend {
        Backend::AgentBox => format!("a fresh {} microVM ({image})", config.instance_type),
        Backend::E2b => format!("a fresh E2B sandbox (template {})", config.e2b_template),
        Backend::Docker => {
            format!("a local Docker container ({image}); it shares this machine's kernel")
        }
    }
}

/// Note attached to every result, set when the backend changes what the request asked
/// for or gives a weaker boundary than a microVM.
pub fn note(config: &Config) -> Option<String> {
    match config.backend {
        Backend::AgentBox => None,
        Backend::E2b => Some(format!(
            "ran in an E2B sandbox from template {}; the image setting applies only to the agentbox and docker backends",
            config.e2b_template
        )),
        Backend::Docker => {
            Some("ran in a local Docker container, which shares this machine's kernel".into())
        }
    }
}

/// `airgap doctor` label, success detail and remedy for the compute check.
pub fn doctor_labels(backend: Backend) -> (&'static str, &'static str, &'static str) {
    match backend {
        Backend::AgentBox => (
            "AgentBox compute",
            "compute eligibility confirmed",
            "check GMI_AGENTBOX_API_KEY and that AgentBox is enabled for this account",
        ),
        Backend::E2b => (
            "E2B sandboxes",
            "E2B API accepted the key",
            "check E2B_API_KEY and network access to the E2B API",
        ),
        Backend::Docker => (
            "Docker daemon",
            "running; containers share this machine's kernel",
            "start Docker and make sure `docker` is on PATH",
        ),
    }
}

/// `airgap serve` runs untrusted tenants' commands, so it refuses backends that execute
/// on the server's own kernel.
pub fn check_serve(config: &Config) -> Result<()> {
    match config.backend {
        Backend::AgentBox | Backend::E2b => Ok(()),
        Backend::Docker => bail!(
            "AIRGAP_SANDBOX_BACKEND=docker runs commands on this machine's kernel and is not available under airgap serve; use agentbox or e2b"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::NetworkAllowlist;

    fn config(backend: &str) -> Config {
        Config::from_values([("AIRGAP_SANDBOX_BACKEND".to_owned(), backend.to_owned())].into())
            .unwrap()
    }

    #[test]
    fn network_policy_support_matches_each_backend() {
        let none = NetworkPolicy::Mode(NetworkMode::None);
        let allow = NetworkPolicy::Allow(NetworkAllowlist {
            allow: vec!["registry.npmjs.org".into()],
        });
        for backend in Backend::ALL {
            assert!(check_network(backend, &NetworkPolicy::default()).is_ok());
        }
        assert!(check_network(Backend::AgentBox, &none).is_err());
        assert!(check_network(Backend::AgentBox, &allow).is_err());
        assert!(check_network(Backend::Docker, &none).is_ok());
        assert!(check_network(Backend::Docker, &allow).is_err());
        assert!(check_network(Backend::E2b, &none).is_ok());
        assert!(check_network(Backend::E2b, &allow).is_ok());
    }

    #[test]
    fn serve_refuses_local_kernel_backends() {
        assert!(check_serve(&config("agentbox")).is_ok());
        assert!(check_serve(&config("e2b")).is_ok());
        assert!(check_serve(&config("docker")).is_err());
    }

    #[test]
    fn notes_and_descriptions_name_the_boundary() {
        assert!(note(&config("agentbox")).is_none());
        assert!(note(&config("docker"))
            .unwrap()
            .contains("shares this machine's kernel"));
        assert!(describe(&config("e2b"), "alpine").contains("template base"));
    }

    #[tokio::test]
    async fn agentbox_steps_are_not_dispatched_here() {
        let config = config("agentbox");
        let client = Client::new();
        let sandbox = SandboxHandle {
            id: "task".into(),
            token: None,
        };
        assert!(wait_ready(&config, &sandbox).await.is_err());
        assert!(execute(&client, &config, &sandbox, "true".into(), 1)
            .await
            .is_err());
        assert!(delete(&client, &config, &sandbox).await.is_err());
    }
}
