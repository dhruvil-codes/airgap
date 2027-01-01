//! Sandbox providers other than GMI AgentBox. `AgentBox` keeps the job orchestration
//! (slots, kept sandboxes, cancellation, cleanup) and calls these for the provider steps.
//!
//! Each provider is one module plus one arm in every dispatch function below. GMI
//! AgentBox steps need the orchestrator's template cache, so they stay in
//! `gmi::agentbox` and the async functions here reject `Backend::AgentBox`.

pub mod apple;
pub mod blaxel;
pub mod daytona;
pub mod docker;
pub mod e2b;
pub mod instabox;
pub mod runloop;
pub mod ssh;
pub mod vercel;

use std::{sync::Arc, time::Duration};

use anyhow::{bail, ensure, Result};
use reqwest::Client;

use crate::{
    config::{Backend, Config},
    neon::Database,
    network::NetworkPolicy,
};

/// Per-stream output kept from a command; the rest is drained and dropped.
pub const MAX_STREAM_BYTES: usize = 1024 * 1024;

/// Limit for one connection check. A first connection can take several seconds on a slow network.
pub(crate) const CHECK_TIMEOUT: Duration = Duration::from_secs(10);

const AGENTBOX_IN_ORCHESTRATOR: &str = "GMI AgentBox sandbox steps run in gmi::agentbox";

pub(crate) const NO_BACKEND: &str = "no sandbox backend is selected, and airgap does not guess when no provider key, or more than one, is set. Run `npx -y airgap-mcp setup --provider <name>` in your own terminal, where <name> is docker, podman or apple (this computer), ssh (your own server), or agentbox, e2b, daytona, runloop, blaxel, vercel or instabox (cloud, with your API key). Or set AIRGAP_SANDBOX_BACKEND and that provider's key in this MCP server's env";

/// A provider sandbox. Do not derive Debug: `token` is a credential.
#[derive(Clone)]
pub struct SandboxHandle {
    pub id: String,
    pub token: Option<String>,
    /// Optional per-sandbox runtime or toolbox proxy URL returned at creation or readiness.
    pub endpoint: Option<String>,
    /// Temporary database deleted together with this sandbox.
    pub database: Option<Arc<Database>>,
}

impl SandboxHandle {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            token: None,
            endpoint: None,
            database: None,
        }
    }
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

/// Fails when the configured backend cannot enforce `network`, so no sandbox starts with
/// more egress than the caller asked for.
pub fn check_network(config: &Config, network: &NetworkPolicy) -> Result<()> {
    ensure!(config.backend != Backend::Unset, NO_BACKEND);
    if config.backend == Backend::Ssh
        && config.ssh_mode == ssh::SshMode::Direct
        && !network.is_open()
    {
        bail!(
            "AIRGAP_SSH_MODE=direct cannot enforce a network policy, so network {} was refused (backend ssh). Backends that enforce each mode: \"open\" all backends; \"none\" e2b, daytona, runloop, blaxel, vercel, instabox, docker, podman, ssh (docker mode); allowlist e2b, daytona, runloop, blaxel, vercel, instabox. Use AIRGAP_SSH_MODE=docker or omit network.",
            network.describe()
        );
    }
    network.ensure_enforceable(config.backend)
}

/// Fails when the configured backend cannot lock down egress (`network: "none"`) on an
/// already-running sandbox between Phase 1 (install/setup) and Phase 2 (run/test).
pub fn check_two_phase_network(config: &Config) -> Result<()> {
    let supported = match config.backend {
        Backend::E2b
        | Backend::Daytona
        | Backend::Vercel
        | Backend::InstaBox
        | Backend::Docker
        | Backend::Podman => true,
        Backend::Ssh => config.ssh_mode == ssh::SshMode::Docker,
        Backend::Unset => bail!(NO_BACKEND),
        Backend::AgentBox | Backend::Runloop | Backend::Blaxel | Backend::Apple => false,
    };
    if supported {
        return Ok(());
    }
    bail!(
        "two-phase network lockdown is not supported by backend {} (or AIRGAP_SSH_MODE=direct). Backends that can block outbound internet on a running sandbox after setup: e2b, daytona, vercel, instabox, docker, podman (netavark) and ssh (docker mode). Switch AIRGAP_SANDBOX_BACKEND to one of them, or disable network locking.",
        config.backend.name()
    )
}

/// Blocks all outbound internet (`network: "none"`) on a running sandbox before Phase 2 runs.
pub async fn lock_network(client: &Client, config: &Config, sandbox: &SandboxHandle) -> Result<()> {
    check_two_phase_network(config)?;
    match config.backend {
        Backend::E2b => e2b::lock_network(client, config, sandbox).await,
        Backend::Daytona => daytona::lock_network(client, config, sandbox).await,
        Backend::Vercel => vercel::lock_network(client, config, sandbox).await,
        Backend::InstaBox => instabox::lock_network(client, config, sandbox).await,
        Backend::Docker | Backend::Podman => engine(config)?.disconnect_network(sandbox).await,
        Backend::Ssh => ssh::engine(config)?.disconnect_network(sandbox).await,
        _ => bail!(
            "two-phase network lockdown is not supported by backend {}",
            config.backend.name()
        ),
    }
}

fn engine(config: &Config) -> Result<docker::Engine> {
    let runtime = config.docker_runtime.clone();
    match config.backend {
        Backend::Docker => Ok(docker::Engine::docker(runtime)),
        Backend::Podman => Ok(docker::Engine::podman(runtime)),
        backend => bail!("{} is not a container engine backend", backend.name()),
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
        Backend::Unset => bail!(NO_BACKEND),
        Backend::AgentBox => bail!(AGENTBOX_IN_ORCHESTRATOR),
        Backend::E2b => e2b::create(client, config, lifetime_secs, network).await,
        Backend::Daytona => daytona::create(client, config, lifetime_secs, network).await,
        Backend::Runloop => runloop::create(client, config, lifetime_secs, network).await,
        Backend::Blaxel => blaxel::create(client, config, lifetime_secs, network).await,
        Backend::Vercel => vercel::create(client, config, lifetime_secs, network).await,
        Backend::InstaBox => instabox::create(client, config, lifetime_secs, network).await,
        Backend::Docker | Backend::Podman => {
            engine(config)?.launch(image, lifetime_secs, network).await
        }
        Backend::Apple => apple::launch(image, lifetime_secs, network).await,
        Backend::Ssh => ssh::launch(config, image, lifetime_secs, network).await,
    }
}

/// Waits until a launched sandbox accepts uploads and commands.
pub async fn wait_ready(
    client: &Client,
    config: &Config,
    sandbox: &mut SandboxHandle,
) -> Result<()> {
    match config.backend {
        Backend::Unset => bail!(NO_BACKEND),
        Backend::AgentBox => bail!(AGENTBOX_IN_ORCHESTRATOR),
        Backend::Daytona => daytona::wait_ready(client, config, sandbox).await,
        Backend::Runloop => runloop::wait_ready(client, config, sandbox).await,
        Backend::Blaxel => blaxel::wait_ready(client, config, sandbox).await,
        Backend::Vercel => vercel::wait_ready(client, config, sandbox).await,
        Backend::InstaBox => instabox::wait_ready(client, config, sandbox).await,
        // These return only once the sandbox runs.
        Backend::E2b | Backend::Docker | Backend::Podman | Backend::Apple | Backend::Ssh => Ok(()),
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
        Backend::Unset => bail!(NO_BACKEND),
        Backend::AgentBox => bail!(AGENTBOX_IN_ORCHESTRATOR),
        Backend::E2b => {
            e2b::upload(client, config, sandbox, remote_path, file_name, mime, bytes).await
        }
        Backend::Daytona => {
            daytona::upload(client, config, sandbox, remote_path, file_name, mime, bytes).await
        }
        Backend::Runloop => {
            runloop::upload(client, config, sandbox, remote_path, file_name, mime, bytes).await
        }
        Backend::Blaxel => {
            blaxel::upload(client, config, sandbox, remote_path, file_name, mime, bytes).await
        }
        Backend::Vercel => {
            vercel::upload(client, config, sandbox, remote_path, file_name, mime, bytes).await
        }
        Backend::InstaBox => {
            instabox::upload(client, config, sandbox, remote_path, file_name, mime, bytes).await
        }
        Backend::Docker | Backend::Podman => {
            engine(config)?.upload(sandbox, remote_path, bytes).await
        }
        Backend::Apple => apple::upload(sandbox, remote_path, bytes).await,
        Backend::Ssh => ssh::upload(config, sandbox, remote_path, bytes).await,
    }
}

/// `upload` followed by `execute`. Docker-compatible engines do both in one CLI call.
#[allow(clippy::too_many_arguments)]
pub async fn upload_and_execute(
    client: &Client,
    config: &Config,
    sandbox: &SandboxHandle,
    remote_path: &str,
    file_name: &str,
    mime: &str,
    bytes: Vec<u8>,
    command: String,
    seconds: u64,
) -> Result<RawOutput> {
    let engine = match config.backend {
        Backend::Docker | Backend::Podman => Some(engine(config)?),
        Backend::Ssh if config.ssh_mode == ssh::SshMode::Docker => Some(ssh::engine(config)?),
        _ => None,
    };
    if let Some(engine) = engine {
        return engine
            .upload_and_execute(sandbox, remote_path, bytes, command, seconds)
            .await;
    }
    upload(client, config, sandbox, remote_path, file_name, mime, bytes).await?;
    execute(client, config, sandbox, command, seconds).await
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
        Backend::Unset => bail!(NO_BACKEND),
        Backend::AgentBox => bail!(AGENTBOX_IN_ORCHESTRATOR),
        Backend::E2b => e2b::execute(client, config, sandbox, command, seconds).await,
        Backend::Daytona => daytona::execute(client, config, sandbox, command, seconds).await,
        Backend::Runloop => runloop::execute(client, config, sandbox, command, seconds).await,
        Backend::Blaxel => blaxel::execute(client, config, sandbox, command, seconds).await,
        Backend::Vercel => vercel::execute(client, config, sandbox, command, seconds).await,
        Backend::InstaBox => instabox::execute(client, config, sandbox, command, seconds).await,
        Backend::Docker | Backend::Podman => {
            engine(config)?.execute(sandbox, command, seconds).await
        }
        Backend::Apple => apple::execute(sandbox, command, seconds).await,
        Backend::Ssh => ssh::execute(config, sandbox, command, seconds).await,
    }
}

pub async fn delete(client: &Client, config: &Config, sandbox: &SandboxHandle) -> Result<()> {
    match config.backend {
        Backend::Unset => bail!(NO_BACKEND),
        Backend::AgentBox => bail!(AGENTBOX_IN_ORCHESTRATOR),
        Backend::E2b => e2b::delete(client, config, sandbox).await,
        Backend::Daytona => daytona::delete(client, config, sandbox).await,
        Backend::Runloop => runloop::delete(client, config, sandbox).await,
        Backend::Blaxel => blaxel::delete(client, config, sandbox).await,
        Backend::Vercel => vercel::delete(client, config, sandbox).await,
        Backend::InstaBox => instabox::delete(client, config, sandbox).await,
        Backend::Docker | Backend::Podman => engine(config)?.delete(sandbox).await,
        Backend::Apple => apple::delete(sandbox).await,
        Backend::Ssh => ssh::delete(config, sandbox).await,
    }
}

/// True when the provider answers with the configured credentials. AgentBox eligibility
/// is checked by `doctor` itself.
pub async fn reachable(client: &Client, config: &Config) -> bool {
    match config.backend {
        Backend::Unset | Backend::AgentBox => false,
        Backend::E2b => e2b::reachable(client, config).await,
        Backend::Daytona => daytona::reachable(client, config).await,
        Backend::Runloop => runloop::reachable(client, config).await,
        Backend::Blaxel => blaxel::reachable(client, config).await,
        Backend::Vercel => vercel::reachable(client, config).await,
        Backend::InstaBox => instabox::reachable(client, config).await,
        Backend::Docker | Backend::Podman => match engine(config) {
            Ok(engine) => engine.reachable().await,
            Err(_) => false,
        },
        Backend::Apple => apple::reachable().await,
        Backend::Ssh => ssh::reachable(config).await,
    }
}

/// Fails with setup guidance when the selected backend is missing what it needs.
pub fn compute_ready(config: &Config) -> Result<()> {
    match config.backend {
        Backend::Unset => bail!(NO_BACKEND),
        Backend::AgentBox => ensure!(
            config.agentbox_key.is_some(),
            "set GMI_AGENTBOX_API_KEY (compute scope) or GMI_API_KEY"
        ),
        Backend::E2b => ensure!(
            config.e2b_key.is_some(),
            "set E2B_API_KEY for AIRGAP_SANDBOX_BACKEND=e2b"
        ),
        Backend::Daytona => ensure!(
            config.daytona_key.is_some(),
            "set DAYTONA_API_KEY for AIRGAP_SANDBOX_BACKEND=daytona"
        ),
        Backend::Runloop => ensure!(
            config.runloop_key.is_some(),
            "set RUNLOOP_API_KEY for AIRGAP_SANDBOX_BACKEND=runloop"
        ),
        Backend::Blaxel => ensure!(
            config.blaxel_key.is_some(),
            "set BL_API_KEY (or BLAXEL_API_KEY) for AIRGAP_SANDBOX_BACKEND=blaxel"
        ),
        Backend::Vercel => vercel::ready(config)?,
        Backend::InstaBox => ensure!(
            config.instabox_key.is_some(),
            "set INSTABOX_API_KEY for AIRGAP_SANDBOX_BACKEND=instabox"
        ),
        Backend::Docker | Backend::Podman => {}
        Backend::Apple => apple::ready()?,
        Backend::Ssh => {
            ssh::ssh_args(config)?;
        }
    }
    Ok(())
}

fn local_boundary(config: &Config) -> String {
    docker::runtime_boundary(config.docker_runtime.as_deref(), "this machine's")
}

fn ssh_host(config: &Config) -> &str {
    config.ssh_host.as_deref().unwrap_or("the SSH host")
}

fn remote_boundary(config: &Config) -> String {
    docker::runtime_boundary(config.docker_runtime.as_deref(), "that host's")
}

/// Human description of where a command runs, for CLI progress lines.
pub fn describe(config: &Config, image: &str) -> String {
    match config.backend {
        Backend::Unset => "no sandbox (no backend is selected)".into(),
        Backend::AgentBox => format!("a fresh {} microVM ({image})", config.instance_type),
        Backend::E2b => format!("a fresh E2B sandbox (template {})", config.e2b_template),
        Backend::Daytona => match &config.daytona_snapshot {
            Some(snapshot) => format!("a fresh Daytona sandbox (snapshot {snapshot})"),
            None => "a fresh Daytona sandbox".into(),
        },
        Backend::Runloop => match &config.runloop_blueprint {
            Some(blueprint) => format!("a fresh Runloop devbox (blueprint {blueprint})"),
            None => "a fresh Runloop devbox".into(),
        },
        Backend::Blaxel => format!("a fresh Blaxel sandbox (image {})", config.blaxel_image),
        Backend::Vercel => match &config.vercel_image {
            Some(image) => format!("a fresh Vercel sandbox (image {image})"),
            None => "a fresh Vercel sandbox".into(),
        },
        Backend::InstaBox => {
            format!(
                "a fresh InstaBox microVM (template {})",
                config.instabox_template
            )
        }
        Backend::Docker => format!(
            "a local Docker container ({image}); it {}",
            local_boundary(config)
        ),
        Backend::Podman => format!(
            "a local Podman container ({image}); it {}",
            local_boundary(config)
        ),
        Backend::Apple => format!("a fresh Apple container ({image}) in its own lightweight VM"),
        Backend::Ssh => match config.ssh_mode {
            ssh::SshMode::Docker => format!(
                "a Docker container ({image}) on {} over SSH; it {}",
                ssh_host(config),
                remote_boundary(config)
            ),
            ssh::SshMode::Direct => format!(
                "a temporary directory on {} over SSH; WARNING: this is NOT isolation",
                ssh_host(config)
            ),
        },
    }
}

/// Note attached to every result, set when the backend changes what the request asked
/// for or gives a weaker boundary than a microVM.
pub fn note(config: &Config) -> Option<String> {
    match config.backend {
        Backend::Unset | Backend::AgentBox => None,
        Backend::E2b => Some(format!(
            "ran in an E2B sandbox from template {}; the image setting applies only to the agentbox and container backends",
            config.e2b_template
        )),
        Backend::Daytona => Some(match &config.daytona_snapshot {
            Some(snapshot) => format!(
                "ran in a Daytona sandbox from snapshot {snapshot}; the image setting applies only to the agentbox and container backends"
            ),
            None => "ran in a Daytona sandbox using the default snapshot; set AIRGAP_DAYTONA_SNAPSHOT to choose one".into(),
        }),
        Backend::Runloop => Some(match &config.runloop_blueprint {
            Some(blueprint) => format!(
                "ran in a Runloop devbox from blueprint {blueprint}; the image setting applies only to the agentbox and container backends"
            ),
            None => "ran in a Runloop devbox using the default blueprint; set AIRGAP_RUNLOOP_BLUEPRINT to choose one".into(),
        }),
        Backend::Blaxel => Some(format!(
            "ran in a Blaxel sandbox from image {}; set AIRGAP_BLAXEL_IMAGE to choose another Blaxel template",
            config.blaxel_image
        )),
        Backend::Vercel => Some(match &config.vercel_image {
            Some(image) => format!(
                "ran in a Vercel sandbox from image {image}; the image setting applies only to the agentbox and container backends"
            ),
            None => "ran in a Vercel sandbox using the default universal image; set AIRGAP_VERCEL_IMAGE to choose another VCR image".into(),
        }),
        Backend::InstaBox => Some(format!(
            "ran in an InstaBox microVM from template {}; the image setting applies only to the agentbox and container backends",
            config.instabox_template
        )),
        Backend::Docker => Some(format!(
            "ran in a local Docker container, which {}",
            local_boundary(config)
        )),
        Backend::Podman => Some(format!(
            "ran in a local Podman container, which {}",
            local_boundary(config)
        )),
        Backend::Apple => Some(
            "ran in an Apple container, which runs in its own lightweight VM on this Mac".into(),
        ),
        Backend::Ssh => Some(match config.ssh_mode {
            ssh::SshMode::Docker => format!(
                "ran in a Docker container on {} over SSH, which {}",
                ssh_host(config),
                remote_boundary(config)
            ),
            ssh::SshMode::Direct => format!(
                "ran directly on {} as the SSH user in a temporary directory; this is NOT isolation, and the image setting is ignored",
                ssh_host(config)
            ),
        }),
    }
}

/// `airgap doctor` label, success detail and remedy for the compute check.
pub fn doctor_labels(config: &Config) -> (&'static str, String, &'static str) {
    match config.backend {
        Backend::Unset => ("Sandbox backend", String::new(), NO_BACKEND),
        Backend::AgentBox => (
            "AgentBox compute",
            "compute eligibility confirmed".into(),
            "check GMI_AGENTBOX_API_KEY and that AgentBox is enabled for this account",
        ),
        Backend::E2b => (
            "E2B sandboxes",
            "E2B API accepted the key".into(),
            "check E2B_API_KEY and network access to the E2B API",
        ),
        Backend::Daytona => (
            "Daytona sandboxes",
            "Daytona API accepted the key".into(),
            "check DAYTONA_API_KEY and network access to the Daytona API",
        ),
        Backend::Runloop => (
            "Runloop devboxes",
            "Runloop API accepted the key".into(),
            "check RUNLOOP_API_KEY and network access to the Runloop API",
        ),
        Backend::Blaxel => (
            "Blaxel sandboxes",
            "Blaxel API accepted the key".into(),
            "check BL_API_KEY (and BL_WORKSPACE if needed) and network access to the Blaxel API",
        ),
        Backend::Vercel => (
            "Vercel sandboxes",
            "Vercel Sandbox API accepted the credentials".into(),
            "check VERCEL_TOKEN (with VERCEL_TEAM_ID and VERCEL_PROJECT_ID) or VERCEL_OIDC_TOKEN and network access to the Vercel API",
        ),
        Backend::InstaBox => (
            "InstaBox boxes",
            "InstaBox API accepted the key".into(),
            "check INSTABOX_API_KEY (machines:write and machines:delete scopes) and network access to the InstaBox API",
        ),
        Backend::Docker => (
            "Docker daemon",
            format!("running; each container {}", local_boundary(config)),
            "start Docker and make sure `docker` is on PATH",
        ),
        Backend::Podman => (
            "Podman",
            format!("running; each container {}", local_boundary(config)),
            "install Podman, start `podman machine` on macOS or Windows, and make sure `podman` is on PATH",
        ),
        Backend::Apple => (
            "Apple container",
            "services running; each container is its own lightweight VM".into(),
            "on macOS, install Apple's container CLI and run `container system start`",
        ),
        Backend::Ssh => match config.ssh_mode {
            ssh::SshMode::Docker => (
                "SSH Docker host",
                format!(
                    "{} answered and Docker runs there; each container {}",
                    ssh_host(config),
                    remote_boundary(config)
                ),
                "check AIRGAP_SSH_HOST and AIRGAP_SSH_KEY, and that the SSH user can run docker on the host",
            ),
            ssh::SshMode::Direct => (
                "SSH host (direct)",
                format!(
                    "{} answered; direct mode is NOT isolation",
                    ssh_host(config)
                ),
                "check AIRGAP_SSH_HOST and AIRGAP_SSH_KEY",
            ),
        },
    }
}

/// `airgap serve` runs untrusted tenants' commands, so it refuses backends that execute
/// on the server's own machine without a VM boundary.
pub fn check_serve(config: &Config) -> Result<()> {
    match config.backend {
        // Callers can still bring their own provider key.
        Backend::Unset => Ok(()),
        // Apple containers each get their own VM and kernel.
        Backend::AgentBox
        | Backend::E2b
        | Backend::Daytona
        | Backend::Runloop
        | Backend::Blaxel
        | Backend::Vercel
        | Backend::InstaBox
        | Backend::Apple => Ok(()),
        // A configured OCI runtime is not verified here, so even gVisor or Kata is refused.
        Backend::Docker | Backend::Podman => bail!(
            "AIRGAP_SANDBOX_BACKEND={} runs commands on this machine and is not available under airgap serve; use a cloud backend",
            config.backend.name()
        ),
        Backend::Ssh => match config.ssh_mode {
            ssh::SshMode::Docker => Ok(()),
            ssh::SshMode::Direct => bail!(
                "AIRGAP_SSH_MODE=direct is not isolation and is not available under airgap serve; use AIRGAP_SSH_MODE=docker"
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::NetworkAllowlist;
    use crate::network::NetworkMode;

    fn config_with(pairs: &[(&str, &str)]) -> Config {
        Config::from_values(
            pairs
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
        )
        .unwrap()
    }

    fn config(backend: &str) -> Config {
        config_with(&[("AIRGAP_SANDBOX_BACKEND", backend)])
    }

    #[test]
    fn network_policy_support_matches_each_backend() {
        let none = NetworkPolicy::Mode(NetworkMode::None);
        let allow = NetworkPolicy::Allow(NetworkAllowlist {
            allow: vec!["registry.npmjs.org".into()],
        });
        for backend in Backend::ALL {
            assert!(check_network(&config(backend.name()), &NetworkPolicy::default()).is_ok());
        }
        assert!(check_network(&config("agentbox"), &none).is_err());
        assert!(check_network(&config("agentbox"), &allow).is_err());
        for local in ["docker", "podman"] {
            assert!(check_network(&config(local), &none).is_ok());
            assert!(check_network(&config(local), &allow).is_err());
        }
        for cloud in ["e2b", "instabox"] {
            assert!(check_network(&config(cloud), &none).is_ok());
            assert!(check_network(&config(cloud), &allow).is_ok());
            assert!(check_two_phase_network(&config(cloud)).is_ok());
        }
        assert!(check_network(&config("apple"), &none).is_err());
        assert!(check_network(&config("apple"), &allow).is_err());
        let ssh_docker = config_with(&[
            ("AIRGAP_SANDBOX_BACKEND", "ssh"),
            ("AIRGAP_SSH_HOST", "build"),
        ]);
        assert!(check_network(&ssh_docker, &none).is_ok());
        assert!(check_network(&ssh_docker, &allow).is_err());
        let ssh_direct = config_with(&[
            ("AIRGAP_SANDBOX_BACKEND", "ssh"),
            ("AIRGAP_SSH_HOST", "build"),
            ("AIRGAP_SSH_MODE", "direct"),
        ]);
        assert!(check_network(&ssh_direct, &NetworkPolicy::default()).is_ok());
        assert!(check_network(&ssh_direct, &none).is_err());
    }

    #[tokio::test]
    async fn an_unset_backend_fails_with_the_choices() {
        let unset = config_with(&[("E2B_API_KEY", "k"), ("DAYTONA_API_KEY", "k")]);
        assert_eq!(unset.backend, Backend::Unset);
        let open = NetworkPolicy::default();
        let client = Client::new();
        for error in [
            compute_ready(&unset).unwrap_err(),
            check_network(&unset, &open).unwrap_err(),
            check_two_phase_network(&unset).unwrap_err(),
            launch(&client, &unset, "alpine", 60, &open)
                .await
                .err()
                .unwrap(),
        ] {
            assert_eq!(error.to_string(), NO_BACKEND);
        }
        for backend in Backend::ALL {
            assert!(NO_BACKEND.contains(backend.name()), "{}", backend.name());
        }
        assert!(!reachable(&client, &unset).await);
        assert!(check_serve(&unset).is_ok());
    }

    #[test]
    fn serve_refuses_local_kernel_backends() {
        assert!(check_serve(&config("agentbox")).is_ok());
        assert!(check_serve(&config("e2b")).is_ok());
        assert!(check_serve(&config("instabox")).is_ok());
        assert!(check_serve(&config("docker")).is_err());
        assert!(check_serve(&config("podman")).is_err());
        assert!(check_serve(&config("apple")).is_ok());
        assert!(check_serve(&config_with(&[
            ("AIRGAP_SANDBOX_BACKEND", "ssh"),
            ("AIRGAP_SSH_HOST", "build")
        ]))
        .is_ok());
        assert!(check_serve(&config_with(&[
            ("AIRGAP_SANDBOX_BACKEND", "ssh"),
            ("AIRGAP_SSH_HOST", "build"),
            ("AIRGAP_SSH_MODE", "direct")
        ]))
        .is_err());
        let kata = config_with(&[
            ("AIRGAP_SANDBOX_BACKEND", "docker"),
            ("AIRGAP_DOCKER_RUNTIME", "kata-runtime"),
        ]);
        assert!(check_serve(&kata).is_err());
    }

    #[test]
    fn notes_and_descriptions_name_the_boundary() {
        assert!(note(&config("agentbox")).is_none());
        assert_eq!(
            note(&config("docker")).unwrap(),
            "ran in a local Docker container, which shares this machine's kernel"
        );
        assert!(note(&config("podman"))
            .unwrap()
            .starts_with("ran in a local Podman container"));
        assert!(describe(&config("e2b"), "alpine").contains("template base"));
        assert!(describe(&config("instabox"), "alpine").contains("template agent-browser"));
        assert!(note(&config("instabox")).unwrap().contains("microVM"));
        assert!(note(&config("apple")).unwrap().contains("lightweight VM"));
        let direct = config_with(&[
            ("AIRGAP_SANDBOX_BACKEND", "ssh"),
            ("AIRGAP_SSH_HOST", "ci@build"),
            ("AIRGAP_SSH_MODE", "direct"),
        ]);
        assert!(note(&direct).unwrap().contains("NOT isolation"));
        assert!(describe(&direct, "alpine").contains("NOT isolation"));
        assert!(doctor_labels(&direct).1.contains("NOT isolation"));
        let remote = config_with(&[
            ("AIRGAP_SANDBOX_BACKEND", "ssh"),
            ("AIRGAP_SSH_HOST", "ci@build"),
        ]);
        assert_eq!(
            note(&remote).unwrap(),
            "ran in a Docker container on ci@build over SSH, which shares that host's kernel"
        );
        assert!(compute_ready(&remote).is_ok());
        let missing = compute_ready(&config("ssh")).unwrap_err().to_string();
        assert!(missing.contains("AIRGAP_SSH_HOST"), "{missing}");
        assert_eq!(
            compute_ready(&config("apple")).is_ok(),
            cfg!(target_os = "macos")
        );
        let gvisor = config_with(&[
            ("AIRGAP_SANDBOX_BACKEND", "podman"),
            ("AIRGAP_DOCKER_RUNTIME", "runsc"),
        ]);
        assert!(note(&gvisor).unwrap().contains("gVisor (runsc)"));
        assert!(describe(&gvisor, "alpine").contains("not a VM"));
        assert!(doctor_labels(&gvisor).1.contains("gVisor"));
    }

    #[test]
    fn container_engines_follow_the_backend_and_runtime() {
        let (program, args) = engine(&config_with(&[
            ("AIRGAP_SANDBOX_BACKEND", "podman"),
            ("AIRGAP_DOCKER_RUNTIME", "kata"),
        ]))
        .unwrap()
        .command_line(vec!["ps".into()]);
        assert_eq!((program, args), ("podman", vec!["ps".to_owned()]));
        assert!(engine(&config("e2b")).is_err());
        assert!(Config::from_values(
            [(
                "AIRGAP_DOCKER_RUNTIME".to_owned(),
                "--privileged".to_owned()
            )]
            .into()
        )
        .is_err());
    }

    #[tokio::test]
    async fn agentbox_steps_are_not_dispatched_here() {
        let config = config("agentbox");
        let client = Client::new();
        let mut sandbox = SandboxHandle::new("task");
        assert!(wait_ready(&client, &config, &mut sandbox).await.is_err());
        assert!(execute(&client, &config, &sandbox, "true".into(), 1)
            .await
            .is_err());
        assert!(delete(&client, &config, &sandbox).await.is_err());
    }
}
