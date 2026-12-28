//! `airgap setup --local`: the keyless path. Sandbox commands run in local Docker containers
//! instead of a cloud microVM, so no account or API key is needed.

use std::{collections::BTreeMap, process::Command};

use anyhow::{bail, Result};

use crate::{backend, config::Config};

pub const CAVEAT: &str = "Local mode: sandbox commands run in Docker containers on this machine. They get no host mounts, dropped capabilities and capped CPU, memory and processes, but they share this machine's kernel, so a kernel or container-runtime escape reaches the host. For code you would not run locally, choose a cloud backend with AIRGAP_SANDBOX_BACKEND and its API key, then rerun airgap setup.";

/// The configuration `--local` writes: the Docker backend and no cloud credentials.
pub fn config() -> Result<Config> {
    Config::from_values(BTreeMap::from([(
        "AIRGAP_SANDBOX_BACKEND".to_owned(),
        "docker".to_owned(),
    )]))
}

/// Fails unless the Docker CLI reaches a running daemon, with advice for what was found.
pub fn require_runtime(docker_answers: bool, podman_installed: bool) -> Result<()> {
    use std::io::IsTerminal;

    use crate::report::{self, Table, RED, YELLOW};

    if docker_answers {
        return Ok(());
    }
    let (reason, fix) = if podman_installed {
        (
            "Podman is installed, but airgap's local backend drives the `docker` command and `docker version` did not reach a daemon.",
            "Install Podman's Docker-compatible CLI (the podman-docker package, or Docker compatibility in Podman Desktop), check that `docker version` answers",
        )
    } else {
        (
            "no container runtime answered: `docker version` did not reach a daemon.",
            "Install and start Docker Desktop or the Docker daemon",
        )
    };
    let retry = format!("{fix}, then rerun airgap setup --local.");
    if let Some(width) = report::width().filter(|_| std::io::stderr().is_terminal()) {
        let mut table = Table::new(width, ["Check", "Result", "Details"], [10, 7]);
        table.row(["Docker", "FAIL", reason], RED);
        table.row(["Setup", "SKIPPED", "No files were changed."], YELLOW);
        table.row(["Next step", "RETRY", &retry], crate::ACCENT);
        bail!("setup --local\n\n{}", table.finish());
    }
    bail!("setup --local: {reason} {retry} No files were changed.")
}

fn podman_installed() -> bool {
    Command::new("podman")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

pub fn ensure_runtime() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let docker = runtime.block_on(backend::docker::Engine::docker(None).reachable());
    require_runtime(docker, !docker && podman_installed())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Backend,
        setup::{merge_config, Options},
    };
    use serde_json::json;

    #[test]
    fn local_config_selects_docker_without_keys() {
        let config = config().unwrap();
        assert_eq!(config.backend, Backend::Docker);
        assert!(config.agentbox_key.is_none() && config.maas_key.is_none());
        assert!(config.e2b_key.is_none() && config.github_token.is_none());
        config.compute_ready().unwrap();
    }

    #[test]
    fn writes_the_docker_backend_and_keeps_existing_entries() {
        let existing = json!({"mcpServers": {"airgap": {"env": {"KEEP": "1"}}, "other": {}}});
        let merged =
            merge_config(existing, "mcpServers", &config().unwrap(), "airgap", true).unwrap();
        let env = &merged["mcpServers"]["airgap"]["env"];
        assert_eq!(env["AIRGAP_SANDBOX_BACKEND"], "docker");
        assert_eq!(env["KEEP"], "1");
        assert!(env.get("GMI_AGENTBOX_API_KEY").is_none());
        assert!(merged["mcpServers"].get("other").is_some());
    }

    #[test]
    fn fails_closed_without_a_runtime() {
        require_runtime(true, false).unwrap();
        let podman = require_runtime(false, true).unwrap_err().to_string();
        assert!(podman.contains("podman-docker") && podman.contains("No files were changed"));
        let none = require_runtime(false, false).unwrap_err().to_string();
        assert!(none.contains("docker version") && none.contains("No files were changed"));
    }

    #[test]
    fn parses_the_local_flag() {
        assert!(Options::parse(&["--local".into()]).unwrap().local);
        assert!(!Options::parse(&[]).unwrap().local);
        assert!(Options::parse(&["--local".into(), "--rules-only".into()]).is_err());
    }

    #[test]
    fn caveat_names_the_shared_kernel() {
        assert!(CAVEAT.contains("share this machine's kernel"));
    }
}
