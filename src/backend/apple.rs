//! Apple's `container` CLI on macOS. Every container runs in its own lightweight VM with a
//! separate Linux kernel, so a kernel escape stays inside that VM.

use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};

use super::{
    docker::{failure, spawn, strings},
    RawOutput, SandboxHandle,
};
use crate::{
    gmi::agentbox::shell_quote,
    network::{NetworkMode, NetworkPolicy},
};

const CLI: &str = "container";

fn ensure_macos() -> Result<()> {
    ensure!(
        cfg!(target_os = "macos"),
        "AIRGAP_SANDBOX_BACKEND=apple needs macOS with Apple's container CLI (https://github.com/apple/container)"
    );
    Ok(())
}

/// Fails early on other operating systems.
pub fn ready() -> Result<()> {
    ensure_macos()
}

fn valid_name(name: &str) -> bool {
    name.strip_prefix("airgap-").is_some_and(|rest| {
        !rest.is_empty() && rest.len() <= 64 && rest.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

/// `container run` arguments for a detached VM named `name` that removes itself after
/// `lifetime_secs`.
pub fn run_args(
    name: &str,
    image: &str,
    lifetime_secs: u64,
    network: &NetworkPolicy,
) -> Result<Vec<String>> {
    // A leading dash would be parsed as a CLI option.
    ensure!(!image.starts_with('-'), "invalid image reference");
    ensure!(valid_name(name), "invalid container name");
    ensure!(
        matches!(network, NetworkPolicy::Mode(NetworkMode::Open)),
        "the apple backend cannot enforce a network policy; use network \"open\" or the E2B backend"
    );
    let mut args = strings(&[
        "run",
        "--detach",
        "--rm",
        "--name",
        name,
        "--label",
        "airgap=1",
        "--cpus",
        "2",
        "--memory",
        "4G",
        "--entrypoint",
        "sleep",
    ]);
    args.push(image.into());
    args.push(lifetime_secs.to_string());
    Ok(args)
}

async fn cli(args: Vec<String>, input: Option<Vec<u8>>) -> Result<RawOutput> {
    ensure_macos()?;
    spawn(CLI, args, input).await.context(
        "cannot start `container`; install Apple's container CLI and run `container system start`",
    )
}

pub async fn launch(
    image: &str,
    lifetime_secs: u64,
    network: &NetworkPolicy,
) -> Result<SandboxHandle> {
    let name = format!("airgap-{}", uuid::Uuid::new_v4().simple());
    let output = cli(run_args(&name, image, lifetime_secs, network)?, None).await?;
    if output.exit_code != 0 {
        return Err(failure("container run", &output));
    }
    Ok(SandboxHandle {
        id: name,
        token: None,
    })
}

pub async fn upload(sandbox: &SandboxHandle, remote_path: &str, bytes: Vec<u8>) -> Result<()> {
    ensure!(valid_name(&sandbox.id), "invalid container name");
    let write = format!("cat > {}", shell_quote(remote_path));
    let output = cli(
        strings(&["exec", "--interactive", &sandbox.id, "sh", "-c", &write]),
        Some(bytes),
    )
    .await?;
    if output.exit_code != 0 {
        return Err(failure("container file upload", &output));
    }
    Ok(())
}

pub async fn execute(sandbox: &SandboxHandle, command: String, seconds: u64) -> Result<RawOutput> {
    ensure!(valid_name(&sandbox.id), "invalid container name");
    let run = cli(strings(&["exec", &sandbox.id, "sh", "-c", &command]), None);
    match tokio::time::timeout(Duration::from_secs(seconds), run).await {
        Ok(result) => result,
        Err(_) => {
            let kill = cli(
                strings(&["exec", &sandbox.id, "sh", "-c", "kill -KILL -1"]),
                None,
            );
            let _ = tokio::time::timeout(Duration::from_secs(10), kill).await;
            bail!("remote command exceeded {seconds} second deadline")
        }
    }
}

pub async fn delete(sandbox: &SandboxHandle) -> Result<()> {
    ensure!(valid_name(&sandbox.id), "invalid container name");
    let output = cli(strings(&["delete", "--force", &sandbox.id]), None).await?;
    let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
    if output.exit_code == 0 || stderr.contains("not found") {
        return Ok(());
    }
    Err(failure("container delete", &output))
}

/// True when the container system services answer.
pub async fn reachable() -> bool {
    matches!(
        tokio::time::timeout(
            Duration::from_secs(10),
            cli(strings(&["system", "status"]), None)
        )
        .await,
        Ok(Ok(output)) if output.exit_code == 0
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::NetworkAllowlist;

    #[test]
    fn run_args_start_a_detached_capped_vm_without_mounts() {
        let args = run_args(
            "airgap-0123abcd",
            "docker.io/library/python:3.12-bookworm",
            600,
            &NetworkPolicy::default(),
        )
        .unwrap();
        assert_eq!(
            args.join(" "),
            "run --detach --rm --name airgap-0123abcd --label airgap=1 --cpus 2 --memory 4G --entrypoint sleep docker.io/library/python:3.12-bookworm 600"
        );
        for flag in [
            "-v",
            "--volume",
            "--mount",
            "-e",
            "--env",
            "--ssh",
            "--publish",
        ] {
            assert!(!args.iter().any(|arg| arg == flag), "{flag}");
        }
    }

    #[test]
    fn run_args_reject_unsafe_input_and_unenforceable_networks() {
        let open = NetworkPolicy::default();
        assert!(run_args("airgap-1", "--privileged", 60, &open).is_err());
        assert!(run_args("other", "alpine", 60, &open).is_err());
        assert!(run_args("airgap-a;b", "alpine", 60, &open).is_err());
        assert!(run_args(
            "airgap-1",
            "alpine",
            60,
            &NetworkPolicy::Mode(NetworkMode::None)
        )
        .is_err());
        let allow = NetworkPolicy::Allow(NetworkAllowlist {
            allow: vec!["registry.npmjs.org".into()],
        });
        assert!(run_args("airgap-1", "alpine", 60, &allow).is_err());
    }

    #[test]
    fn other_operating_systems_get_a_clear_error() {
        if cfg!(target_os = "macos") {
            assert!(ready().is_ok());
        } else {
            let error = ready().unwrap_err().to_string();
            assert!(error.contains("needs macOS"), "{error}");
        }
    }

    #[tokio::test]
    async fn commands_refuse_handles_that_airgap_did_not_create() {
        let sandbox = SandboxHandle {
            id: "--all".into(),
            token: None,
        };
        assert!(delete(&sandbox).await.is_err());
        assert!(execute(&sandbox, "true".into(), 1).await.is_err());
    }
}
