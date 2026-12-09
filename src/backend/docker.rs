//! Local Docker containers for trying airgap without a cloud account. Containers get no
//! host mounts and capped resources, but share the host kernel, so a kernel or Docker
//! escape reaches this machine. `airgap serve` refuses this backend.

use std::{process::Stdio, time::Duration};

use anyhow::{anyhow, bail, ensure, Context, Result};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Command,
};

use super::{push_capped, RawOutput, SandboxHandle};
use crate::{
    gmi::agentbox::shell_quote,
    network::{NetworkMode, NetworkPolicy},
};

/// Capabilities package managers need as root; every other one is dropped.
const CAPABILITIES: [&str; 7] = [
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "SETUID",
    "SETGID",
    "KILL",
];

/// `docker run` arguments for a disposable container that removes itself after `lifetime_secs`.
pub fn run_args(image: &str, lifetime_secs: u64, network: &NetworkPolicy) -> Result<Vec<String>> {
    // A leading dash would be parsed as a docker option.
    ensure!(!image.starts_with('-'), "invalid image reference");
    let mut args: Vec<String> = [
        "run",
        "-d",
        "--rm",
        "--label",
        "airgap=1",
        "--cap-drop",
        "ALL",
    ]
    .map(String::from)
    .into();
    match network {
        NetworkPolicy::Mode(NetworkMode::Open) => {}
        NetworkPolicy::Mode(NetworkMode::None) => {
            args.extend(["--network".into(), "none".into()]);
        }
        NetworkPolicy::Allow(_) => {
            bail!("the Docker backend cannot enforce an egress allowlist")
        }
    }
    for capability in CAPABILITIES {
        args.extend(["--cap-add".into(), capability.into()]);
    }
    args.extend(
        [
            "--security-opt",
            "no-new-privileges",
            "--cpus",
            "2",
            "--memory",
            "4g",
            "--pids-limit",
            "1024",
            "--entrypoint",
            "sleep",
        ]
        .map(String::from),
    );
    args.push(image.into());
    args.push(lifetime_secs.to_string());
    Ok(args)
}

async fn read_capped(mut reader: impl AsyncRead + Unpin) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buffer = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            return Ok((buffer, truncated));
        }
        push_capped(&mut buffer, &mut truncated, &chunk[..read]);
    }
}

async fn docker(args: Vec<String>, input: Option<Vec<u8>>) -> Result<RawOutput> {
    let mut child = Command::new("docker")
        .args(&args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("cannot start docker; install Docker and make sure `docker` is on PATH")?;
    let stdin = child.stdin.take();
    let write = async move {
        if let (Some(mut stdin), Some(bytes)) = (stdin, input) {
            stdin.write_all(&bytes).await?;
            stdin.shutdown().await?;
        }
        Ok::<_, std::io::Error>(())
    };
    let stdout = child.stdout.take().context("docker stdout unavailable")?;
    let stderr = child.stderr.take().context("docker stderr unavailable")?;
    // A write error means docker exited early; its status and stderr explain why.
    let (_, stdout, stderr) = tokio::join!(write, read_capped(stdout), read_capped(stderr));
    let status = child.wait().await.context("docker did not exit")?;
    let (stdout, stdout_truncated) = stdout.context("cannot read docker output")?;
    let (stderr, stderr_truncated) = stderr.context("cannot read docker output")?;
    Ok(RawOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
    })
}

fn failure(step: &str, output: &RawOutput) -> anyhow::Error {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let line: String = stderr
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("no error output")
        .chars()
        .take(300)
        .collect();
    anyhow!(
        "{step} failed: {}",
        crate::tools::secrets::redact(&line).sanitized_text
    )
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_owned()).collect()
}

pub async fn launch(
    image: &str,
    lifetime_secs: u64,
    network: &NetworkPolicy,
) -> Result<SandboxHandle> {
    let output = docker(run_args(image, lifetime_secs, network)?, None).await?;
    if output.exit_code != 0 {
        return Err(failure("docker run", &output));
    }
    let id = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    ensure!(
        !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "docker run returned an invalid container id"
    );
    Ok(SandboxHandle { id, token: None })
}

pub async fn upload(sandbox: &SandboxHandle, remote_path: &str, bytes: Vec<u8>) -> Result<()> {
    let write = format!("cat > {}", shell_quote(remote_path));
    let output = docker(
        strings(&["exec", "-i", &sandbox.id, "sh", "-c", &write]),
        Some(bytes),
    )
    .await?;
    if output.exit_code != 0 {
        return Err(failure("docker file upload", &output));
    }
    Ok(())
}

pub async fn execute(sandbox: &SandboxHandle, command: String, seconds: u64) -> Result<RawOutput> {
    let run = docker(strings(&["exec", &sandbox.id, "sh", "-c", &command]), None);
    match tokio::time::timeout(Duration::from_secs(seconds), run).await {
        Ok(result) => result,
        Err(_) => {
            // Kills every process except the container's init, so a kept container stays usable.
            let kill = docker(
                strings(&["exec", &sandbox.id, "sh", "-c", "kill -KILL -1"]),
                None,
            );
            let _ = tokio::time::timeout(Duration::from_secs(10), kill).await;
            bail!("remote command exceeded {seconds} second deadline")
        }
    }
}

pub async fn delete(sandbox: &SandboxHandle) -> Result<()> {
    let output = docker(strings(&["rm", "-f", &sandbox.id]), None).await?;
    if output.exit_code == 0
        || String::from_utf8_lossy(&output.stderr).contains("No such container")
    {
        return Ok(());
    }
    Err(failure("docker rm", &output))
}

/// True when the Docker daemon answers.
pub async fn reachable() -> bool {
    let version = docker(
        strings(&["version", "--format", "{{.Server.Version}}"]),
        None,
    );
    matches!(
        tokio::time::timeout(Duration::from_secs(5), version).await,
        Ok(Ok(output)) if output.exit_code == 0
    )
}
