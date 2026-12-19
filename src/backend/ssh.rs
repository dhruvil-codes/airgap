//! Any Linux host reached with the system `ssh` binary. `docker` mode (the default) runs a
//! disposable container on the host with the same hardening as the local Docker backend.
//! `direct` mode runs commands as the SSH user in a temporary directory: that is NOT
//! isolation, only a way to keep untrusted code off this machine.

use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};

use super::{
    docker::{failure, spawn, strings, Engine},
    RawOutput, SandboxHandle,
};
use crate::{
    config::Config,
    gmi::agentbox::shell_quote,
    network::{NetworkMode, NetworkPolicy},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SshMode {
    Docker,
    Direct,
}

impl SshMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "docker" => Ok(Self::Docker),
            "direct" => Ok(Self::Direct),
            _ => bail!("AIRGAP_SSH_MODE must be docker or direct"),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Direct => "direct",
        }
    }
}

pub const DIRECT_WARNING: &str = "AIRGAP_SSH_MODE=direct is NOT isolation: commands run as the SSH user in a temporary directory on the remote host and can read or change anything that user can";

/// `host` or `user@host`; a leading dash would be parsed as an ssh option.
pub fn validate_host(host: &str) -> Result<()> {
    let (user, name) = host.split_once('@').unwrap_or(("", host));
    let simple = |part: &str| {
        part.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    };
    ensure!(
        host.len() <= 255
            && !host.starts_with('-')
            && !name.is_empty()
            && !name.starts_with('-')
            && simple(user)
            && simple(name)
            && (user.is_empty() == !host.contains('@')),
        "AIRGAP_SSH_HOST must be host or user@host using letters, digits, '.', '-' and '_'"
    );
    Ok(())
}

pub fn parse_port(value: &str) -> Result<u16> {
    value
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .context("AIRGAP_SSH_PORT must be a port number between 1 and 65535")
}

pub fn validate_key_path(path: &str) -> Result<()> {
    ensure!(
        !path.is_empty()
            && path.len() <= 4096
            && !path.starts_with('-')
            && !path.chars().any(char::is_control),
        "AIRGAP_SSH_KEY must be a path to a private key file"
    );
    Ok(())
}

fn host(config: &Config) -> Result<&str> {
    config
        .ssh_host
        .as_deref()
        .context("set AIRGAP_SSH_HOST=user@host for AIRGAP_SANDBOX_BACKEND=ssh")
}

/// `ssh` options and destination; the remote command line is appended by the caller.
/// Never carries secrets: the key is passed as a file path.
pub fn ssh_args(config: &Config) -> Result<Vec<String>> {
    let host = host(config)?;
    validate_host(host)?;
    let mut args = strings(&[
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "LogLevel=ERROR",
        // Untrusted code on the host must not reach this machine's agent or ports.
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "PermitLocalCommand=no",
    ]);
    if let Some(port) = config.ssh_port {
        args.extend(["-p".into(), port.to_string()]);
    }
    if let Some(key) = &config.ssh_key {
        validate_key_path(key)?;
        args.extend([
            "-i".into(),
            key.clone(),
            "-o".into(),
            "IdentitiesOnly=yes".into(),
        ]);
    }
    args.extend(["--".into(), host.into()]);
    Ok(args)
}

/// Docker on the SSH host, used in `docker` mode.
pub fn engine(config: &Config) -> Result<Engine> {
    Ok(Engine::docker_over_ssh(
        ssh_args(config)?,
        config.docker_runtime.clone(),
    ))
}

/// Runs `script` with `sh -c` on the host, whatever the SSH user's login shell is.
async fn remote_sh(config: &Config, script: &str, input: Option<Vec<u8>>) -> Result<RawOutput> {
    let mut args = ssh_args(config)?;
    args.push(format!("sh -c {}", shell_quote(script)));
    spawn("ssh", args, input)
        .await
        .context("cannot start ssh; install an OpenSSH client and make sure `ssh` is on PATH")
}

fn step(config: &Config, what: &str) -> String {
    format!(
        "ssh {what} on {}",
        config.ssh_host.as_deref().unwrap_or("?")
    )
}

/// Direct-mode work directories always look like `/tmp/airgap.XXXXXXXXXX`.
fn valid_workdir(dir: &str) -> bool {
    dir.strip_prefix("/tmp/airgap.").is_some_and(|rest| {
        (6..=32).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

/// Rewrites the sandbox paths airgap uses (`/workspace`, `/root`, `/tmp`) to live under
/// `dir`, so a direct-mode run neither needs root nor touches shared host paths.
pub fn relocate(dir: &str, text: &str) -> String {
    const ROOTS: [&str; 3] = ["/workspace", "/root", "/tmp"];
    let path_byte =
        |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b'~' | b'$');
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len() + dir.len());
    let mut index = 0;
    while index < text.len() {
        if bytes[index] == b'/' && (index == 0 || !path_byte(bytes[index - 1])) {
            let rest = &text[index..];
            let root = ROOTS.iter().find(|root| {
                rest.starts_with(**root)
                    && rest
                        .as_bytes()
                        .get(root.len())
                        .is_none_or(|b| *b == b'/' || !path_byte(*b))
            });
            if let Some(root) = root {
                out.push_str(dir);
                out.push_str(root);
                index += root.len();
                continue;
            }
        }
        let ch = text[index..].chars().next().unwrap_or_default();
        out.push(ch);
        index += ch.len_utf8().max(1);
    }
    out
}

fn launch_script(lifetime_secs: u64) -> String {
    format!(
        r#"set -e
d=$(mktemp -d /tmp/airgap.XXXXXXXXXX)
mkdir -p "$d/tmp" "$d/root" "$d/workspace"
(nohup sh -c 'sleep "$1"; rm -rf -- "$2"' airgap-reaper {lifetime_secs} "$d" </dev/null >/dev/null 2>&1 &)
echo "$d""#
    )
}

/// The remote `timeout` outlives the local deadline slightly; without a TTY the remote
/// command does not die when the ssh client is killed, so it is the backstop.
fn execute_script(dir: &str, command: &str, seconds: u64) -> String {
    let quoted = shell_quote(dir);
    format!(
        "cd {quoted} && HOME={quoted}/root TMPDIR={quoted}/tmp exec timeout -k 5 {} sh -c {}",
        seconds + 5,
        shell_quote(&relocate(dir, command))
    )
}

fn upload_script(dir: &str, remote_path: &str) -> String {
    let target = shell_quote(&relocate(dir, remote_path));
    format!("mkdir -p \"$(dirname {target})\" && cat > {target}")
}

pub async fn launch(
    config: &Config,
    image: &str,
    lifetime_secs: u64,
    network: &NetworkPolicy,
) -> Result<SandboxHandle> {
    if config.ssh_mode == SshMode::Docker {
        return engine(config)?.launch(image, lifetime_secs, network).await;
    }
    ensure!(
        matches!(network, NetworkPolicy::Mode(NetworkMode::Open)),
        "AIRGAP_SSH_MODE=direct cannot enforce a network policy; use AIRGAP_SSH_MODE=docker or omit network"
    );
    eprintln!("airgap: warning: {DIRECT_WARNING}");
    let output = remote_sh(config, &launch_script(lifetime_secs), None).await?;
    if output.exit_code != 0 {
        return Err(failure(&step(config, "mktemp"), &output));
    }
    let dir = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    ensure!(
        valid_workdir(&dir),
        "{} returned an unexpected directory",
        step(config, "mktemp")
    );
    Ok(SandboxHandle {
        id: dir,
        token: None,
    })
}

pub async fn upload(
    config: &Config,
    sandbox: &SandboxHandle,
    remote_path: &str,
    bytes: Vec<u8>,
) -> Result<()> {
    if config.ssh_mode == SshMode::Docker {
        return engine(config)?.upload(sandbox, remote_path, bytes).await;
    }
    ensure!(valid_workdir(&sandbox.id), "invalid direct-mode directory");
    let output = remote_sh(
        config,
        &upload_script(&sandbox.id, remote_path),
        Some(bytes),
    )
    .await?;
    if output.exit_code != 0 {
        return Err(failure(&step(config, "file upload"), &output));
    }
    Ok(())
}

pub async fn execute(
    config: &Config,
    sandbox: &SandboxHandle,
    command: String,
    seconds: u64,
) -> Result<RawOutput> {
    if config.ssh_mode == SshMode::Docker {
        return engine(config)?.execute(sandbox, command, seconds).await;
    }
    ensure!(valid_workdir(&sandbox.id), "invalid direct-mode directory");
    let script = execute_script(&sandbox.id, &command, seconds);
    let run = remote_sh(config, &script, None);
    match tokio::time::timeout(Duration::from_secs(seconds), run).await {
        Ok(result) => result,
        Err(_) => bail!("remote command exceeded {seconds} second deadline"),
    }
}

pub async fn delete(config: &Config, sandbox: &SandboxHandle) -> Result<()> {
    if config.ssh_mode == SshMode::Docker {
        return engine(config)?.delete(sandbox).await;
    }
    ensure!(valid_workdir(&sandbox.id), "invalid direct-mode directory");
    let script = format!("rm -rf -- {}", shell_quote(&sandbox.id));
    let output = remote_sh(config, &script, None).await?;
    if output.exit_code != 0 {
        return Err(failure(&step(config, "cleanup"), &output));
    }
    Ok(())
}

/// True when the host accepts the connection (and, in docker mode, Docker answers there).
pub async fn reachable(config: &Config) -> bool {
    if config.ssh_mode == SshMode::Docker {
        return match engine(config) {
            Ok(engine) => engine.reachable().await,
            Err(_) => false,
        };
    }
    matches!(
        tokio::time::timeout(Duration::from_secs(20), remote_sh(config, "true", None)).await,
        Ok(Ok(output)) if output.exit_code == 0
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(pairs: &[(&str, &str)]) -> Result<Config> {
        Config::from_values(
            std::iter::once(("AIRGAP_SANDBOX_BACKEND", "ssh"))
                .chain(pairs.iter().copied())
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
                .collect(),
        )
    }

    #[test]
    fn ssh_args_are_non_interactive_and_end_with_the_destination() {
        let config = config(&[
            ("AIRGAP_SSH_HOST", "ci@build-1.example.com"),
            ("AIRGAP_SSH_PORT", "2222"),
            ("AIRGAP_SSH_KEY", "/home/me/.ssh/airgap_ed25519"),
        ])
        .unwrap();
        let args = ssh_args(&config).unwrap();
        let joined = args.join(" ");
        for expected in [
            "-o BatchMode=yes",
            "-o StrictHostKeyChecking=accept-new",
            "-o ForwardAgent=no",
            "-o ClearAllForwardings=yes",
            "-p 2222",
            "-i /home/me/.ssh/airgap_ed25519 -o IdentitiesOnly=yes",
        ] {
            assert!(joined.contains(expected), "{expected}");
        }
        assert_eq!(&args[args.len() - 2..], ["--", "ci@build-1.example.com"]);
    }

    #[test]
    fn docker_mode_wraps_the_hardened_run_in_ssh() {
        let config = config(&[
            ("AIRGAP_SSH_HOST", "build"),
            ("AIRGAP_DOCKER_RUNTIME", "runsc"),
        ])
        .unwrap();
        assert_eq!(config.ssh_mode, SshMode::Docker);
        let engine = engine(&config).unwrap();
        let run = engine
            .run_args("alpine", 60, &NetworkPolicy::Mode(NetworkMode::None))
            .unwrap();
        let (program, args) = engine.command_line(run);
        assert_eq!(program, "ssh");
        let remote = args.last().unwrap();
        for expected in [
            "'docker' 'run' '-d' '--rm'",
            "'--cap-drop' 'ALL'",
            "'--runtime' 'runsc'",
            "'--network' 'none'",
            "'no-new-privileges'",
            "'--pids-limit' '1024'",
        ] {
            assert!(remote.contains(expected), "{expected}");
        }
    }

    #[test]
    fn settings_are_validated() {
        for host in [
            "-oProxyCommand=x",
            "a b",
            "user@",
            "@host",
            "a@b@c",
            "h;rm",
            "",
        ] {
            assert!(validate_host(host).is_err(), "{host}");
        }
        for host in ["build", "ci@10.0.0.5", "me@build-1.example.com"] {
            assert!(validate_host(host).is_ok(), "{host}");
        }
        assert!(config(&[("AIRGAP_SSH_HOST", "-oProxyCommand=sh")]).is_err());
        assert!(config(&[("AIRGAP_SSH_PORT", "0")]).is_err());
        assert!(config(&[("AIRGAP_SSH_PORT", "70000")]).is_err());
        assert!(config(&[("AIRGAP_SSH_KEY", "-i")]).is_err());
        assert!(config(&[("AIRGAP_SSH_MODE", "local")]).is_err());
        assert_eq!(
            config(&[("AIRGAP_SSH_MODE", "Direct")]).unwrap().ssh_mode,
            SshMode::Direct
        );
        let missing = ssh_args(&config(&[]).unwrap()).unwrap_err().to_string();
        assert!(missing.contains("AIRGAP_SSH_HOST"), "{missing}");
    }

    #[test]
    fn relocate_moves_sandbox_paths_under_the_work_directory() {
        let dir = "/tmp/airgap.AbC123xyz0";
        assert_eq!(
            relocate(
                dir,
                "tar -xzf /tmp/airgap-cmd.tar.gz -C /tmp && sh /tmp/airgap-cmd.sh"
            ),
            format!(
                "tar -xzf {dir}/tmp/airgap-cmd.tar.gz -C {dir}/tmp && sh {dir}/tmp/airgap-cmd.sh"
            )
        );
        assert_eq!(
            relocate(dir, "cd /workspace || exit 1\nexport TMPDIR=/root/tmp"),
            format!("cd {dir}/workspace || exit 1\nexport TMPDIR={dir}/root/tmp")
        );
        for untouched in [
            "/usr/tmp",
            "/tmpfs",
            "/rooted",
            "a/tmp/x",
            "$HOME/tmp",
            "~/workspace",
        ] {
            assert_eq!(relocate(dir, untouched), untouched);
        }
        assert_eq!(relocate(dir, "'/tmp'"), format!("'{dir}/tmp'"));
        assert_eq!(relocate(dir, "é /root"), format!("é {dir}/root"));
    }

    #[test]
    fn direct_mode_scripts_stay_inside_the_work_directory() {
        let dir = "/tmp/airgap.AbC123xyz0";
        assert!(valid_workdir(dir));
        for bad in [
            "/tmp",
            "/tmp/airgap.",
            "/tmp/airgap.a b",
            "/tmp/airgap.x/../..",
            "/",
        ] {
            assert!(!valid_workdir(bad), "{bad}");
        }
        let run = execute_script(dir, "cd /workspace && make", 30);
        assert!(
            run.starts_with("cd '/tmp/airgap.AbC123xyz0' && HOME='/tmp/airgap.AbC123xyz0'/root")
        );
        assert!(run
            .contains("exec timeout -k 5 35 sh -c 'cd /tmp/airgap.AbC123xyz0/workspace && make'"));
        assert_eq!(
            upload_script(dir, "/tmp/airgap-input.tar.gz"),
            "mkdir -p \"$(dirname '/tmp/airgap.AbC123xyz0/tmp/airgap-input.tar.gz')\" && cat > '/tmp/airgap.AbC123xyz0/tmp/airgap-input.tar.gz'"
        );
        let launch = launch_script(600);
        assert!(launch.contains("mktemp -d /tmp/airgap.XXXXXXXXXX"));
        assert!(launch.contains("airgap-reaper 600 \"$d\""));
    }

    #[tokio::test]
    async fn direct_mode_refuses_network_policies_and_foreign_paths() {
        let config =
            config(&[("AIRGAP_SSH_HOST", "build"), ("AIRGAP_SSH_MODE", "direct")]).unwrap();
        let error = launch(
            &config,
            "alpine",
            60,
            &NetworkPolicy::Mode(NetworkMode::None),
        )
        .await
        .err()
        .expect("direct mode must refuse network none")
        .to_string();
        assert!(error.contains("cannot enforce"), "{error}");
        let foreign = SandboxHandle {
            id: "/home/user".into(),
            token: None,
        };
        assert!(delete(&config, &foreign).await.is_err());
        assert!(execute(&config, &foreign, "true".into(), 1).await.is_err());
    }
}
