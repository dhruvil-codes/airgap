//! Docker-compatible container engines: local Docker, local Podman, or Docker on a remote
//! host reached over `ssh`. Containers get no host mounts and capped resources, but share
//! the kernel of the machine that runs them unless an OCI runtime such as gVisor or Kata
//! is configured. `airgap serve` refuses the local engines.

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

/// Where container commands go. Holds no credentials.
#[derive(Clone)]
pub struct Engine {
    /// Name used in errors, including the SSH destination for a remote engine.
    label: String,
    /// The engine CLI: `docker` or `podman`.
    binary: &'static str,
    /// `ssh` arguments up to and including the destination, for a remote engine.
    ssh: Option<Vec<String>>,
    runtime: Option<String>,
}

impl Engine {
    pub fn docker(runtime: Option<String>) -> Self {
        Self {
            label: "docker".into(),
            binary: "docker",
            ssh: None,
            runtime,
        }
    }

    pub fn podman(runtime: Option<String>) -> Self {
        Self {
            label: "podman".into(),
            binary: "podman",
            ssh: None,
            runtime,
        }
    }

    /// Docker on the host that `ssh_args` (options and destination) connects to.
    pub fn docker_over_ssh(ssh_args: Vec<String>, runtime: Option<String>) -> Self {
        let destination = ssh_args.last().map_or("?", String::as_str);
        Self {
            label: format!("docker on {destination} over ssh"),
            binary: "docker",
            ssh: Some(ssh_args),
            runtime,
        }
    }

    /// Program and arguments that run `<binary> args...` locally or on the ssh host.
    pub fn command_line(&self, args: Vec<String>) -> (&'static str, Vec<String>) {
        match &self.ssh {
            None => (self.binary, args),
            Some(ssh) => {
                // ssh joins remote words into one line for the remote shell, so quote each.
                let remote = std::iter::once(self.binary.to_owned())
                    .chain(args)
                    .map(|arg| shell_quote(&arg))
                    .collect::<Vec<_>>()
                    .join(" ");
                let mut line = ssh.clone();
                line.push(remote);
                ("ssh", line)
            }
        }
    }

    /// `run` arguments for a disposable container that removes itself after `lifetime_secs`.
    pub fn run_args(
        &self,
        image: &str,
        lifetime_secs: u64,
        network: &NetworkPolicy,
    ) -> Result<Vec<String>> {
        // A leading dash would be parsed as an engine option.
        ensure!(!image.starts_with('-'), "invalid image reference");
        let mut args = Vec::new();
        if let Some(runtime) = &self.runtime {
            validate_runtime(runtime)?;
            // Podman takes the OCI runtime as a global option; Docker takes it on `run`.
            if self.binary == "podman" {
                args.extend(["--runtime".into(), runtime.clone()]);
            }
        }
        args.extend(
            [
                "run",
                "-d",
                "--rm",
                "--label",
                "airgap=1",
                "--cap-drop",
                "ALL",
            ]
            .map(String::from),
        );
        if let Some(runtime) = &self.runtime {
            if self.binary != "podman" {
                args.extend(["--runtime".into(), runtime.clone()]);
            }
        }
        match network {
            NetworkPolicy::Mode(NetworkMode::Open) => {}
            NetworkPolicy::Mode(NetworkMode::None) => {
                args.extend(["--network".into(), "none".into()]);
            }
            NetworkPolicy::Allow(_) => {
                bail!(
                    "the {} backend cannot enforce an egress allowlist",
                    self.label
                )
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

    async fn run(&self, args: Vec<String>, input: Option<Vec<u8>>) -> Result<RawOutput> {
        let (program, args) = self.command_line(args);
        spawn(program, args, input)
            .await
            .with_context(|| format!("cannot start {program}; make sure `{program}` is on PATH"))
    }

    pub async fn launch(
        &self,
        image: &str,
        lifetime_secs: u64,
        network: &NetworkPolicy,
    ) -> Result<SandboxHandle> {
        let output = self
            .run(self.run_args(image, lifetime_secs, network)?, None)
            .await?;
        if output.exit_code != 0 {
            return Err(failure(&format!("{} run", self.label), &output));
        }
        let id = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        ensure!(
            !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_hexdigit()),
            "{} run returned an invalid container id",
            self.label
        );
        Ok(SandboxHandle::new(id))
    }

    pub async fn upload(
        &self,
        sandbox: &SandboxHandle,
        remote_path: &str,
        bytes: Vec<u8>,
    ) -> Result<()> {
        let write = format!("cat > {}", shell_quote(remote_path));
        let output = self
            .run(
                strings(&["exec", "-i", &sandbox.id, "sh", "-c", &write]),
                Some(bytes),
            )
            .await?;
        if output.exit_code != 0 {
            return Err(failure(&format!("{} file upload", self.label), &output));
        }
        Ok(())
    }

    pub async fn execute(
        &self,
        sandbox: &SandboxHandle,
        command: String,
        seconds: u64,
    ) -> Result<RawOutput> {
        self.exec_until(sandbox, command, None, seconds).await
    }

    /// `upload` and then `execute` in one `exec` call: the bytes go to `remote_path` over
    /// stdin, and `command` runs only once they are written.
    pub async fn upload_and_execute(
        &self,
        sandbox: &SandboxHandle,
        remote_path: &str,
        bytes: Vec<u8>,
        command: String,
        seconds: u64,
    ) -> Result<RawOutput> {
        let script = upload_then_run(remote_path, &command);
        let output = self
            .exec_until(sandbox, script, Some(bytes), seconds)
            .await?;
        uploaded(&format!("{} file upload", self.label), output)
    }

    async fn exec_until(
        &self,
        sandbox: &SandboxHandle,
        script: String,
        input: Option<Vec<u8>>,
        seconds: u64,
    ) -> Result<RawOutput> {
        let run = self.run(exec_args(sandbox, script, input.is_some()), input);
        match tokio::time::timeout(Duration::from_secs(seconds), run).await {
            Ok(result) => result,
            Err(_) => {
                // Kills every process except the container's init, so a kept container stays usable.
                let kill = self.run(
                    strings(&["exec", &sandbox.id, "sh", "-c", "kill -KILL -1"]),
                    None,
                );
                let _ = tokio::time::timeout(Duration::from_secs(10), kill).await;
                bail!("remote command exceeded {seconds} second deadline")
            }
        }
    }

    pub async fn delete(&self, sandbox: &SandboxHandle) -> Result<()> {
        let output = self.run(strings(&["rm", "-f", &sandbox.id]), None).await?;
        if output.exit_code == 0
            || String::from_utf8_lossy(&output.stderr)
                .to_ascii_lowercase()
                .contains("no such container")
        {
            return Ok(());
        }
        Err(failure(&format!("{} rm", self.label), &output))
    }

    /// Disconnects every non-`none` container network from a running container and verifies
    /// none remain attached. Fails closed on rootless engines with no named networks.
    pub async fn disconnect_network(&self, sandbox: &SandboxHandle) -> Result<()> {
        let inspect_args = strings(&[
            "inspect",
            "--format",
            "{{.HostConfig.NetworkMode}}|{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}",
            &sandbox.id,
        ]);
        let inspect = self.run(inspect_args, None).await?;
        if inspect.exit_code != 0 {
            return Err(failure(&format!("{} inspect", self.label), &inspect));
        }
        let stdout = String::from_utf8_lossy(&inspect.stdout);
        let (already_none, networks) = parse_attached_networks(&stdout)?;
        if already_none && networks.is_empty() {
            return Ok(());
        }
        ensure!(
            !networks.is_empty(),
            "cannot lock network on {} container: no named container networks are attached (e.g. rootless slirp4netns/pasta); use Docker, rootful Podman with netavark, E2B, Daytona or Vercel for two-phase network lockdown",
            self.label
        );
        for net in &networks {
            let out = self
                .run(
                    strings(&["network", "disconnect", "-f", net, &sandbox.id]),
                    None,
                )
                .await?;
            if out.exit_code != 0 {
                return Err(failure(
                    &format!("{} network disconnect {net}", self.label),
                    &out,
                ));
            }
        }
        let verify = self
            .run(
                strings(&[
                    "inspect",
                    "--format",
                    "{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}",
                    &sandbox.id,
                ]),
                None,
            )
            .await?;
        if verify.exit_code != 0 {
            return Err(failure(
                &format!("{} inspect after disconnect", self.label),
                &verify,
            ));
        }
        let verify_text = String::from_utf8_lossy(&verify.stdout);
        let remaining: Vec<&str> = verify_text
            .split_whitespace()
            .filter(|name| *name != "none")
            .collect();
        ensure!(
            remaining.is_empty(),
            "{} container still has attached network(s) after lockdown: {}",
            self.label,
            remaining.join(", ")
        );
        Ok(())
    }

    /// True when the engine answers (the daemon for Docker, the machine for Podman).
    pub async fn reachable(&self) -> bool {
        let args = if self.binary == "podman" {
            strings(&["info"])
        } else {
            strings(&["version", "--format", "{{.Server.Version}}"])
        };
        let limit = if self.ssh.is_some() { 20 } else { 5 };
        matches!(
            tokio::time::timeout(Duration::from_secs(limit), self.run(args, None)).await,
            Ok(Ok(output)) if output.exit_code == 0
        )
    }
}

/// OCI runtime names such as `runsc` or `kata-runtime`; anything else could smuggle options.
pub fn validate_runtime(runtime: &str) -> Result<()> {
    ensure!(
        !runtime.is_empty()
            && runtime.len() <= 64
            && runtime
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            && runtime
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
        "AIRGAP_DOCKER_RUNTIME must be an OCI runtime name such as runsc or kata-runtime"
    );
    Ok(())
}

/// What the configured runtime adds over a plain container, for notes and doctor output.
/// `kernel_owner` names whose kernel a plain container shares, e.g. "this machine's".
pub fn runtime_boundary(runtime: Option<&str>, kernel_owner: &str) -> String {
    match runtime {
        None => format!("shares {kernel_owner} kernel"),
        Some(name) if name.starts_with("runsc") || name.contains("gvisor") => format!(
            "runs under gVisor ({name}), a user-space kernel that intercepts system calls; it is not a VM"
        ),
        Some(name) if name.contains("kata") => format!(
            "runs under Kata Containers ({name}), which gives the container its own lightweight VM and kernel"
        ),
        Some(name) => format!(
            "runs under OCI runtime {name}; airgap does not know what isolation it adds over a plain container"
        ),
    }
}

/// Parses `{{.HostConfig.NetworkMode}}|{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}`.
/// Returns `(already_none, networks_to_disconnect)`.
pub fn parse_attached_networks(inspect_output: &str) -> Result<(bool, Vec<String>)> {
    let trimmed = inspect_output.trim();
    let (mode, list) = trimmed
        .split_once('|')
        .context("unexpected container inspect output when reading attached networks")?;
    let already_none = mode.trim().eq_ignore_ascii_case("none");
    let networks = list
        .split_whitespace()
        .filter(|name| !name.eq_ignore_ascii_case("none"))
        .map(str::to_owned)
        .collect();
    Ok((already_none, networks))
}

/// `docker run` arguments for the local Docker engine without an OCI runtime override.
pub fn run_args(image: &str, lifetime_secs: u64, network: &NetworkPolicy) -> Result<Vec<String>> {
    Engine::docker(None).run_args(image, lifetime_secs, network)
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

/// Runs `program` with piped, capped output and optional stdin bytes.
pub(crate) async fn spawn(
    program: &str,
    args: Vec<String>,
    input: Option<Vec<u8>>,
) -> Result<RawOutput> {
    let mut child = Command::new(program)
        .args(&args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stdin = child.stdin.take();
    let write = async move {
        if let (Some(mut stdin), Some(bytes)) = (stdin, input) {
            stdin.write_all(&bytes).await?;
            stdin.shutdown().await?;
        }
        Ok::<_, std::io::Error>(())
    };
    let stdout = child.stdout.take().context("process stdout unavailable")?;
    let stderr = child.stderr.take().context("process stderr unavailable")?;
    // A write error means the process exited early; its status and stderr explain why.
    let (_, stdout, stderr) = tokio::join!(write, read_capped(stdout), read_capped(stderr));
    let status = child.wait().await.context("process did not exit")?;
    let (stdout, stdout_truncated) = stdout.context("cannot read process output")?;
    let (stderr, stderr_truncated) = stderr.context("cannot read process output")?;
    Ok(RawOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
    })
}

/// First non-empty stderr line, redacted and shortened.
pub(crate) fn failure(step: &str, output: &RawOutput) -> anyhow::Error {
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

fn exec_args(sandbox: &SandboxHandle, script: String, stdin: bool) -> Vec<String> {
    let mut args = vec!["exec".to_owned()];
    if stdin {
        args.push("-i".into());
    }
    args.extend([sandbox.id.clone(), "sh".into(), "-c".into(), script]);
    args
}

/// Printed to stderr once the upload is written, before the command can print anything.
const UPLOADED: &str = "airgap: upload complete\n";

/// The command gets /dev/null as stdin, as a plain `exec` without `-i` gives it.
fn upload_then_run(remote_path: &str, command: &str) -> String {
    format!(
        "cat > {} && printf %s {} >&2 && exec sh -c {} < /dev/null",
        shell_quote(remote_path),
        shell_quote(UPLOADED),
        shell_quote(command)
    )
}

/// The command's output without the upload marker, or the upload error when it is missing.
fn uploaded(step: &str, mut output: RawOutput) -> Result<RawOutput> {
    // SSH and Podman can write diagnostics before the container starts.
    let start = output
        .stderr
        .windows(UPLOADED.len())
        .position(|bytes| bytes == UPLOADED.as_bytes())
        .ok_or_else(|| failure(step, &output))?;
    output.stderr.drain(start..start + UPLOADED.len());
    Ok(output)
}

pub(crate) fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn joined(engine: &Engine) -> String {
        engine
            .run_args("alpine", 60, &NetworkPolicy::default())
            .unwrap()
            .join(" ")
    }

    #[test]
    fn podman_uses_the_same_hardening_as_docker() {
        let docker = joined(&Engine::docker(None));
        let podman = joined(&Engine::podman(None));
        assert_eq!(docker, podman);
        assert!(podman.starts_with("run -d --rm"));
        assert_eq!(
            Engine::podman(None).command_line(vec!["info".into()]),
            ("podman", vec!["info".to_owned()])
        );
    }

    #[test]
    fn runtime_goes_where_each_engine_expects_it() {
        let docker = joined(&Engine::docker(Some("runsc".into())));
        assert!(docker.starts_with("run -d --rm --label airgap=1 --cap-drop ALL --runtime runsc"));
        let podman = joined(&Engine::podman(Some("kata".into())));
        assert!(podman.starts_with("--runtime kata run -d --rm"));
        assert_eq!(podman.matches("--runtime").count(), 1);
        assert!(Engine::docker(Some("--privileged".into()))
            .run_args("alpine", 60, &NetworkPolicy::default())
            .is_err());
    }

    #[test]
    fn runtime_names_are_validated() {
        for good in [
            "runsc",
            "kata-runtime",
            "io.containerd.kata.v2",
            "runsc_debug",
        ] {
            assert!(validate_runtime(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "-x",
            "--privileged",
            ".hidden",
            "/usr/bin/runsc",
            "runsc --debug",
            "a;b",
        ] {
            assert!(validate_runtime(bad).is_err(), "{bad}");
        }
        assert!(validate_runtime(&"r".repeat(65)).is_err());
    }

    #[test]
    fn runtime_boundary_is_described_honestly() {
        assert_eq!(
            runtime_boundary(None, "this machine's"),
            "shares this machine's kernel"
        );
        assert!(runtime_boundary(Some("runsc"), "x").contains("not a VM"));
        assert!(runtime_boundary(Some("kata-runtime"), "x").contains("lightweight VM"));
        assert!(runtime_boundary(Some("crun"), "x").contains("does not know"));
    }

    #[test]
    fn ssh_engine_quotes_every_remote_word() {
        let engine = Engine::docker_over_ssh(
            vec![
                "-o".into(),
                "BatchMode=yes".into(),
                "--".into(),
                "me@host".into(),
            ],
            None,
        );
        let (program, args) =
            engine.command_line(strings(&["exec", "abc", "sh", "-c", "echo 'hi'; ls"]));
        assert_eq!(program, "ssh");
        assert_eq!(&args[..4], ["-o", "BatchMode=yes", "--", "me@host"]);
        assert_eq!(args.len(), 5);
        assert_eq!(
            args[4],
            r#"'docker' 'exec' 'abc' 'sh' '-c' 'echo '"'"'hi'"'"'; ls'"#
        );
    }

    #[test]
    fn exec_args_attach_stdin_only_when_bytes_are_sent() {
        let sandbox = SandboxHandle::new("abc");
        assert_eq!(
            exec_args(&sandbox, "true".into(), false),
            ["exec", "abc", "sh", "-c", "true"]
        );
        assert_eq!(
            exec_args(&sandbox, "true".into(), true),
            ["exec", "-i", "abc", "sh", "-c", "true"]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn one_exec_writes_the_upload_then_runs_the_command_without_stdin() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("bundle.bin");
        let target = target.to_str().unwrap();
        let command = format!(
            "cat {}; read line || echo stdin-empty >&2; exit 7",
            shell_quote(target)
        );
        let output = spawn(
            "sh",
            vec!["-c".into(), upload_then_run(target, &command)],
            Some(b"payload".to_vec()),
        )
        .await
        .unwrap();
        let output = uploaded("docker file upload", output).unwrap();
        assert_eq!(output.exit_code, 7);
        assert_eq!(output.stdout, b"payload");
        assert_eq!(output.stderr, b"stdin-empty\n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_upload_is_an_error_and_the_command_never_runs() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("missing/bundle.bin");
        let ran = dir.path().join("ran");
        let command = format!("touch {}", shell_quote(ran.to_str().unwrap()));
        let output = spawn(
            "sh",
            vec![
                "-c".into(),
                upload_then_run(target.to_str().unwrap(), &command),
            ],
            Some(b"payload".to_vec()),
        )
        .await
        .unwrap();
        let error = uploaded("podman file upload", output)
            .err()
            .unwrap()
            .to_string();
        assert!(error.starts_with("podman file upload failed: "), "{error}");
        assert!(!ran.exists());
    }

    #[test]
    fn upload_marker_preserves_engine_diagnostics_and_command_stderr() {
        let output = |stderr: &[u8]| RawOutput {
            exit_code: 1,
            stderr: stderr.to_vec(),
            ..RawOutput::default()
        };
        let kept = uploaded(
            "docker file upload",
            output(b"airgap: upload complete\nboom\n"),
        )
        .unwrap();
        assert_eq!(kept.stderr, b"boom\n");
        let prefixed = uploaded(
            "docker file upload",
            output(b"engine warning\nairgap: upload complete\nboom\nairgap: upload complete\n"),
        )
        .unwrap();
        assert_eq!(prefixed.exit_code, 1);
        assert_eq!(
            prefixed.stderr,
            b"engine warning\nboom\nairgap: upload complete\n"
        );
        assert!(uploaded("docker file upload", output(b"upload failed\n")).is_err());
    }

    #[test]
    fn parse_attached_networks_handles_bridge_multi_none_and_empty() {
        assert_eq!(
            parse_attached_networks("default|bridge \n").unwrap(),
            (false, vec!["bridge".to_owned()])
        );
        assert_eq!(
            parse_attached_networks("bridge|custom bridge \n").unwrap(),
            (false, vec!["custom".to_owned(), "bridge".to_owned()])
        );
        assert_eq!(
            parse_attached_networks("none|none \n").unwrap(),
            (true, vec![])
        );
        assert_eq!(
            parse_attached_networks("slirp4netns|\n").unwrap(),
            (false, vec![])
        );
        assert_eq!(parse_attached_networks("pasta|").unwrap(), (false, vec![]));
        assert!(parse_attached_networks("missing-delimiter").is_err());
    }
}
