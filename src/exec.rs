use std::{
    io::Write,
    path::{Component, Path},
    sync::Arc,
};

use anyhow::{bail, ensure, Context, Result};

use crate::{
    config::{validate_timeout, Config},
    gmi::{
        agentbox::{detect_image, validate_files, AgentBox, Files},
        http_client,
    },
};

pub const HELP: &str =
    "Usage: airgap exec [--file PATH]... [--image IMAGE] [--timeout SECS] -- COMMAND...

Runs COMMAND with sh -c from /workspace in a fresh GMI AgentBox microVM and deletes the VM
afterwards, so nothing runs on this machine. Words after -- are joined with spaces; quote the
command to keep shell operators for the sandbox, e.g. -- \"npm ci && npm test\".

  -f, --file PATH     upload a UTF-8 file, relative to the current directory, to the same path
                      under /workspace (repeatable; 2000 files and 8 MiB in total)
      --image IMAGE   container image; default picks Node.js, Python or Rust from the files
      --timeout SECS  command timeout, 1..1800 (default 120)

Output is redacted before it is printed. Exits with the command's exit code, or 1 when it was
killed or the run failed. Requires GMI_AGENTBOX_API_KEY (or GMI_API_KEY). The VM has outbound
internet, and the files you pass are sent to GMI Cloud.";

#[derive(Debug, PartialEq, Eq)]
pub struct ExecArgs {
    pub files: Vec<String>,
    pub image: Option<String>,
    pub timeout_secs: u64,
    pub command: String,
}

/// Parses `airgap exec` arguments; `None` means help was requested.
pub fn parse(args: &[String]) -> Result<Option<ExecArgs>> {
    let mut parsed = ExecArgs {
        files: Vec::new(),
        image: None,
        timeout_secs: 120,
        command: String::new(),
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" | "help" => return Ok(None),
            "-f" | "--file" => parsed
                .files
                .push(args.next().context("--file needs a path")?.clone()),
            "--image" => parsed.image = Some(args.next().context("--image needs a value")?.clone()),
            "--timeout" => {
                parsed.timeout_secs = args
                    .next()
                    .context("--timeout needs a value")?
                    .parse()
                    .context("--timeout must be a whole number of seconds")?;
                validate_timeout(parsed.timeout_secs)?;
            }
            "--" => {
                parsed.command = args.map(String::as_str).collect::<Vec<_>>().join(" ");
                break;
            }
            other => bail!(
                "unknown exec argument {other:?}; put the command after --, see airgap exec --help"
            ),
        }
    }
    ensure!(
        !parsed.command.trim().is_empty(),
        "missing command; usage: airgap exec [options] -- COMMAND"
    );
    Ok(Some(parsed))
}

/// Reads each `--file` below `root` into a snapshot keyed by its relative `/`-separated path.
pub fn load_files(root: &Path, paths: &[String]) -> Result<Files> {
    let mut files = Files::new();
    for path in paths {
        let mut parts = Vec::new();
        for component in Path::new(path).components() {
            match component {
                Component::Normal(part) => {
                    parts.push(part.to_str().context("file paths must be UTF-8")?)
                }
                Component::CurDir => {}
                _ => bail!("{path}: use a path inside the current directory, without .. or a root"),
            }
        }
        ensure!(!parts.is_empty(), "{path}: not a file");
        let key = parts.join("/");
        let full = parts
            .iter()
            .fold(root.to_path_buf(), |dir, part| dir.join(part));
        let metadata =
            std::fs::symlink_metadata(&full).with_context(|| format!("{path}: cannot read"))?;
        ensure!(
            metadata.is_file(),
            "{path}: not a regular file (directories and symlinks are not uploaded)"
        );
        let content =
            std::fs::read_to_string(&full).with_context(|| format!("{path}: not UTF-8 text"))?;
        files.insert(key, content);
    }
    validate_files(&files)?;
    Ok(files)
}

pub fn run(args: &[String]) -> Result<i32> {
    let Some(parsed) = parse(args)? else {
        println!("{HELP}");
        return Ok(0);
    };
    let files = load_files(&std::env::current_dir()?, &parsed.files)?;
    let config = Config::discover()?;
    config
        .compute_ready()
        .map_err(|error| anyhow::anyhow!("{error}; run airgap doctor to check"))?;
    let image = parsed
        .image
        .clone()
        .unwrap_or_else(|| detect_image(&files).into());
    eprintln!(
        "airgap: running in {}; {} file(s) uploaded",
        config.describe_sandbox(&image),
        files.len()
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let outcome = runtime.block_on(async {
        let agentbox = AgentBox::new(http_client()?, Arc::new(config));
        let outcome = tokio::select! {
            result = agentbox.run(parsed.command, files, Some(image), parsed.timeout_secs) => result,
            _ = tokio::signal::ctrl_c() => Err(anyhow::anyhow!("interrupted; the sandbox was deleted")),
        };
        // Waits for the remote VM to be deleted, including after Ctrl-C.
        agentbox.shutdown().await;
        outcome
    });
    let execution = outcome?;
    print!("{}", execution.stdout);
    let _ = std::io::stdout().flush();
    eprint!("{}", execution.stderr);
    if execution.stdout_truncated || execution.stderr_truncated {
        eprintln!("airgap: output was truncated by the provider");
    }
    if let Some(note) = &execution.sandbox_note {
        eprintln!("airgap: {note}");
    }
    if let Some(warning) = &execution.cleanup_warning {
        eprintln!("airgap: {warning}");
    }
    eprintln!(
        "airgap: exit {} in {:.1}s",
        execution.exit_code,
        execution.duration_ms as f64 / 1000.0
    );
    Ok(match execution.exit_code {
        0 if execution.passed => 0,
        code @ 1..=255 => code,
        _ => 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| (*arg).to_owned()).collect()
    }

    #[test]
    fn parses_options_and_joins_the_command() {
        let parsed = parse(&args(&[
            "-f",
            "package.json",
            "--file",
            "src/a.js",
            "--image",
            "node:22",
            "--timeout",
            "300",
            "--",
            "npm",
            "ci",
            "&&",
            "npm",
            "test",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(parsed.files, ["package.json", "src/a.js"]);
        assert_eq!(parsed.image.as_deref(), Some("node:22"));
        assert_eq!(parsed.timeout_secs, 300);
        assert_eq!(parsed.command, "npm ci && npm test");
        assert!(parse(&args(&["--help"])).unwrap().is_none());
    }

    #[test]
    fn rejects_missing_command_bad_timeout_and_unknown_flags() {
        for bad in [
            &["--file", "a.txt"][..],
            &["--", " "],
            &["--timeout", "0", "--", "ls"],
            &["--timeout", "abc", "--", "ls"],
            &["ls"],
            &["--file"],
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn loads_relative_files_and_rejects_escapes_directories_and_binary() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), "fn main() {}\n").unwrap();
        std::fs::write(dir.path().join("blob.bin"), [0xff, 0xfe, 0x00]).unwrap();
        let files = load_files(dir.path(), &args(&["./src/lib.rs"])).unwrap();
        assert_eq!(
            files.get("src/lib.rs").map(String::as_str),
            Some("fn main() {}\n")
        );
        for bad in ["../x", "/etc/passwd", "src", "blob.bin", "missing.txt", "."] {
            assert!(load_files(dir.path(), &args(&[bad])).is_err(), "{bad}");
        }
    }
}
