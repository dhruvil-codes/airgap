use std::{
    io::{BufRead, Write},
    path::{Component, Path},
    sync::Arc,
};

use anyhow::{bail, ensure, Context, Result};

use crate::{
    config::validate_timeout,
    gmi::{
        agentbox::{detect_image, validate_files, AgentBox, Files},
        http_client,
    },
    honeypot::Honeytokens,
    tools::snapshot::{self, Snapshot, Source},
};

pub const HELP: &str =
    "Usage: airgap run [--neon] [options] COMMAND...
       airgap exec [--file PATH]... | [--dir DIR] | [--git-ref REF] [--image IMAGE] [--timeout SECS] -- COMMAND...
       airgap exec --dry-run [--file PATH ... | --dir DIR | --git-ref REF] [--include-binary]

Runs COMMAND with sh -c in the workspace of the configured sandbox backend and cleans up
afterwards. The words of COMMAND are joined with spaces; quote it to keep shell operators for
the sandbox, e.g. airgap run \"npm ci && npm test\".

run is the short form: it uploads the current folder as --dir . does unless --file, --dir or
--git-ref names something else, and COMMAND starts at the first word that is not an option.
exec uploads only what you name and needs -- before COMMAND.

  -f, --file PATH     upload a UTF-8 file, relative to the current directory, to the same path
                      under /workspace (repeatable; 2000 files and 8 MiB in total)
      --dir DIR       upload the UTF-8 files below DIR, relative to the current directory,
                      honoring .gitignore and skipping .env*, keys, credentials, *.tfstate,
                      .git/, .ssh/, .aws/, .docker/, node_modules/ and target/ (1 MiB per file)
      --git-ref REF   upload the committed tree of REF from the repository in the current
                      directory; uncommitted changes are never read. Same exclusions as --dir
                      --file, --dir and --git-ref cannot be combined
      --session       after COMMAND read one command per line from stdin in the same sandbox;
                      stop on failure, EOF, Ctrl-C or 5 minutes idle (one hour maximum)
      --dry-run       print the local upload manifest as JSON without uploading files,
                      starting a sandbox or running a command; COMMAND is optional
      --include-binary include non-UTF-8 files with --dir or --git-ref (same limits)
                      The CLI skips them by default; airgap_sandbox_run includes them.
      --image IMAGE   container image; default picks Node.js, Python or Rust from the files
      --neon          same as --database neon
      --database neon give the sandbox its own empty temporary Postgres database in DATABASE_URL,
                      deleted with the sandbox. Uses the Neon account of NEON_API_KEY when set,
                      otherwise an anonymous Claimable Neon project; needs open network
      --timeout SECS  command timeout, 1..1800 (default 120)
      --no-echo-token leave the matched honeytoken out of tripwire errors
                      (same as AIRGAP_HONEYTOKEN_NO_ECHO=1)

Output is redacted before it is printed. Exits with the command's exit code, or 1 when it was
killed or the run failed. Files go to the selected backend: AIRGAP_SANDBOX_BACKEND, or the one
provider whose API key is set. Docker and Podman share the host kernel by default. SSH direct mode runs as the remote user without isolation.";

#[derive(Debug, PartialEq, Eq)]
pub struct ExecArgs {
    pub files: Vec<String>,
    pub dir: Option<String>,
    pub git_ref: Option<String>,
    pub image: Option<String>,
    pub timeout_secs: u64,
    pub no_echo_token: bool,
    pub include_binary: bool,
    pub dry_run: bool,
    pub session: bool,
    pub database: bool,
    pub command: String,
}

/// Parses `airgap exec` arguments; `None` means help was requested.
pub fn parse(args: &[String]) -> Result<Option<ExecArgs>> {
    parse_as(args, false)
}

/// `short` is `airgap run`: `--` is optional and the current folder is the default source.
fn parse_as(args: &[String], short: bool) -> Result<Option<ExecArgs>> {
    let mut parsed = ExecArgs {
        files: Vec::new(),
        dir: None,
        git_ref: None,
        image: None,
        timeout_secs: 120,
        no_echo_token: false,
        include_binary: false,
        dry_run: false,
        session: false,
        database: false,
        command: String::new(),
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" | "help" => return Ok(None),
            "-f" | "--file" => parsed
                .files
                .push(args.next().context("--file needs a path")?.clone()),
            "--dir" => {
                ensure!(parsed.dir.is_none(), "--dir can be given only once");
                parsed.dir = Some(args.next().context("--dir needs a directory")?.clone());
            }
            "--git-ref" => {
                ensure!(parsed.git_ref.is_none(), "--git-ref can be given only once");
                parsed.git_ref = Some(args.next().context("--git-ref needs a revision")?.clone());
            }
            "--image" => parsed.image = Some(args.next().context("--image needs a value")?.clone()),
            "--timeout" => {
                parsed.timeout_secs = args
                    .next()
                    .context("--timeout needs a value")?
                    .parse()
                    .context("--timeout must be a whole number of seconds")?;
                validate_timeout(parsed.timeout_secs)?;
            }
            "--session" => parsed.session = true,
            "--database" => {
                ensure!(
                    args.next().is_some_and(|name| name == "neon"),
                    "--database must be neon"
                );
                parsed.database = true;
            }
            "--neon" => parsed.database = true,
            "--include-binary" => parsed.include_binary = true,
            "--dry-run" => parsed.dry_run = true,
            "--no-echo-token" => parsed.no_echo_token = true,
            "--" => {
                parsed.command = args.map(String::as_str).collect::<Vec<_>>().join(" ");
                break;
            }
            word if short && !word.starts_with('-') => {
                parsed.command = std::iter::once(word)
                    .chain(args.map(String::as_str))
                    .collect::<Vec<_>>()
                    .join(" ");
                break;
            }
            other if short => bail!("unknown option {other:?}; see airgap run --help"),
            other => bail!(
                "unknown exec argument {other:?}; put the command after --, see airgap exec --help"
            ),
        }
    }
    ensure!(
        parsed.dry_run || !parsed.command.trim().is_empty(),
        "missing command; usage: {}",
        if short {
            "airgap run [options] COMMAND"
        } else {
            "airgap exec [options] -- COMMAND"
        }
    );
    if short && parsed.files.is_empty() && parsed.dir.is_none() && parsed.git_ref.is_none() {
        ensure!(
            !crate::setup::workspace_is_home(
                &std::env::current_dir()?,
                crate::setup::home_dir().as_deref()
            ),
            "this is your home folder, so airgap will not upload it; go to a project folder or name one with --dir"
        );
        parsed.dir = Some(".".into());
    }
    ensure!(
        usize::from(!parsed.files.is_empty())
            + usize::from(parsed.dir.is_some())
            + usize::from(parsed.git_ref.is_some())
            <= 1,
        "use only one of --file, --dir or --git-ref"
    );
    ensure!(
        !parsed.include_binary || parsed.dir.is_some() || parsed.git_ref.is_some(),
        "--include-binary needs --dir or --git-ref"
    );
    ensure!(
        !parsed.dry_run || !parsed.session,
        "--dry-run cannot be combined with --session"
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

/// Resolves the upload for `airgap exec`: named files, a directory walk or a committed Git tree,
/// all relative to the current directory.
pub fn load_snapshot(parsed: &ExecArgs) -> Result<Snapshot> {
    if parsed.dir.is_none() && parsed.git_ref.is_none() {
        return Snapshot::new(load_files(&std::env::current_dir()?, &parsed.files)?);
    }
    let source = match (&parsed.dir, &parsed.git_ref) {
        (Some(dir), None) => Source::Directory(dir),
        (None, Some(reference)) => Source::GitRef(reference),
        _ => bail!("choose one snapshot source"),
    };
    snapshot::discover(source, parsed.include_binary)
}

/// Runs `airgap exec`, or `airgap run` when `short`.
pub fn run(args: &[String], short: bool) -> Result<i32> {
    let Some(parsed) = parse_as(args, short)? else {
        println!("{HELP}");
        return Ok(0);
    };
    let snapshot = load_snapshot(&parsed)?;
    let mut manifest = snapshot.manifest();
    if parsed.git_ref.is_some() {
        eprintln!("airgap: --git-ref excludes uncommitted changes; use --dir for saved edits");
    }
    if parsed.dry_run {
        // The MCP response caps paths, but the local preview must show every selected file.
        manifest.snapshot_file_paths = snapshot.file_paths;
        manifest.snapshot_paths_truncated = false;
        println!("{}", serde_json::to_string_pretty(&manifest)?);
        return Ok(0);
    }
    if snapshot.skipped_binary_count > 0 {
        eprintln!(
            "airgap: warning: {} non-UTF-8 file(s) skipped: {:?}",
            snapshot.skipped_binary_count, snapshot.skipped_binary_files
        );
    }
    let files = &snapshot.files;
    let (config, _) = crate::setup::discover_for_cli()?;
    config
        .compute_ready()
        .map_err(|error| anyhow::anyhow!("{error}; run airgap doctor to check"))?;
    let image = parsed
        .image
        .clone()
        .unwrap_or_else(|| detect_image(files).into());
    let mut honeytokens = Honeytokens::load();
    if parsed.no_echo_token {
        honeytokens = honeytokens.without_echo();
    }
    honeytokens.check_outgoing("the sandbox command", &parsed.command)?;
    honeytokens.check_files(files)?;
    eprintln!(
        "airgap: running in {}; {} file(s) selected, {} non-UTF-8; source={} sha256={}",
        config.describe_sandbox(&image),
        snapshot.file_count,
        manifest.snapshot_binary_count,
        manifest.snapshot_source,
        manifest.snapshot_sha256
    );
    if let Some(tree) = manifest.snapshot_tree {
        eprintln!(
            "airgap: tree={tree} commit={}",
            manifest.snapshot_commit.as_deref().unwrap_or("none")
        );
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let audit = crate::audit_log::Run::sandbox(
        "exec",
        Some(parsed.command.as_str()),
        parsed.git_ref.as_deref(),
        None,
    )
    .cli();
    let started = std::time::Instant::now();
    let config = Arc::new(config);
    let outcome = runtime.block_on(async {
        let agentbox = AgentBox::new(http_client()?, config.clone())
            .with_honeytokens(Arc::new(honeytokens))
            .with_database(parsed.database);
        let execute = async {
            if !parsed.session {
                return agentbox.run_snapshot(parsed.command, snapshot, Some(image), parsed.timeout_secs).await.map(report);
            }
            let (tx,rx) = tokio::sync::mpsc::channel(1);
            // A blocking stdin read must not hold up runtime shutdown on Ctrl-C.
            std::thread::spawn(move || {
                for line in std::io::stdin().lock().lines() {
                    if tx.blocking_send(line).is_err() { break; }
                }
            });
            run_session(&agentbox,snapshot,parsed.command,image,parsed.timeout_secs,rx).await
        };
        let outcome = tokio::select! {
            result = execute => result,
            _ = tokio::signal::ctrl_c() => Err(anyhow::anyhow!("interrupted; the sandbox was deleted")),
        };
        // Waits for the remote VM to be deleted, including after Ctrl-C.
        agentbox.shutdown().await;
        outcome
    });
    let value = outcome
        .as_ref()
        .map(|code| serde_json::json!({ "exit_code": code }));
    crate::audit_log::record(
        &audit,
        &config,
        value.as_ref().map_err(|error| *error),
        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    );
    outcome
}

pub async fn run_session(
    agentbox: &AgentBox,
    snapshot: Snapshot,
    command: String,
    image: String,
    timeout: u64,
    mut lines: tokio::sync::mpsc::Receiver<std::io::Result<String>>,
) -> Result<i32> {
    const IDLE: u64 = 300;
    let (first, kept) = agentbox
        .start_snapshot(command, snapshot, Some(image), timeout, IDLE)
        .await?;
    let result = async {
        let mut code = report(first);
        while code == 0 {
            eprintln!("airgap: session ready, enter a command or EOF to close");
            let Ok(Some(line)) =
                tokio::time::timeout(std::time::Duration::from_secs(IDLE), lines.recv()).await
            else {
                break;
            };
            let command = line?;
            if command.trim().is_empty() {
                continue;
            }
            let (next, _) = agentbox
                .reuse_kept(&kept.sandbox_id, command, Files::new(), None, timeout, None)
                .await?;
            code = report(next);
        }
        Ok(code)
    }
    .await;
    if let Err(error) = agentbox.close_kept(&kept.sandbox_id).await {
        if !error.to_string().contains("unknown or expired sandbox_id") {
            eprintln!("airgap: {error}");
        }
    }
    result
}

pub(crate) fn report(execution: crate::gmi::agentbox::ExecutionResult) -> i32 {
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
    match execution.exit_code {
        0 if execution.passed => 0,
        code @ 1..=255 => code,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_flag_is_opt_in() {
        assert!(parse(&args(&["--session", "--", "cargo", "fetch"]))
            .unwrap()
            .is_some());
        assert!(parse(&args(&["--session"])).is_err());
    }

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
            "--database",
            "neon",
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
        assert!(parsed.database);
        assert_eq!(parsed.command, "npm ci && npm test");
        assert!(parse(&args(&["--help"])).unwrap().is_none());

        let parsed = parse(&args(&["--dir", "src", "--", "ls"]))
            .unwrap()
            .unwrap();
        assert_eq!(parsed.dir.as_deref(), Some("src"));
        assert!(!parsed.no_echo_token);
        assert!(
            parse(&args(&["--no-echo-token", "--", "ls"]))
                .unwrap()
                .unwrap()
                .no_echo_token
        );
        assert!(parsed.files.is_empty() && parsed.git_ref.is_none());
        let parsed = parse(&args(&["--git-ref", "HEAD~1", "--", "ls"]))
            .unwrap()
            .unwrap();
        assert_eq!(parsed.git_ref.as_deref(), Some("HEAD~1"));
    }

    #[test]
    fn run_joins_words_from_the_first_non_option() {
        let command = |list: &[&str]| {
            parse_as(&args(list), true)
                .unwrap()
                .map(|parsed| (parsed.command, parsed.database, parsed.timeout_secs))
        };
        assert_eq!(
            command(&["--timeout", "9", "--neon", "npm", "test", "--timeout", "5"]),
            Some(("npm test --timeout 5".into(), true, 9))
        );
        assert_eq!(
            command(&["--", "npm ci && npm test"]),
            Some(("npm ci && npm test".into(), false, 120))
        );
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
            &["--dir"],
            &["--git-ref"],
            &["--database"],
            &["--database", "mysql", "--", "ls"],
            &["--dir", "a", "--dir", "b", "--", "ls"],
            &["--file", "a", "--dir", ".", "--", "ls"],
            &["--file", "a", "--git-ref", "HEAD", "--", "ls"],
            &["--dir", ".", "--git-ref", "HEAD", "--", "ls"],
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
