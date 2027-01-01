use std::{
    fs,
    process::{Command, Stdio},
};

fn command(cwd: &std::path::Path, home: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_airgap"));
    command
        .current_dir(cwd)
        .env_clear()
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("PATH", "")
        .stdin(Stdio::null());
    if let Ok(root) = std::env::var("SystemRoot") {
        command.env("SystemRoot", root);
    }
    command
}

#[test]
fn exec_dry_run_lists_only_selected_paths_without_credentials_or_execution() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(cwd.path().join("saved.txt"), "private-content").unwrap();
    fs::write(cwd.path().join(".env"), "dummy").unwrap();
    fs::write(cwd.path().join("fixture.bin"), [0xff]).unwrap();
    let preview = |args: &[&str]| {
        let output = command(cwd.path(), home.path())
            .args(["exec", "--dry-run", "--dir", "."])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains("private-content") && !text.contains(".env"));
        serde_json::from_str::<serde_json::Value>(&text).unwrap()
    };
    let text = preview(&[]);
    assert_eq!(text["snapshot_source"], "dir");
    assert_eq!(
        text["snapshot_file_paths"],
        serde_json::json!(["saved.txt"])
    );
    assert_eq!(text["skipped_binary_count"], 1);
    assert_eq!(text["snapshot_binary_count"], 0);
    assert_eq!(text["snapshot_sha256"].as_str().unwrap().len(), 64);
    let binary = preview(&["--include-binary", "--", "exit 9"]);
    assert_eq!(binary["snapshot_file_count"], 2);
    assert_eq!(binary["snapshot_binary_count"], 1);
    assert_ne!(binary["snapshot_sha256"], text["snapshot_sha256"]);
    fs::write(cwd.path().join("saved.txt"), "edit").unwrap();
    assert_ne!(preview(&[])["snapshot_sha256"], text["snapshot_sha256"]);
}

#[test]
fn help_version_and_invalid_args_do_not_start_mcp() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    for arg in ["--help", "-h", "help", "--version", "-v"] {
        let output = command(cwd.path(), home.path()).arg(arg).output().unwrap();
        assert!(output.status.success());
        assert!(String::from_utf8(output.stdout).unwrap().contains("airgap"));
    }
    let output = command(cwd.path(), home.path())
        .arg("unknown")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn logo_layers_are_symmetric_and_never_touch() {
    let mut pixels = Vec::new();
    let width = airgap::LOGO
        .iter()
        .map(|s| s.chars().count())
        .max()
        .unwrap();
    for row in airgap::LOGO {
        for half in ['▀', '▄'] {
            let mut line: Vec<_> = row.chars().map(|c| c == '█' || c == half).collect();
            line.resize(width, false);
            assert!(line.iter().eq(line.iter().rev()), "{row}");
            pixels.push(line);
        }
    }
    let gap = pixels
        .iter()
        .position(|line| !line.contains(&true))
        .expect("missing gap between logo layers");
    let diamond = &pixels[..gap];
    assert!(diamond.iter().eq(diamond.iter().rev()));
    for column in 0..width {
        let last = diamond.iter().rposition(|line| line[column]).unwrap();
        let next = pixels[gap..].iter().position(|line| line[column]).unwrap();
        assert!(gap + next >= last + 3, "layer gap at column {column}");
    }
}

#[test]
fn redirected_cli_output_has_no_terminal_controls() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    for args in [
        &["--help"][..],
        &["serve", "--help"],
        &["selftest"],
        &["scan"],
        &["doctor", "--offline"],
        &["setup", "--yes", "--claude"],
    ] {
        let output = command(cwd.path(), home.path())
            .args(args)
            .output()
            .unwrap();
        assert!(!output.stdout.is_empty(), "{args:?}");
        assert!(!output.stdout.contains(&0x1b), "{args:?} stdout");
        assert!(!output.stderr.contains(&0x1b), "{args:?} stderr");
        assert!(!String::from_utf8_lossy(&output.stdout).contains('│'));
    }
}

#[test]
fn setup_clean_directory_writes_all_configs_and_is_byte_identical_on_repeat() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(
        cwd.path().join(".env"),
        "GMI_AGENTBOX_API_KEY=synthetic-compute\nGMI_MAAS_API_KEY=synthetic-inference\n",
    )
    .unwrap();
    let output = command(cwd.path(), home.path())
        .args(["setup", "--yes"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("synthetic-compute"));
    assert!(!cwd.path().join(".mcp.json").exists());
    let paths = [
        cwd.path().join(".cursor/mcp.json"),
        cwd.path().join(".vscode/mcp.json"),
        cwd.path().join(".cursorrules"),
        cwd.path().join("CLAUDE.md"),
        home.path().join(".claude.json"),
    ];
    let before: Vec<_> = paths.iter().map(|path| fs::read(path).unwrap()).collect();
    let output = command(cwd.path(), home.path())
        .args(["init", "-y"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("no files changed"));
    for (path, original) in paths.iter().zip(before) {
        assert_eq!(fs::read(path).unwrap(), original);
    }
}

#[test]
fn setup_without_keys_succeeds_with_warning_and_preserves_rules() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(
        cwd.path().join("CLAUDE.md"),
        "# My team rules\nPreserve this.\n",
    )
    .unwrap();
    let output = command(cwd.path(), home.path())
        .args(["setup", "--yes", "--claude"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let warning = String::from_utf8_lossy(&output.stderr);
    assert!(
        warning.contains("no sandbox backend is selected"),
        "{warning}"
    );
    assert!(warning.contains("AIRGAP_SANDBOX_BACKEND"), "{warning}");
    assert!(fs::read_to_string(cwd.path().join("CLAUDE.md"))
        .unwrap()
        .starts_with("# My team rules\nPreserve this.\n"));
    assert!(!cwd.path().join(".cursor").exists());
}

fn is_empty(dir: &std::path::Path) -> bool {
    fs::read_dir(dir).unwrap().next().is_none()
}

#[test]
fn setup_with_a_missing_key_says_what_to_run_and_changes_nothing() {
    for (provider, key, url) in [
        ("instabox", "INSTABOX_API_KEY", "https://instabox.sh"),
        ("vercel", "VERCEL_PROJECT_ID", "https://vercel.com"),
        ("ssh", "AIRGAP_SSH_HOST", "your own terminal"),
    ] {
        let cwd = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let output = command(cwd.path(), home.path())
            .args(["setup", "--provider", provider, "--yes", "--claude"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{provider}");
        let error = String::from_utf8_lossy(&output.stderr);
        let rerun = format!("npx -y airgap-mcp setup --provider {provider} --claude\n");
        for expected in [key, url, "No files were changed", &rerun] {
            assert!(error.contains(expected), "{expected}: {error}");
        }
        assert!(is_empty(cwd.path()) && is_empty(home.path()), "{provider}");
    }
}

#[test]
fn setup_rejects_an_unknown_or_conflicting_provider() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    for (args, message) in [
        (&["--provider", "aws"][..], "must be one of"),
        (&["--provider"], "must be one of"),
        (&["--provider="], "must be one of"),
        (&["--provider=e2b", "--local"], "--local selects Docker"),
        (&["--provider=e2b", "--rules-only"], "--rules-only"),
    ] {
        let output = command(cwd.path(), home.path())
            .args(["setup", "--yes"])
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{args:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(message), "{args:?}: {error}");
    }
    assert!(is_empty(cwd.path()) && is_empty(home.path()));
}

#[test]
fn setup_saves_no_key_when_the_provider_does_not_answer() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let output = command(cwd.path(), home.path())
        .args(["setup", "--provider", "e2b", "--yes", "--claude"])
        .env("E2B_API_KEY", "synthetic-e2b")
        .env("E2B_API_URL", "https://127.0.0.1:1")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    for expected in [
        "could not connect to E2B",
        "No files were changed",
        "--skip-check",
        "npx -y airgap-mcp setup --provider e2b --claude",
    ] {
        assert!(error.contains(expected), "{expected}: {error}");
    }
    assert!(!error.contains("synthetic-e2b"));
    assert!(is_empty(cwd.path()) && is_empty(home.path()));
}

#[test]
fn a_saved_provider_is_reused_by_later_setup_and_doctor() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let run = |args: &[&str], key: Option<&str>| {
        let mut command = command(cwd.path(), home.path());
        if let Some(key) = key {
            command.env("RUNLOOP_API_KEY", key);
        }
        let output = command.args(args).output().unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!text.contains("synthetic-runloop"), "{text}");
        (output.status.success(), text)
    };
    let setup = ["setup", "--provider", "runloop", "--skip-check", "--yes"];
    let (ok, text) = run(
        &[&setup[..], &["--claude"]].concat(),
        Some("synthetic-runloop"),
    );
    assert!(ok, "{text}");
    assert!(text.contains("Provider: Runloop (not checked)"), "{text}");

    let (ok, text) = run(&[&setup[..], &["--codex", "--opencode"]].concat(), None);
    assert!(ok, "{text}");
    assert!(text.contains("you saved before"), "{text}");
    for file in [
        ".claude.json",
        ".codex/config.toml",
        ".config/opencode/opencode.json",
    ] {
        let saved = fs::read_to_string(home.path().join(file)).unwrap();
        assert!(saved.contains("synthetic-runloop"), "{file}");
    }
    for editor in ["Claude Code", "Codex", "OpenCode"] {
        let saved = airgap::setup::saved_environments(home.path());
        let (_, values) = saved.iter().find(|(name, _)| *name == editor).unwrap();
        assert_eq!(values["AIRGAP_SANDBOX_BACKEND"], "runloop");
        assert_eq!(values["RUNLOOP_API_KEY"], "synthetic-runloop");
    }

    let (ok, text) = run(&["setup", "--yes", "--cursor"], None);
    assert!(ok, "{text}");
    assert!(
        text.contains("Kept the provider already saved for Claude Code: runloop"),
        "{text}"
    );

    fs::write(
        home.path().join(".claude.json"),
        r#"{"mcpServers":{"airgap":{"command":"airgap","env":{"AIRGAP_SANDBOX_BACKEND":"ssh","AIRGAP_SSH_HOST":"box"}}}}"#,
    )
    .unwrap();
    let (_, text) = run(&["doctor", "--offline"], None);
    assert!(
        text.contains("ssh (saved in Claude Code settings)"),
        "{text}"
    );
}

#[test]
fn a_blank_variable_does_not_hide_the_saved_provider() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(
        home.path().join(".claude.json"),
        r#"{"mcpServers":{"airgap":{"command":"airgap","env":{"AIRGAP_SANDBOX_BACKEND":"ssh","AIRGAP_SSH_HOST":"box","E2B_API_KEY":"synthetic-e2b"}}}}"#,
    )
    .unwrap();
    fs::write(
        cwd.path().join(".env"),
        "RUNLOOP_API_KEY=synthetic-runloop\n",
    )
    .unwrap();
    let output = command(cwd.path(), home.path())
        .args(["doctor", "--offline"])
        .env("AIRGAP_SANDBOX_BACKEND", "")
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        text.contains("ssh (saved in Claude Code settings)"),
        "{text}"
    );
}

#[test]
fn a_key_saved_under_another_name_is_reused() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(
        home.path().join(".claude.json"),
        r#"{"mcpServers":{"airgap":{"command":"airgap","env":{"BLAXEL_API_KEY":"synthetic-blaxel"}}}}"#,
    )
    .unwrap();
    let output = command(cwd.path(), home.path())
        .args([
            "setup",
            "--provider",
            "blaxel",
            "--yes",
            "--skip-check",
            "--claude",
        ])
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{error}");
}

#[test]
fn editor_placeholders_are_not_mistaken_for_saved_keys() {
    let home = tempfile::tempdir().unwrap();
    fs::write(
        home.path().join(".claude.json"),
        r#"{"mcpServers":{"airgap":{"command":"airgap","env":{"E2B_API_KEY":"${E2B_API_KEY}"}}}}"#,
    )
    .unwrap();
    assert!(airgap::setup::saved_environments(home.path()).is_empty());
}

#[test]
fn hook_denies_host_installs_and_passes_other_commands() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let run = |command: &str, args: &[&str]| {
        let mut child = command_with_stdin(cwd.path(), home.path())
            .args(args)
            .spawn()
            .unwrap();
        let event = serde_json::json!({"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":command}});
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(event.to_string().as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let denied = run("cd app && npm install", &["hook", "claude"]);
    assert!(denied.status.success());
    let value: serde_json::Value = serde_json::from_slice(&denied.stdout).unwrap();
    assert_eq!(value["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(value["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("airgap_sandbox_run"));
    let passed = run("git status", &["hook", "claude"]);
    assert!(passed.status.success() && passed.stdout.is_empty());
    // Plugin mode stays out of the way until a backend is configured.
    let keyless = run("npm install", &["hook", "claude", "--only-with-key"]);
    assert!(keyless.status.success() && keyless.stdout.is_empty());
    let bad = command(cwd.path(), home.path())
        .args(["hook", "unknown"])
        .output()
        .unwrap();
    assert!(!bad.status.success() && bad.stdout.is_empty());
}

#[test]
fn exec_prints_help_and_rejects_bad_input_before_any_network_call() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let help = command(cwd.path(), home.path())
        .args(["exec", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("airgap exec [--file PATH]"));
    fs::write(cwd.path().join("app.js"), "console.log(1)\n").unwrap();
    for (args, message) in [
        (&["exec", "npm", "test"][..], "unknown exec argument"),
        (&["exec", "--file", "app.js"], "missing command"),
        (
            &["exec", "--file", "../outside.txt", "--", "ls"],
            "inside the current directory",
        ),
        (&["exec", "--file", "missing.js", "--", "ls"], "cannot read"),
        (
            &["exec", "--file", "app.js", "--", "node", "app.js"],
            "no sandbox backend is selected",
        ),
    ] {
        let output = command(cwd.path(), home.path())
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(message), "{args:?}: {stderr}");
    }
}

#[test]
fn run_sends_the_current_folder_and_needs_no_separator() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(cwd.path().join("app.js"), "console.log(1)\n").unwrap();
    fs::write(cwd.path().join("notes.txt"), "saved\n").unwrap();
    fs::write(cwd.path().join(".env"), "A=1\n").unwrap();
    let run = |dir: &std::path::Path, args: &[&str]| {
        command(dir, home.path())
            .arg("run")
            .args(args)
            .output()
            .unwrap()
    };
    for (args, files) in [
        (
            &["--dry-run", "npm", "test"][..],
            &["app.js", "notes.txt"][..],
        ),
        (
            &["--neon", "--dry-run", "npm ci && npm test"],
            &["app.js", "notes.txt"],
        ),
        (
            &["--dry-run", "--", "npm", "test"],
            &["app.js", "notes.txt"],
        ),
        // Flags after the command belong to the command.
        (
            &["--dry-run", "npm", "test", "--unknown"],
            &["app.js", "notes.txt"],
        ),
        (
            &["--dry-run", "--file", "app.js", "node", "app.js"],
            &["app.js"],
        ),
    ] {
        let output = run(cwd.path(), args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {stderr}");
        let preview: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            preview["snapshot_file_paths"],
            serde_json::json!(files),
            "{args:?}"
        );
    }
    let empty = tempfile::tempdir().unwrap();
    assert!(run(empty.path(), &["--dry-run", "ls"]).status.success());
    let help = run(cwd.path(), &["--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("airgap run"));
    for (dir, args, message) in [
        (cwd.path(), &["--neon"][..], "missing command"),
        (cwd.path(), &["--unknown", "ls"], "unknown option"),
        (cwd.path(), &["ls"], "no sandbox backend is selected"),
        (home.path(), &["--dry-run", "ls"], "home folder"),
    ] {
        let output = run(dir, args);
        assert!(!output.status.success(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(message), "{args:?}: {stderr}");
    }
    assert!(run(home.path(), &["--dry-run", "--dir", ".", "ls"])
        .status
        .success());
}

#[test]
fn setup_takes_editor_and_provider_names_without_dashes() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    for (args, message) in [
        (
            &["claude", "instabox", "--yes"][..],
            "npx -y airgap-mcp setup --provider instabox claude\n",
        ),
        (&["e2b", "docker"], "only one provider"),
        (&["--provider", "e2b", "docker"], "only one provider"),
        (&["windsurf"], "unknown setup option"),
    ] {
        let output = command(cwd.path(), home.path())
            .arg("setup")
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{args:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(message), "{args:?}: {error}");
    }
    assert!(is_empty(cwd.path()) && is_empty(home.path()));
}

#[test]
fn verify_receipt_checks_the_digest_and_reports_unsigned() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let mut receipt = airgap::receipt::Receipt {
        schema_version: 1,
        provider: "gmi".into(),
        created_at: "2026-01-01T00:00:00Z".into(),
        input_sha256: "a".repeat(64),
        output_sha256: "b".repeat(64),
        duration_ms: 12,
        provider_token_usage: None,
        failure_id: None,
        flaky: None,
        verdict: None,
        est_cost_usd: None,
        sha256: String::new(),
        signer: None,
        signature: None,
    };
    receipt.sha256 = airgap::receipt::fingerprint(&receipt).unwrap();
    let path = cwd.path().join("receipt.json");
    fs::write(&path, serde_json::to_string(&receipt).unwrap()).unwrap();

    let output = command(cwd.path(), home.path())
        .args(["verify-receipt", "--file"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Digest     verified"), "{stdout}");
    assert!(stdout.contains("Signature  unsigned"), "{stdout}");

    let help = command(cwd.path(), home.path())
        .args(["verify-receipt", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("PUBLIC key"));

    let big = cwd.path().join("big.json");
    fs::write(&big, "x".repeat(2 * 1024 * 1024 + 1)).unwrap();
    let output = command(cwd.path(), home.path())
        .args(["verify-receipt", "--file"])
        .arg(&big)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("2 MiB"));

    let output = command(cwd.path(), home.path())
        .args(["verify-receipt", "--file"])
        .arg(&path)
        .arg("--public-key")
        .arg("0".repeat(64))
        .output()
        .unwrap();
    assert!(!output.status.success());

    receipt.provider = "other".into();
    fs::write(&path, serde_json::to_string(&receipt).unwrap()).unwrap();
    let output = command(cwd.path(), home.path())
        .args(["verify-receipt", "--file"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
fn verify_pr_help_and_validation_do_not_start_network_work() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let help = command(cwd.path(), home.path())
        .args(["verify-pr", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("verify-pr --repo"));
    let missing = command(cwd.path(), home.path())
        .args(["verify-pr", "--repo", "owner/repo"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--pr is required"));
}

fn command_with_stdin(cwd: &std::path::Path, home: &std::path::Path) -> Command {
    let mut command = command(cwd, home);
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    command
}

#[test]
fn setup_names_the_word_it_does_not_know_but_never_something_like_a_key() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let error = |word: &str| {
        let output = command(cwd.path(), home.path())
            .args(["setup", word])
            .output()
            .unwrap();
        assert!(!output.status.success());
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    assert!(error("emacs").contains("unknown setup option 'emacs'"));
    assert!(error("--dry-run").contains("unknown setup option '--dry-run'"));
    let key = "ib_A1b2C3d4E5f6";
    let message = error(key);
    assert!(message.contains("unknown setup option"), "{message}");
    assert!(!message.contains(key), "{message}");
}

#[test]
fn doctor_does_not_fail_only_because_no_editor_is_registered() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let output = command(cwd.path(), home.path())
        .args(["doctor", "--offline"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("no airgap registration found"), "{stdout}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("1 check failed"),
        "only the missing sandbox provider counts: {stdout}"
    );
}
