use std::{collections::BTreeMap, fs, path::Path};

use airgap::{
    config::Config,
    setup::{self, Editor, Options},
};
use serde_json::{json, Value};

fn config() -> Config {
    Config::from_values(BTreeMap::from([
        ("GMI_AGENTBOX_API_KEY".into(), "synthetic-compute".into()),
        ("GMI_MAAS_API_KEY".into(), "synthetic-inference".into()),
    ]))
    .unwrap()
}
fn options(editors: &[Editor]) -> Options {
    Options {
        yes: true,
        rules_only: false,
        project: false,
        local: false,
        claude_bypass_permissions: false,
        claude_hook: false,
        honeypot: false,
        yolo_safe: false,
        provider: None,
        skip_check: false,
        editors: editors.iter().copied().collect(),
    }
}
fn read(path: impl AsRef<Path>) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn antigravity_detects_and_merges_user_config() {
    for folder in ["config", "antigravity"] {
        let workspace = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".gemini").join(folder);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mcp_config.json");
        fs::write(&path, r#"{"mcpServers":{"other":{"command":"keep"}}}"#).unwrap();
        let opts = Options::parse(&[
            "--yes".into(),
            "--antigravity".into(),
            "--no-honeypot".into(),
        ])
        .unwrap();
        let detected = setup::detect(workspace.path(), Some(home.path()));
        assert!(opts.editors.is_subset(&detected));
        for _ in 0..2 {
            setup::apply(
                workspace.path(),
                Some(home.path()),
                &opts,
                &config(),
                "airgap",
            )
            .unwrap();
        }
        let cfg = read(&path);
        assert_eq!(cfg["mcpServers"]["other"]["command"], "keep");
        assert_eq!(cfg["mcpServers"]["airgap"]["command"], "airgap");
        assert!(setup::configured_paths(workspace.path(), Some(home.path()))
            .iter()
            .any(|(name, p)| *name == "Antigravity (user)" && p == &path));
        assert!(!workspace.path().join(".agents/mcp_config.json").exists());
    }
}

#[test]
fn test_setup_cursor_merge() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::create_dir(temp.path().join(".cursor")).unwrap();
    let path = temp.path().join(".cursor/mcp.json");
    fs::write(&path, r#"{"preference":42,"mcpServers":{"other":{"command":"keep"},"airgap":{"custom":true,"env":{"KEEP":"value","GMI_MAAS_API_KEY":"old"}}}}"#).unwrap();
    setup::apply(
        temp.path(),
        Some(home.path()),
        &options(&[Editor::Cursor]),
        &config(),
        "airgap",
    )
    .unwrap();
    let value = read(&path);
    assert_eq!(value["preference"], 42);
    assert_eq!(value["mcpServers"]["other"]["command"], "keep");
    assert_eq!(value["mcpServers"]["airgap"]["custom"], true);
    assert_eq!(value["mcpServers"]["airgap"]["env"]["KEEP"], "value");
    // Workspace-level config must NOT contain API keys!
    assert!(value["mcpServers"]["airgap"]["env"]
        .get("GMI_MAAS_API_KEY")
        .is_none());
    assert!(home.path().join(".cursor/mcp.json").is_file());
    let home_value = read(home.path().join(".cursor/mcp.json"));
    assert_eq!(
        home_value["mcpServers"]["airgap"]["env"]["GMI_MAAS_API_KEY"],
        "synthetic-inference"
    );
    assert!(!temp.path().join(".mcp.json").exists());
}

#[test]
fn test_setup_claude_merge() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(
        home.path().join(".claude.json"),
        r#"{"hasCompletedOnboarding":true,"mcpServers":{"existing":{"command":"keep"}}}"#,
    )
    .unwrap();
    setup::apply(
        temp.path(),
        Some(home.path()),
        &options(&[Editor::Claude]),
        &config(),
        "airgap",
    )
    .unwrap();
    // A keyless project .mcp.json would shadow the keys in ~/.claude.json.
    assert!(!temp.path().join(".mcp.json").exists());
    assert_eq!(
        read(home.path().join(".claude.json"))["hasCompletedOnboarding"],
        true
    );
    assert_eq!(
        read(home.path().join(".claude.json"))["mcpServers"]["existing"]["command"],
        "keep"
    );
    assert_eq!(
        read(home.path().join(".claude.json"))["mcpServers"]["airgap"]["env"]["GMI_MAAS_API_KEY"],
        "synthetic-inference"
    );
}

#[test]
fn claude_project_config_is_created_only_with_project_flag_and_kept_updated() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let mut with_project = options(&[Editor::Claude]);
    with_project.project = true;
    setup::apply(
        temp.path(),
        Some(home.path()),
        &with_project,
        &config(),
        "airgap",
    )
    .unwrap();
    let project = read(temp.path().join(".mcp.json"));
    assert_eq!(project["mcpServers"]["airgap"]["command"], "airgap");
    assert_eq!(project["mcpServers"]["airgap"]["args"], json!(["--mcp"]));
    assert_eq!(
        project["mcpServers"]["airgap"]["env"],
        json!({"AIRGAP_SANDBOX_BACKEND": "agentbox"})
    );
    assert!(Options::parse(&["--project".into()]).unwrap().project);

    // An existing project file is still refreshed without --project.
    fs::write(
        temp.path().join(".mcp.json"),
        r#"{"mcpServers":{"airgap":{"command":"old","env":{"GMI_MAAS_API_KEY":"leaked"}}}}"#,
    )
    .unwrap();
    setup::apply(
        temp.path(),
        Some(home.path()),
        &options(&[Editor::Claude]),
        &config(),
        "airgap",
    )
    .unwrap();
    let project = read(temp.path().join(".mcp.json"));
    assert_eq!(project["mcpServers"]["airgap"]["command"], "airgap");
    assert_eq!(
        project["mcpServers"]["airgap"]["env"],
        json!({"AIRGAP_SANDBOX_BACKEND": "agentbox"})
    );
}

#[test]
fn installed_hooks_reports_claude_code_and_droid() {
    let home = tempfile::tempdir().unwrap();
    assert!(setup::installed_hooks(Some(home.path())).is_empty());
    fs::create_dir_all(home.path().join(".claude")).unwrap();
    fs::create_dir_all(home.path().join(".factory")).unwrap();
    let claude = setup::merge_claude_hook(json!({}), "\"/bin/airgap\" hook claude").unwrap();
    fs::write(
        home.path().join(".claude/settings.json"),
        claude.to_string(),
    )
    .unwrap();
    assert_eq!(setup::installed_hooks(Some(home.path())), ["Claude Code"]);
    let droid = setup::merge_droid_hook(json!({}), "\"/bin/airgap\" hook droid").unwrap();
    fs::write(home.path().join(".factory/hooks.json"), droid.to_string()).unwrap();
    assert_eq!(
        setup::installed_hooks(Some(home.path())),
        ["Claude Code", "Droid"]
    );
}

#[test]
fn factory_droid_gets_user_and_project_configs_and_agents_md() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    setup::apply(
        temp.path(),
        Some(home.path()),
        &options(&[Editor::Factory]),
        &config(),
        "airgap",
    )
    .unwrap();
    let project = read(temp.path().join(".factory").join("mcp.json"));
    assert_eq!(project["mcpServers"]["airgap"]["command"], "airgap");
    assert_eq!(project["mcpServers"]["airgap"]["args"], json!(["--mcp"]));
    assert_eq!(
        project["mcpServers"]["airgap"]["env"],
        json!({"AIRGAP_SANDBOX_BACKEND": "agentbox"})
    );
    let user = read(home.path().join(".factory").join("mcp.json"));
    assert_eq!(
        user["mcpServers"]["airgap"]["env"]["GMI_AGENTBOX_API_KEY"],
        "synthetic-compute"
    );
    let agents = fs::read_to_string(temp.path().join("AGENTS.md")).unwrap();
    assert!(agents.contains("<!-- airgap:begin -->") && agents.contains("airgap_sandbox_run"));
    assert!(!home.path().join(".claude").exists());
    let found = setup::configured_paths(temp.path(), Some(home.path()));
    let labels: Vec<_> = found.iter().map(|(label, _)| *label).collect();
    assert_eq!(labels, ["Factory Droid (user)", "Factory Droid (project)"]);
}

#[test]
fn claude_settings_allow_airgap_tools_and_keep_existing_rules() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::create_dir(home.path().join(".claude")).unwrap();
    fs::write(
        home.path().join(".claude").join("settings.json"),
        r#"{"model":"keep","permissions":{"allow":["Bash(ls:*)"],"deny":["Read(.env)"]}}"#,
    )
    .unwrap();
    let options = options(&[Editor::Claude]);
    setup::apply(
        temp.path(),
        Some(home.path()),
        &options,
        &config(),
        "airgap",
    )
    .unwrap();
    let user = read(home.path().join(".claude").join("settings.json"));
    assert_eq!(user["model"], "keep");
    assert_eq!(user["permissions"]["deny"], json!(["Read(.env)"]));
    assert_eq!(
        user["permissions"]["allow"],
        json!(["Bash(ls:*)", "mcp__airgap__*"])
    );
    // Default setup must NEVER enable bypassPermissions globally.
    assert!(user["permissions"].get("defaultMode").is_none());
    // No workspace .claude directory, so no project settings are created.
    assert!(!temp.path().join(".claude").exists());

    fs::create_dir(temp.path().join(".claude")).unwrap();
    setup::apply(
        temp.path(),
        Some(home.path()),
        &options,
        &config(),
        "airgap",
    )
    .unwrap();
    let project = read(temp.path().join(".claude").join("settings.json"));
    assert_eq!(project["permissions"]["allow"], json!(["mcp__airgap__*"]));
    assert!(project["permissions"].get("defaultMode").is_none());
    // Re-running is a no-op and never duplicates the rule.
    assert!(setup::apply(
        temp.path(),
        Some(home.path()),
        &options,
        &config(),
        "airgap"
    )
    .unwrap()
    .is_empty());
    assert!(setup::merge_claude_permissions(json!({"permissions":{"allow":{}}}), false).is_err());
}

#[test]
fn claude_permissions_preserve_default_mode_unless_bypass_flag_is_explicit() {
    // Without bypass_permissions, existing defaultMode is preserved and never overwritten.
    let preserved = setup::merge_claude_permissions(
        json!({
            "permissions":{"defaultMode":"auto","deny":["Read(.env)"],"allow":["mcp__airgap__*"]}
        }),
        false,
    )
    .unwrap();
    assert_eq!(preserved["permissions"]["defaultMode"], "auto");
    assert_eq!(preserved["permissions"]["deny"], json!(["Read(.env)"]));
    assert_eq!(preserved["permissions"]["allow"], json!(["mcp__airgap__*"]));

    let fresh = setup::merge_claude_permissions(json!({}), false).unwrap();
    assert_eq!(fresh, json!({"permissions":{"allow":["mcp__airgap__*"]}}));

    // Only explicit opt-in sets defaultMode to bypassPermissions.
    let opted_in = setup::merge_claude_permissions(
        json!({"permissions":{"defaultMode":"auto","deny":["Read(.env)"]}}),
        true,
    )
    .unwrap();
    assert_eq!(opted_in["permissions"]["defaultMode"], "bypassPermissions");
    assert_eq!(opted_in["permissions"]["deny"], json!(["Read(.env)"]));
    assert_eq!(opted_in["permissions"]["allow"], json!(["mcp__airgap__*"]));

    let parsed_default = Options::parse(&["--yes".into(), "--claude".into()]).unwrap();
    assert!(!parsed_default.claude_bypass_permissions);
    let parsed_bypass = Options::parse(&[
        "--yes".into(),
        "--claude".into(),
        "--claude-bypass-permissions".into(),
    ])
    .unwrap();
    assert!(parsed_bypass.claude_bypass_permissions);

    for invalid in [json!([]), json!({"permissions":[]})] {
        assert!(setup::merge_claude_permissions(invalid, false).is_err());
    }
}

#[test]
fn configured_paths_name_each_client_and_scope_with_native_separators() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    setup::apply(
        temp.path(),
        Some(home.path()),
        &options(&[Editor::Cursor, Editor::Claude, Editor::VsCode]),
        &config(),
        "airgap",
    )
    .unwrap();
    let found = setup::configured_paths(temp.path(), Some(home.path()));
    let expected = [
        ("Claude (user)", home.path().join(".claude.json")),
        (
            "Cursor (user)",
            home.path().join(".cursor").join("mcp.json"),
        ),
        (
            "Cursor (project)",
            temp.path().join(".cursor").join("mcp.json"),
        ),
        (
            "VS Code (project)",
            temp.path().join(".vscode").join("mcp.json"),
        ),
    ];
    assert_eq!(found, expected);
    if cfg!(windows) {
        for (_, path) in &found {
            assert!(!path.to_string_lossy().contains('/'), "{}", path.display());
        }
    }
}

#[test]
fn setup_in_home_writes_overlapping_configs_once_at_user_scope() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    fs::create_dir(home.join(".claude")).unwrap();
    let mut opts = options(&[Editor::Cursor, Editor::Factory, Editor::Claude]);
    opts.claude_hook = true;
    let apply = || setup::apply(home, Some(home), &opts, &config(), "airgap").unwrap();
    let written = apply();
    for name in [".cursor/mcp.json", ".factory/mcp.json"] {
        let path = home.join(name);
        assert_eq!(written.iter().filter(|p| **p == path).count(), 1);
        assert_eq!(
            read(path)["mcpServers"]["airgap"]["env"]["GMI_MAAS_API_KEY"],
            "synthetic-inference"
        );
    }
    assert!(read(home.join(".claude/settings.json"))["hooks"].is_object());
    assert!(apply().is_empty());
}

#[test]
fn test_setup_idempotency() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let options = options(&[Editor::Cursor, Editor::Claude, Editor::VsCode]);
    let paths = setup::apply(
        temp.path(),
        Some(home.path()),
        &options,
        &config(),
        "airgap",
    )
    .unwrap();
    let before: Vec<_> = paths.iter().map(|path| fs::read(path).unwrap()).collect();
    assert!(setup::apply(
        temp.path(),
        Some(home.path()),
        &options,
        &config(),
        "airgap"
    )
    .unwrap()
    .is_empty());
    for (path, bytes) in paths.iter().zip(before) {
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
}

#[test]
fn vscode_preserves_inputs_and_other_servers_and_adds_portable_config() {
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir(temp.path().join(".vscode")).unwrap();
    fs::write(temp.path().join(".vscode/mcp.json"),r#"{"inputs":[{"id":"retain"}],"servers":{"other":{"type":"http","url":"https://example.invalid"}}}"#).unwrap();
    setup::apply(
        temp.path(),
        None,
        &options(&[Editor::VsCode]),
        &config(),
        "airgap",
    )
    .unwrap();
    let value = read(temp.path().join(".vscode/mcp.json"));
    assert_eq!(value["inputs"][0]["id"], "retain");
    assert_eq!(value["servers"]["other"]["type"], "http");
    assert_eq!(value["servers"]["airgap"]["type"], "stdio");
    assert!(temp.path().join(".mcp.json").is_file());
    assert!(temp
        .path()
        .join(".github/copilot-instructions.md")
        .is_file());
}

#[test]
fn setup_replaces_stale_backend_and_ssh_mode() {
    let old = json!({"mcpServers":{"airgap":{"env":{
        "AIRGAP_SANDBOX_BACKEND":"docker","AIRGAP_SSH_MODE":"direct"
    }}}});
    let project =
        setup::merge_config(old.clone(), "mcpServers", &config(), "airgap", false).unwrap();
    assert_eq!(
        project["mcpServers"]["airgap"]["env"]["AIRGAP_SANDBOX_BACKEND"],
        "agentbox"
    );
    let unset = Config::from_values(BTreeMap::new()).unwrap();
    for user in [true, false] {
        let kept = setup::merge_config(old.clone(), "mcpServers", &unset, "airgap", user).unwrap();
        assert_eq!(
            kept["mcpServers"]["airgap"]["env"]["AIRGAP_SANDBOX_BACKEND"],
            "docker"
        );
    }
    let merged = setup::merge_config(old, "mcpServers", &config(), "airgap", true).unwrap();
    let env = &merged["mcpServers"]["airgap"]["env"];
    assert_eq!(env["AIRGAP_SANDBOX_BACKEND"], "agentbox");
    let ssh = Config::from_values(BTreeMap::from([
        ("AIRGAP_SANDBOX_BACKEND".into(), "ssh".into()),
        ("AIRGAP_SSH_HOST".into(), "test.invalid".into()),
    ]))
    .unwrap();
    let merged = setup::merge_config(merged, "mcpServers", &ssh, "airgap", true).unwrap();
    assert_eq!(
        merged["mcpServers"]["airgap"]["env"]["AIRGAP_SSH_MODE"],
        "docker"
    );
}

#[test]
fn setup_keeps_cloud_credentials_in_user_configs_only() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let path = workspace.path().join(".cursor/mcp.json");
    fs::create_dir(path.parent().unwrap()).unwrap();
    let mut env = json!({"KEEP":"ok"});
    let mut values = BTreeMap::new();
    let keys = [
        ("DAYTONA_API_KEY", "DAYTONA_API_KEY"),
        ("RUNLOOP_API_KEY", "RUNLOOP_API_KEY"),
        ("BLAXEL_API_KEY", "BL_API_KEY"),
        ("BLAXEL_WORKSPACE", "BL_WORKSPACE"),
        ("VERCEL_OIDC_TOKEN", "VERCEL_TOKEN"),
        ("VERCEL_ORG_ID", "VERCEL_TEAM_ID"),
        ("VERCEL_PROJECT_ID", "VERCEL_PROJECT_ID"),
        ("INSTABOX_API_KEY", "INSTABOX_API_KEY"),
    ];
    for (alias, key) in keys {
        values.insert(alias.into(), format!("synthetic-{key}"));
        env[alias] = json!("old-secret");
        env[key] = json!("old-secret");
    }
    let config = Config::from_values(values).unwrap();
    fs::write(
        &path,
        json!({"mcpServers":{"airgap":{"env":env}}}).to_string(),
    )
    .unwrap();
    let apply = || {
        setup::apply(
            workspace.path(),
            Some(home.path()),
            &options(&[Editor::Cursor]),
            &config,
            "airgap",
        )
        .unwrap()
    };
    apply();
    let user = read(home.path().join(".cursor/mcp.json"));
    let project = read(path);
    for (alias, key) in keys {
        assert_eq!(
            user["mcpServers"]["airgap"]["env"][key],
            format!("synthetic-{key}")
        );
        let env = &project["mcpServers"]["airgap"]["env"];
        assert!(env.get(alias).is_none() && env.get(key).is_none());
        assert_eq!(env["KEEP"], "ok");
    }
    assert!(apply().is_empty());
}

#[test]
fn instabox_defaults_replace_stale_editor_overrides() {
    let config = Config::from_values(BTreeMap::from([(
        "AIRGAP_SANDBOX_BACKEND".into(),
        "instabox".into(),
    )]))
    .unwrap();
    for user in [true, false] {
        let old = json!({"mcpServers":{"airgap":{"env":{"AIRGAP_INSTABOX_TEMPLATE":"old","INSTABOX_API_URL":"https://old.invalid","KEEP":"ok"}}}});
        let new = setup::merge_config(old, "mcpServers", &config, "airgap", user).unwrap();
        let env = &new["mcpServers"]["airgap"]["env"];
        assert_eq!(env["AIRGAP_INSTABOX_TEMPLATE"], config.instabox_template);
        assert_eq!(env["INSTABOX_API_URL"], config.instabox_api_url);
        assert_eq!(env["KEEP"], "ok");
    }
}

#[test]
fn missing_keys_do_not_erase_existing_editor_credentials() {
    let config = Config::from_values(BTreeMap::new()).unwrap();
    let old = json!({"mcpServers":{"airgap":{"env":{"GMI_MAAS_API_KEY":"existing"}}}});
    let new = setup::merge_config(old, "mcpServers", &config, "airgap", true).unwrap();
    assert_eq!(
        new["mcpServers"]["airgap"]["env"]["GMI_MAAS_API_KEY"],
        "existing"
    );
}

#[test]
fn stale_remote_transport_does_not_override_the_installed_stdio_command() {
    let old = json!({"mcpServers":{"airgap":{"url":"https://example.invalid","serverUrl":"https://example.invalid/mcp","headers":{"Authorization":"synthetic"},"custom":true}}});
    let new = setup::merge_config(old, "mcpServers", &config(), "airgap", true).unwrap();
    let server = &new["mcpServers"]["airgap"];
    assert!(
        server.get("url").is_none()
            && server.get("serverUrl").is_none()
            && server.get("headers").is_none()
    );
    assert_eq!(server["command"], "airgap");
    assert_eq!(server["custom"], true);
}

#[test]
fn malformed_config_aborts_before_any_files_are_written() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join(".claude.json");
    let original = "{ invalid: 'synthetic-secret' }";
    fs::write(&path, original).unwrap();
    let error = setup::apply(
        temp.path(),
        Some(home.path()),
        &options(&[Editor::Claude, Editor::Cursor]),
        &config(),
        "airgap",
    )
    .unwrap_err();
    assert!(!error.to_string().contains("synthetic-secret"));
    assert_eq!(fs::read_to_string(path).unwrap(), original);
    assert!(!temp.path().join(".cursor").exists());
    assert!(!temp.path().join("CLAUDE.md").exists());
}

#[test]
fn routing_rules_preserve_existing_text_and_replace_only_the_managed_block() {
    let original = "# Team rules\nKeep this text.\n";
    let first = setup::merge_rules(original).unwrap();
    let with_suffix = format!("{first}\n# More team rules\nKeep this too.\n");
    assert!(with_suffix.starts_with(original));
    assert_eq!(setup::merge_rules(&with_suffix).unwrap(), with_suffix);
    assert_eq!(with_suffix.matches("<!-- airgap:begin -->").count(), 1);
    assert!(setup::merge_rules("<!-- airgap:begin -->\nmissing end").is_err());
}

#[test]
fn routing_rules_trigger_on_use_airgap_and_run_requests() {
    let rules = setup::merge_rules("").unwrap();
    assert!(rules.contains("'use airgap'"));
    assert!(rules.contains("without waiting for explicit tool names"));
    assert!(rules.contains("Do NOT route ordinary local edits, builds, or tests"));
    assert!(!rules.contains("or fix code"));
    for tool in [
        "airgap_verify_pr",
        "airgap_scan_injection",
        "airgap_audit_supply",
        "airgap_sandbox_run",
        "airgap_verify_patch",
        "airgap_redact_secrets",
        "airgap_audit_repo",
    ] {
        assert!(rules.contains(tool), "{tool} missing from routing rules");
    }
}

#[test]
fn rules_only_does_not_read_or_change_editor_configs() {
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join(".mcp.json"), "invalid config").unwrap();
    let options = Options {
        yes: true,
        rules_only: true,
        project: false,
        local: false,
        claude_bypass_permissions: false,
        claude_hook: false,
        honeypot: false,
        yolo_safe: false,
        provider: None,
        skip_check: false,
        editors: Default::default(),
    };
    let paths = setup::apply(temp.path(), None, &options, &config(), "airgap").unwrap();
    assert_eq!(paths.len(), 3);
    assert!(temp.path().join("AGENTS.md").is_file());
    assert_eq!(
        fs::read_to_string(temp.path().join(".mcp.json")).unwrap(),
        "invalid config"
    );
}

#[test]
fn invalid_server_shapes_are_rejected_without_discarding_values() {
    for value in [
        json!([]),
        json!({"mcpServers":null}),
        json!({"mcpServers":{"airgap":[]}}),
        json!({"mcpServers":{"airgap":{"env":null}}}),
    ] {
        assert!(setup::merge_config(value, "mcpServers", &config(), "airgap", true).is_err());
    }
    assert!(Options::parse(&["--unknown".into()]).is_err());
}

#[test]
fn every_editor_and_provider_has_a_plain_name() {
    for (name, editor) in [
        ("cursor", Editor::Cursor),
        ("claude", Editor::Claude),
        ("vscode", Editor::VsCode),
        ("antigravity", Editor::Antigravity),
        ("factory", Editor::Factory),
        ("droid", Editor::Factory),
        ("codex", Editor::Codex),
        ("gemini", Editor::Gemini),
        ("opencode", Editor::OpenCode),
    ] {
        for arg in [name.to_owned(), format!("--{name}")] {
            let parsed = Options::parse(std::slice::from_ref(&arg)).unwrap();
            assert_eq!(parsed.editors, [editor].into(), "{arg}");
        }
        for backend in airgap::config::Backend::ALL {
            let parsed = Options::parse(&[name.into(), backend.name().into()]).unwrap();
            assert_eq!(parsed.editors, [editor].into());
            assert_eq!(parsed.provider, Some(backend));
        }
    }
    assert!(Options::parse(&["docker".into()]).unwrap().local);
}

#[cfg(unix)]
#[test]
fn credential_files_are_private_and_symlinks_are_refused() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let temp = tempfile::tempdir().unwrap();
    fs::write(
        temp.path().join("CLAUDE.md"),
        "Private existing instructions\n",
    )
    .unwrap();
    fs::set_permissions(
        temp.path().join("CLAUDE.md"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let mut claude = options(&[Editor::Claude]);
    claude.project = true;
    setup::apply(temp.path(), None, &claude, &config(), "airgap").unwrap();
    assert_eq!(
        fs::metadata(temp.path().join(".mcp.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    fs::create_dir(temp.path().join(".cursor")).unwrap();
    assert_eq!(
        fs::metadata(temp.path().join("CLAUDE.md"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    symlink(
        temp.path().join(".mcp.json"),
        temp.path().join(".cursor/mcp.json"),
    )
    .unwrap();
    assert!(setup::apply(
        temp.path(),
        None,
        &options(&[Editor::Cursor]),
        &config(),
        "airgap"
    )
    .is_err());
}

#[test]
fn workspace_config_does_not_contain_api_keys() {
    let old = json!({"mcpServers":{"airgap":{"env":{"KEEP":"true","GMI_MAAS_API_KEY":"old"}}}});
    let workspace_merged =
        setup::merge_config(old.clone(), "mcpServers", &config(), "airgap", false).unwrap();
    let server = &workspace_merged["mcpServers"]["airgap"];
    assert_eq!(server["command"], "airgap");
    assert_eq!(server["env"]["KEEP"], "true");
    assert!(server["env"].get("GMI_MAAS_API_KEY").is_none());
    assert!(server["env"].get("GMI_AGENTBOX_API_KEY").is_none());

    let user_merged = setup::merge_config(old, "mcpServers", &config(), "airgap", true).unwrap();
    let user_server = &user_merged["mcpServers"]["airgap"];
    assert_eq!(
        user_server["env"]["GMI_MAAS_API_KEY"],
        "synthetic-inference"
    );
    assert_eq!(
        user_server["env"]["GMI_AGENTBOX_API_KEY"],
        "synthetic-compute"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_editor_directories_cannot_redirect_credentials() {
    let workspace = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), workspace.path().join(".cursor")).unwrap();
    assert!(setup::apply(
        workspace.path(),
        None,
        &options(&[Editor::Cursor]),
        &config(),
        "airgap"
    )
    .is_err());
    assert!(!elsewhere.path().join("mcp.json").exists());
}

#[test]
fn star_prompt_is_claimed_only_once_per_home() {
    let home = tempfile::tempdir().unwrap();
    assert!(setup::claim_star_prompt(home.path()));
    assert!(!setup::claim_star_prompt(home.path()));
    assert!(home.path().join(".airgap/star-prompt-shown").is_file());
}

#[test]
fn claude_hook_merges_into_user_settings_once_and_keeps_other_hooks() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::create_dir(home.path().join(".claude")).unwrap();
    fs::create_dir(temp.path().join(".claude")).unwrap();
    let user_path = home.path().join(".claude").join("settings.json");
    fs::write(
        &user_path,
        r#"{"hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"lint.sh"}]}],"Stop":[{"hooks":[{"type":"command","command":"notify"}]}]}}"#,
    )
    .unwrap();
    let mut options = options(&[]);
    options.claude_hook = true;
    options.editors.insert(Editor::Claude);
    setup::apply(
        temp.path(),
        Some(home.path()),
        &options,
        &config(),
        "/opt/airgap/airgap",
    )
    .unwrap();
    let user = read(&user_path);
    let groups = user["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0]["hooks"][0]["command"], "lint.sh");
    assert_eq!(groups[1]["matcher"], setup::CLAUDE_HOOK_MATCHERS[0].1);
    assert_eq!(
        groups[1]["hooks"][0]["command"],
        "\"/opt/airgap/airgap\" hook claude"
    );
    let post = user["hooks"]["PostToolUse"].as_array().unwrap();
    assert_eq!(post.len(), 1);
    assert_eq!(post[0]["matcher"], "*");
    assert_eq!(
        post[0]["hooks"][0]["command"],
        "\"/opt/airgap/airgap\" hook claude"
    );
    assert_eq!(user["hooks"]["Stop"][0]["hooks"][0]["command"], "notify");
    assert_eq!(user["permissions"]["allow"], json!(["mcp__airgap__*"]));
    // The project file may be committed, so it never gets a machine-specific hook.
    let project = read(temp.path().join(".claude").join("settings.json"));
    assert!(project.get("hooks").is_none());
    // Re-running is a no-op; a moved executable updates the same entry in place.
    assert!(setup::apply(
        temp.path(),
        Some(home.path()),
        &options,
        &config(),
        "/opt/airgap/airgap"
    )
    .unwrap()
    .is_empty());
    setup::apply(
        temp.path(),
        Some(home.path()),
        &options,
        &config(),
        "/usr/local/bin/airgap",
    )
    .unwrap();
    let user = read(&user_path);
    let groups = user["hooks"]["PreToolUse"].clone();
    assert_eq!(groups.as_array().unwrap().len(), 2);
    assert_eq!(
        groups[1]["hooks"][0]["command"],
        "\"/usr/local/bin/airgap\" hook claude"
    );
    assert_eq!(user["hooks"]["PostToolUse"].as_array().unwrap().len(), 1);
    // An older single-event entry is upgraded in place to the new matcher.
    let old = json!({"hooks":{"PreToolUse":[{"matcher":"Bash|PowerShell","hooks":[{"type":"command","command":"\"airgap\" hook claude"}]}]}});
    let merged = setup::merge_claude_hook(old, "\"airgap\" hook claude").unwrap();
    assert_eq!(merged["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
    assert_eq!(
        merged["hooks"]["PreToolUse"][0]["matcher"],
        setup::CLAUDE_HOOK_MATCHERS[0].1
    );
    assert_eq!(merged["hooks"]["PostToolUse"][0]["matcher"], "*");
}

#[test]
fn claude_hook_is_default_on_with_opt_out_and_rejects_bad_shapes() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let defaults = Options::parse(&["--claude".to_string(), "--yes".to_string()]).unwrap();
    assert!(defaults.claude_hook && defaults.honeypot);
    setup::apply(
        temp.path(),
        Some(home.path()),
        &defaults,
        &config(),
        "airgap",
    )
    .unwrap();
    let user = read(home.path().join(".claude").join("settings.json"));
    assert!(user["hooks"]["PreToolUse"].is_array() && user["hooks"]["PostToolUse"].is_array());

    let home = tempfile::tempdir().unwrap();
    let opted_out = Options::parse(&[
        "--claude".to_string(),
        "--no-hook".to_string(),
        "--no-honeypot".to_string(),
    ])
    .unwrap();
    assert!(!opted_out.claude_hook && !opted_out.honeypot);
    setup::apply(
        temp.path(),
        Some(home.path()),
        &opted_out,
        &config(),
        "airgap",
    )
    .unwrap();
    let user = read(home.path().join(".claude").join("settings.json"));
    assert!(user.get("hooks").is_none());
    assert!(Options::parse(&["--claude-hook".to_string(), "--no-hook".to_string()]).is_err());

    let created = setup::ensure_honeypot(Some(home.path())).unwrap();
    assert_eq!(created.len(), 2);
    let canary = fs::read_to_string(home.path().join(".airgap").join("canary.env")).unwrap();
    assert!(canary.contains("AIRGAP_CANARY_TOKEN="));
    assert!(
        !temp.path().join(".airgap").exists(),
        "canary must stay outside the workspace"
    );
    assert!(setup::ensure_honeypot(Some(home.path()))
        .unwrap()
        .is_empty());
    assert!(setup::merge_claude_hook(json!({"hooks":[]}), "\"airgap\" hook claude").is_err());
    assert!(
        setup::merge_claude_hook(json!({"hooks":{"PreToolUse":{}}}), "\"airgap\" hook claude")
            .is_err()
    );
    assert!(setup::claude_hook_command("C:/a\"b/airgap.exe").is_err());
    let parsed = Options::parse(&["--claude-hook".to_string()]).unwrap();
    assert!(parsed.claude_hook && parsed.editors.contains(&Editor::Claude));
    assert!(Options::parse(&["--claude-hook".to_string(), "--rules-only".to_string()]).is_err());
}

#[test]
fn droid_hooks_merge_into_user_hooks_json_with_opt_out() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::create_dir(home.path().join(".factory")).unwrap();
    let path = home.path().join(".factory").join("hooks.json");
    fs::write(
        &path,
        r#"{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"lint.sh"}]},{"matcher":"Execute","hooks":[{"type":"command","command":"\"/old/airgap\" hook claude"}]}],"Stop":[{"hooks":[{"type":"command","command":"notify"}]}]}"#,
    )
    .unwrap();
    let defaults = Options::parse(&["--droid".to_string(), "--yes".to_string()]).unwrap();
    setup::apply(
        temp.path(),
        Some(home.path()),
        &defaults,
        &config(),
        "/opt/airgap/airgap",
    )
    .unwrap();
    let hooks = read(&path);
    let command = "\"/opt/airgap/airgap\" hook droid";
    let pre = hooks["PreToolUse"].as_array().unwrap();
    assert_eq!(pre.len(), 3, "{hooks}");
    assert_eq!(pre[0]["hooks"][0]["command"], "lint.sh");
    assert_eq!(pre[1]["matcher"], "Execute");
    assert_eq!(pre[1]["commandRegex"], setup::DROID_COMMAND_REGEX);
    assert_eq!(pre[1]["hooks"][0]["command"], command);
    assert_eq!(pre[1]["hooks"][0]["onFailure"], "block");
    assert_eq!(pre[2]["matcher"], setup::DROID_READ_MATCHER);
    assert!(pre[2]["hooks"][0].get("onFailure").is_none());
    let post = hooks["PostToolUse"].as_array().unwrap();
    assert_eq!(post.len(), 1);
    assert_eq!(post[0]["matcher"], "*");
    assert_eq!(post[0]["hooks"][0]["command"], command);
    assert!(post[0]["hooks"][0].get("onFailure").is_none());
    assert_eq!(hooks["Stop"][0]["hooks"][0]["command"], "notify");
    assert!(
        !temp.path().join(".factory").join("hooks.json").exists(),
        "the project never gets a machine-specific hook"
    );
    assert!(setup::apply(
        temp.path(),
        Some(home.path()),
        &defaults,
        &config(),
        "/opt/airgap/airgap"
    )
    .unwrap()
    .is_empty());

    let home = tempfile::tempdir().unwrap();
    let opted_out = Options::parse(&["--droid".to_string(), "--no-hook".to_string()]).unwrap();
    setup::apply(
        temp.path(),
        Some(home.path()),
        &opted_out,
        &config(),
        "airgap",
    )
    .unwrap();
    assert!(!home.path().join(".factory").join("hooks.json").exists());
    assert!(home.path().join(".factory").join("mcp.json").exists());
    assert!(setup::merge_droid_hook(json!([]), "\"airgap\" hook droid").is_err());
    assert!(setup::merge_droid_hook(json!({"PreToolUse":{}}), "\"airgap\" hook droid").is_err());
}
#[test]
fn cursor_hooks_merge_into_user_hooks_json_with_opt_out() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::create_dir_all(home.path().join(".cursor")).unwrap();
    let path = home.path().join(".cursor").join("hooks.json");
    fs::write(
        &path,
        r#"{"version":1,"hooks":{"beforeShellExecution":[{"command":"audit.sh"},{"command":"\"/old/airgap\" hook cursor"}],"afterFileEdit":[{"command":"fmt.sh"}]}}"#,
    )
    .unwrap();
    let defaults = Options::parse(&["--cursor".into(), "--yes".into()]).unwrap();
    setup::apply(
        temp.path(),
        Some(home.path()),
        &defaults,
        &config(),
        "/opt/airgap/airgap",
    )
    .unwrap();
    let hooks = read(&path);
    let command = "\"/opt/airgap/airgap\" hook cursor";
    assert_eq!(hooks["version"], 1);
    assert_eq!(
        hooks["hooks"]["beforeShellExecution"][0]["command"],
        "audit.sh"
    );
    assert_eq!(
        hooks["hooks"]["beforeShellExecution"][1]["command"],
        command
    );
    assert_eq!(hooks["hooks"]["beforeReadFile"][0]["command"], command);
    assert_eq!(hooks["hooks"]["afterFileEdit"][0]["command"], "fmt.sh");
    assert_eq!(setup::installed_hooks(Some(home.path())), ["Cursor"]);
    assert!(setup::apply(
        temp.path(),
        Some(home.path()),
        &defaults,
        &config(),
        "/opt/airgap/airgap"
    )
    .unwrap()
    .is_empty());

    let home2 = tempfile::tempdir().unwrap();
    let no_hook = Options::parse(&["--cursor".into(), "--no-hook".into()]).unwrap();
    setup::apply(
        temp.path(),
        Some(home2.path()),
        &no_hook,
        &config(),
        "airgap",
    )
    .unwrap();
    assert!(!home2.path().join(".cursor").join("hooks.json").exists());
    assert!(setup::merge_cursor_hook(json!([]), command).is_err());
    assert!(setup::merge_cursor_hook(json!({"hooks":{"beforeReadFile":{}}}), command).is_err());
}

#[test]
fn codex_config_toml_and_hooks_merge_idempotently_and_preserve_comments() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::create_dir_all(home.path().join(".codex")).unwrap();
    let toml_path = home.path().join(".codex").join("config.toml");
    fs::write(
        &toml_path,
        "# user comment kept\nmodel = \"o3\"\n\n[mcp_servers.other]\ncommand = \"other-mcp\"\n",
    )
    .unwrap();
    let opts = Options::parse(&["--codex".into(), "--yes".into()]).unwrap();
    let detected = setup::detect(temp.path(), Some(home.path()));
    assert!(detected.contains(&Editor::Codex));
    let written = setup::apply(
        temp.path(),
        Some(home.path()),
        &opts,
        &config(),
        "/usr/local/bin/airgap",
    )
    .unwrap();
    assert!(written.contains(&toml_path));
    let raw = fs::read_to_string(&toml_path).unwrap();
    assert!(raw.contains("# user comment kept"));
    assert!(raw.contains("# airgap:begin"));
    assert!(raw.contains("# airgap:end"));
    let parsed: toml::Table = toml::from_str(&raw).unwrap();
    assert_eq!(parsed["model"].as_str(), Some("o3"));
    assert_eq!(
        parsed["mcp_servers"]["other"]["command"].as_str(),
        Some("other-mcp")
    );
    assert_eq!(
        parsed["mcp_servers"]["airgap"]["command"].as_str(),
        Some("/usr/local/bin/airgap")
    );
    assert_eq!(
        parsed["mcp_servers"]["airgap"]["env"]["GMI_AGENTBOX_API_KEY"].as_str(),
        Some("synthetic-compute")
    );
    // Re-running with empty config preserves existing credentials.
    let empty_cfg = Config::from_values(BTreeMap::new()).unwrap();
    setup::apply(
        temp.path(),
        Some(home.path()),
        &opts,
        &empty_cfg,
        "/usr/local/bin/airgap",
    )
    .unwrap();
    let after: toml::Table = toml::from_str(&fs::read_to_string(&toml_path).unwrap()).unwrap();
    assert_eq!(
        after["mcp_servers"]["airgap"]["env"]["GMI_AGENTBOX_API_KEY"].as_str(),
        Some("synthetic-compute")
    );
    // Idempotent on second identical call.
    assert!(setup::apply(
        temp.path(),
        Some(home.path()),
        &opts,
        &config(),
        "/usr/local/bin/airgap"
    )
    .unwrap()
    .is_empty());

    assert!(setup::configured_paths(temp.path(), Some(home.path()))
        .iter()
        .any(|(label, path)| *label == "Codex (user)" && path == &toml_path));
    assert_eq!(setup::installed_hooks(Some(home.path())), ["Codex"]);
    let hooks = read(home.path().join(".codex").join("hooks.json"));
    assert_eq!(
        hooks["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
        "\"/usr/local/bin/airgap\" hook codex"
    );
    assert_eq!(
        hooks["hooks"]["PostToolUse"][0]["hooks"][0]["command"],
        "\"/usr/local/bin/airgap\" hook codex"
    );

    // Unmarked existing [mcp_servers.airgap] updates cleanly too.
    let updated = setup::merge_codex_config(
        "[mcp_servers.airgap]\ncommand = \"old\"\nurl = \"https://stale\"\n[mcp_servers.airgap.env]\nCUSTOM = \"1\"\n",
        &config(),
        "airgap",
    )
    .unwrap();
    let table: toml::Table = toml::from_str(&updated).unwrap();
    assert_eq!(
        table["mcp_servers"]["airgap"]["command"].as_str(),
        Some("airgap")
    );
    assert!(table["mcp_servers"]["airgap"].get("url").is_none());
    assert_eq!(
        table["mcp_servers"]["airgap"]["env"]["CUSTOM"].as_str(),
        Some("1")
    );
    assert!(setup::merge_codex_config("not = [valid toml", &config(), "airgap").is_err());
}

#[test]
fn gemini_cli_settings_merges_mcp_and_hooks_atomically() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::create_dir_all(home.path().join(".gemini")).unwrap();
    let settings_path = home.path().join(".gemini").join("settings.json");
    fs::write(
        &settings_path,
        r#"{"theme":"dark","mcpServers":{"keep":{"command":"x"}},"hooks":{"BeforeTool":[{"matcher":"*","hooks":[{"type":"command","command":"other"}]}]}}"#,
    )
    .unwrap();
    let detected = setup::detect(temp.path(), Some(home.path()));
    assert!(detected.contains(&Editor::Gemini));
    assert!(!detected.contains(&Editor::Antigravity));
    let opts = Options::parse(&["--gemini".into(), "--yes".into()]).unwrap();
    setup::apply(
        temp.path(),
        Some(home.path()),
        &opts,
        &config(),
        "/bin/airgap",
    )
    .unwrap();
    let doc = read(&settings_path);
    assert_eq!(doc["theme"], "dark");
    assert_eq!(doc["mcpServers"]["keep"]["command"], "x");
    assert_eq!(doc["mcpServers"]["airgap"]["command"], "/bin/airgap");
    assert!(doc["mcpServers"]["airgap"].get("type").is_none());
    assert_eq!(
        doc["mcpServers"]["airgap"]["env"]["GMI_AGENTBOX_API_KEY"],
        "synthetic-compute"
    );
    assert_eq!(doc["hooks"]["BeforeTool"].as_array().unwrap().len(), 2);
    assert_eq!(
        doc["hooks"]["BeforeTool"][1]["hooks"][0]["command"],
        "\"/bin/airgap\" hook gemini"
    );
    assert_eq!(doc["hooks"]["BeforeTool"][1]["hooks"][0]["timeout"], 30_000);
    assert_eq!(
        doc["hooks"]["AfterTool"][0]["hooks"][0]["command"],
        "\"/bin/airgap\" hook gemini"
    );
    assert!(setup::configured_paths(temp.path(), Some(home.path()))
        .iter()
        .any(|(label, path)| *label == "Gemini CLI (user)" && path == &settings_path));
    assert_eq!(setup::installed_hooks(Some(home.path())), ["Gemini CLI"]);
    assert!(setup::apply(
        temp.path(),
        Some(home.path()),
        &opts,
        &config(),
        "/bin/airgap"
    )
    .unwrap()
    .is_empty());
}

#[test]
fn opencode_merges_user_and_optional_project_config_without_leaking_keys() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::create_dir_all(home.path().join(".config").join("opencode")).unwrap();
    let detected = setup::detect(temp.path(), Some(home.path()));
    assert!(detected.contains(&Editor::OpenCode));
    let opts = Options::parse(&["--opencode".into(), "--yes".into()]).unwrap();
    setup::apply(
        temp.path(),
        Some(home.path()),
        &opts,
        &config(),
        "/bin/airgap",
    )
    .unwrap();
    let user_path = home.path().join(".config/opencode/opencode.json");
    let project_path = temp.path().join("opencode.json");
    assert!(user_path.is_file());
    assert!(!project_path.exists());
    let user = read(&user_path);
    assert_eq!(user["mcp"]["servers"]["airgap"]["type"], "local");
    assert_eq!(
        user["mcp"]["servers"]["airgap"]["command"],
        json!(["/bin/airgap", "--mcp"])
    );
    assert_eq!(
        user["mcp"]["servers"]["airgap"]["environment"]["GMI_AGENTBOX_API_KEY"],
        "synthetic-compute"
    );
    assert!(setup::configured_paths(temp.path(), Some(home.path()))
        .iter()
        .any(|(label, path)| *label == "OpenCode (user)" && path == &user_path));

    // With --project, workspace opencode.json is created without secret keys.
    fs::write(
        &project_path,
        r#"{"mcp":{"servers":{"airgap":{"environment":{"GMI_AGENTBOX_API_KEY":"leaked","KEEP":"ok"}}}}}"#,
    )
    .unwrap();
    let project_opts =
        Options::parse(&["--opencode".into(), "--project".into(), "--yes".into()]).unwrap();
    setup::apply(
        temp.path(),
        Some(home.path()),
        &project_opts,
        &config(),
        "/bin/airgap",
    )
    .unwrap();
    let project = read(&project_path);
    assert!(project["mcp"]["servers"]["airgap"]["environment"]
        .get("GMI_AGENTBOX_API_KEY")
        .is_none());
    assert_eq!(
        project["mcp"]["servers"]["airgap"]["environment"]["KEEP"],
        "ok"
    );
    assert!(setup::configured_paths(temp.path(), Some(home.path()))
        .iter()
        .any(|(label, path)| *label == "OpenCode (project)" && path == &project_path));
}

#[test]
fn yolo_safe_validates_flags_and_enables_hooks_across_clients() {
    assert!(Options::parse(&["--yolo-safe".into(), "--no-hook".into()]).is_err());
    assert!(Options::parse(&["--yolo-safe".into(), "--no-honeypot".into()]).is_err());
    assert!(Options::parse(&["--yolo-safe".into(), "--rules-only".into()]).is_err());

    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let no_hook_client = Options::parse(&["--yolo-safe".into(), "--vscode".into()]).unwrap();
    assert!(setup::apply(
        temp.path(),
        Some(home.path()),
        &no_hook_client,
        &config(),
        "/bin/airgap"
    )
    .is_err());

    let opts = Options::parse(&[
        "--yolo-safe".into(),
        "--claude".into(),
        "--droid".into(),
        "--cursor".into(),
        "--codex".into(),
        "--gemini".into(),
        "--yes".into(),
    ])
    .unwrap();
    assert!(opts.yolo_safe && opts.claude_hook && opts.honeypot);
    setup::apply(
        temp.path(),
        Some(home.path()),
        &opts,
        &config(),
        "/bin/airgap",
    )
    .unwrap();
    assert_eq!(
        setup::installed_hooks(Some(home.path())),
        ["Claude Code", "Droid", "Cursor", "Codex", "Gemini CLI"]
    );
}
