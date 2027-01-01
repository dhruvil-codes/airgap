use std::{collections::BTreeMap, fs, path::Path};

use airgap::{
    config::Config,
    setup::{self, Editor, Options},
    uninstall,
};

const EDITORS: [Editor; 8] = [
    Editor::Cursor,
    Editor::Claude,
    Editor::VsCode,
    Editor::Factory,
    Editor::Antigravity,
    Editor::Codex,
    Editor::Gemini,
    Editor::OpenCode,
];

fn install(workspace: &Path, home: &Path) {
    let options = Options {
        project: true,
        editors: EDITORS.into(),
        ..Default::default()
    };
    let config = Config::from_values(BTreeMap::from([(
        "E2B_API_KEY".into(),
        "synthetic-key".into(),
    )]))
    .unwrap();
    setup::apply(workspace, Some(home), &options, &config, "/opt/airgap").unwrap();
}

/// Every file with its content, and every folder with none.
fn tree(root: &Path) -> BTreeMap<String, Option<String>> {
    walkdir(root)
        .into_iter()
        .map(|path| {
            let name = path.strip_prefix(root).unwrap().to_string_lossy();
            (name.replace('\\', "/"), fs::read_to_string(&path).ok())
        })
        .collect()
}

fn walkdir(root: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(walkdir(&path));
        }
        found.push(path);
    }
    found
}

fn write(path: std::path::PathBuf, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

#[test]
fn uninstall_undoes_setup_on_a_clean_computer() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    install(workspace.path(), home.path());
    // Setup run from the home folder also writes project files there.
    install(home.path(), home.path());
    assert!(tree(home.path()).len() > 15);
    let plan = uninstall::plan(workspace.path(), Some(home.path()), false);
    assert!(plan.manual.is_empty());
    assert!(uninstall::apply(&plan).is_empty());
    assert!(tree(workspace.path()).is_empty());
    assert_eq!(
        tree(home.path()).into_keys().collect::<Vec<_>>(),
        [".config"]
    );
    assert!(uninstall::plan(workspace.path(), Some(home.path()), false).is_empty());
}

#[test]
fn uninstall_keeps_everything_the_user_had() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let servers =
        "{\n  \"mcpServers\": {\n    \"other\": {\n      \"command\": \"keep\"\n    }\n  }\n}\n";
    let hooks = "{\n  \"PreToolUse\": [\n    {\n      \"hooks\": [\n        {\n          \"command\": \"mine\",\n          \"type\": \"command\"\n        }\n      ],\n      \"matcher\": \"Execute\"\n    }\n  ]\n}\n";
    let settings = "{\n  \"model\": \"keep\",\n  \"permissions\": {\n    \"allow\": [\n      \"Bash(ls:*)\"\n    ],\n    \"deny\": [\n      \"Read(x)\"\n    ]\n  }\n}\n";
    for name in [
        ".claude.json",
        ".cursor/mcp.json",
        ".factory/mcp.json",
        ".gemini/settings.json",
        ".gemini/config/mcp_config.json",
    ] {
        write(home.path().join(name), servers);
    }
    write(home.path().join(".factory/hooks.json"), hooks);
    write(home.path().join(".claude/settings.json"), settings);
    write(
        home.path().join(".codex/config.toml"),
        "model = \"keep\" # my comment\n\n[mcp_servers.other]\ncommand = \"keep\"\n",
    );
    write(workspace.path().join(".mcp.json"), servers);
    write(workspace.path().join("AGENTS.md"), "# My rules\n");
    let before = (tree(home.path()), tree(workspace.path()));
    install(workspace.path(), home.path());
    assert_ne!(tree(home.path()), before.0);

    // --project leaves the home folder alone.
    let installed = tree(home.path());
    let plan = uninstall::plan(workspace.path(), Some(home.path()), true);
    assert!(uninstall::apply(&plan).is_empty());
    assert_eq!(tree(workspace.path()), before.1);
    assert_eq!(tree(home.path()), installed);

    let plan = uninstall::plan(workspace.path(), Some(home.path()), false);
    assert!(uninstall::apply(&plan).is_empty());
    let mut after = tree(home.path());
    after.remove(".config");
    assert_eq!(after, before.0);
}

/// Setup changes only its own lines, and uninstall takes exactly those lines out again.
#[test]
fn json_formatting_survives_setup_and_uninstall() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let tabs = "{\n\t\"zeta\": [1, 2, 3],\n\t\"mcpServers\": {\n\t\t\"other\": { \"command\": \"keep\", \"args\": [\"a\", \"b\"] }\n\t},\n\n\t\"alpha\": 1.50\n}";
    let windows = "\u{feff}{\r\n    \"zeta\": {},\r\n    \"mcpServers\": {\r\n        \"other\": {\"command\": \"keep\"}\r\n    }\r\n}\r\n";
    let settings = "{\n    \"permissions\": {\n        \"deny\": [\"Read(x)\"],\n        \"allow\": [\"Bash(ls:*)\", \"Bash(cat:*)\"]\n    },\n    \"hooks\": {\n        \"PreToolUse\": [{ \"matcher\": \"Bash\", \"hooks\": [{ \"type\": \"command\", \"command\": \"mine\" }] }],\n        \"Stop\": [ ]\n    },\n    \"model\": \"keep\"\n}\n";
    let minified = "{\"zeta\":[1,2],\"mcpServers\":{\"other\":{\"command\":\"keep\"}}}";
    write(home.path().join(".claude.json"), tabs);
    write(home.path().join(".cursor/mcp.json"), windows);
    write(home.path().join(".claude/settings.json"), settings);
    write(home.path().join(".factory/mcp.json"), minified);
    write(workspace.path().join(".mcp.json"), tabs);
    let before = (tree(home.path()), tree(workspace.path()));
    install(workspace.path(), home.path());

    let installed = fs::read_to_string(home.path().join(".claude.json")).unwrap();
    assert!(installed.contains("airgap"), "{installed}");
    for line in tabs.lines().filter(|line| !line.ends_with('}')) {
        assert!(installed.contains(line), "{line} missing in {installed}");
    }

    let plan = uninstall::plan(workspace.path(), Some(home.path()), false);
    assert!(plan.manual.is_empty());
    assert!(uninstall::apply(&plan).is_empty());
    let mut after = tree(home.path());
    after.remove(".config");
    assert_eq!(after, before.0);
    assert_eq!(tree(workspace.path()), before.1);
}

#[test]
fn unreadable_settings_are_reported_and_left_alone() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let broken = "{ // comment\n \"mcpServers\": {\"airgap\": {}} }";
    write(home.path().join(".cursor/mcp.json"), broken);
    // A broken file that never mentions airgap is not our business.
    write(home.path().join(".claude.json"), "{ nope");
    let plan = uninstall::plan(workspace.path(), Some(home.path()), false);
    assert_eq!(plan.manual.len(), 1);
    assert!(plan.manual[0].0.ends_with(".cursor/mcp.json"));
    assert!(uninstall::apply(&plan).is_empty());
    assert_eq!(
        fs::read_to_string(home.path().join(".cursor/mcp.json")).unwrap(),
        broken
    );
}

#[cfg(unix)]
#[test]
fn a_file_that_cannot_be_read_is_reported() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join(".claude.json");
    write(path.clone(), "{\"mcpServers\":{\"airgap\":{}}}");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    // Root can read it anyway.
    if fs::read(&path).is_err() {
        let plan = uninstall::plan(home.path(), Some(home.path()), false);
        assert_eq!(plan.manual.len(), 1);
        assert_eq!(plan.manual[0].0, path);
    }
}

#[cfg(unix)]
#[test]
fn command_removes_itself_last_and_only_when_everything_else_is_gone() {
    use std::process::{Command, Output, Stdio};
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let exe = home.path().join(".local/bin/airgap");
    fs::create_dir_all(exe.parent().unwrap()).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_airgap"), &exe).unwrap();
    let run = |args: &[&str]| -> Output {
        Command::new(&exe)
            .args(args)
            .current_dir(workspace.path())
            .env_clear()
            .env("HOME", home.path())
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let text = |output: &Output| {
        String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr)
    };
    assert!(run(&["setup", "--yes"]).status.success());
    write(home.path().join(".airgap/audit.jsonl"), "{}\n");
    let installed = tree(home.path());

    let refused = run(&["uninstall"]);
    assert!(!refused.status.success() && text(&refused).contains("--yes"));
    assert!(!run(&["uninstall", "--everything"]).status.success());
    let preview = run(&["uninstall", "--dry-run"]);
    assert!(preview.status.success() && text(&preview).contains(".airgap/honeytokens"));
    assert_eq!(tree(home.path()), installed);

    let hooks = home.path().join(".cursor/hooks.json");
    let good = fs::read(&hooks).unwrap();
    fs::write(&hooks, "{ airgap").unwrap();
    let partial = run(&["uninstall", "--yes"]);
    assert!(!partial.status.success() && text(&partial).contains("still installed"));
    assert!(exe.is_file());

    fs::write(&hooks, good).unwrap();
    let done = run(&["uninstall", "--yes"]);
    assert!(done.status.success(), "{}", text(&done));
    assert!(text(&done).contains("Kept your audit log"));
    assert_eq!(
        tree(home.path()).into_keys().collect::<Vec<_>>(),
        [".airgap", ".airgap/audit.jsonl", ".local", ".local/bin"]
    );
    assert!(tree(workspace.path()).is_empty());
}
