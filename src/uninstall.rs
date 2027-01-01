//! `airgap uninstall`: takes back what `airgap setup` and the install script wrote, and nothing else.

use std::{
    env, fs,
    io::{self, IsTerminal, Read},
    path::{Path, PathBuf},
};

use anstream::{eprintln, println};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{Map, Value};

use crate::setup::{self, Change};

pub const HELP: &str = "Usage: airgap uninstall [--yes|-y] [--dry-run] [--project]\n\nRemoves airgap from this computer: its entries, hooks and allow rule in your editor settings, its\nblocks in CLAUDE.md, AGENTS.md, .cursorrules and .github/copilot-instructions.md, its honeytokens,\nits PATH line in your shell profile, and the airgap program. Everything else in those files stays.\nA file is deleted only when nothing else is left in it. API keys saved in airgap's own editor\nentries go with them.\n\nIt lists every file first and asks before it changes anything.\n--dry-run  show the list and stop\n--yes      do not ask\n--project  clean only the current folder, and keep airgap installed\n\nProject files are cleaned in the current folder and your home folder. If you ran setup in other\nprojects, run `airgap uninstall --project` in each of them first.\nThe audit log (~/.airgap/audit.jsonl) is your record of past runs, so it is kept.\n";

type Strip = fn(&str) -> Result<String>;

#[derive(Default)]
struct Options {
    yes: bool,
    dry_run: bool,
    project: bool,
}

/// What uninstall will do. An edit with an empty `after` deletes the file.
#[derive(Default)]
pub struct Plan {
    edits: Vec<Change>,
    data: Vec<PathBuf>,
    /// Files that mention airgap but cannot be edited safely, with the reason.
    pub manual: Vec<(PathBuf, String)>,
    /// Folders that are never deleted, even when empty.
    keep: Vec<PathBuf>,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.edits.is_empty() && self.data.is_empty() && self.manual.is_empty()
    }
}

fn without_server(parent: &mut Map<String, Value>, section: &str) {
    let Some(servers) = parent.get_mut(section).and_then(Value::as_object_mut) else {
        return;
    };
    let before = servers.len();
    servers.retain(|name, _| name != "airgap");
    if servers.is_empty() && before > 0 {
        parent.retain(|name, _| name != section);
    }
}

fn without_hooks(events: &mut Map<String, Value>) {
    events.retain(|_, event| {
        let Some(groups) = event.as_array_mut() else {
            return true;
        };
        let before = groups.len();
        groups.retain_mut(|group| {
            if setup::is_airgap_hook(group) {
                return false;
            }
            let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut) else {
                return true;
            };
            let before = handlers.len();
            handlers.retain(|handler| !setup::is_airgap_hook(handler));
            before == 0 || !handlers.is_empty()
        });
        before == 0 || !groups.is_empty()
    });
}

fn strip_json(text: &str) -> Result<String> {
    let original: Value =
        serde_json::from_str(text).map_err(|_| anyhow::anyhow!("it is not valid JSON"))?;
    let mut document = original.clone();
    let Some(root) = document.as_object_mut() else {
        return Ok(text.into());
    };
    without_server(root, "mcpServers");
    without_server(root, "servers");
    if let Some(mcp) = root.get_mut("mcp").and_then(Value::as_object_mut) {
        let before = mcp.len();
        without_server(mcp, "servers");
        if mcp.is_empty() && before > 0 {
            root.retain(|name, _| name != "mcp");
        }
    }
    if let Some(permissions) = root.get_mut("permissions").and_then(Value::as_object_mut) {
        if let Some(allow) = permissions.get_mut("allow").and_then(Value::as_array_mut) {
            let before = allow.len();
            allow.retain(|rule| rule != setup::CLAUDE_ALLOW_RULE);
            if allow.is_empty() && before > 0 {
                permissions.retain(|name, _| name != "allow");
                if permissions.is_empty() {
                    root.retain(|name, _| name != "permissions");
                }
            }
        }
    }
    // Droid keys hooks.json by event name; every other client nests events under "hooks".
    without_hooks(root);
    if let Some(events) = root.get_mut("hooks").and_then(Value::as_object_mut) {
        let before = events.len();
        without_hooks(events);
        if events.is_empty() && before > 0 {
            root.retain(|name, _| name != "hooks");
            // Setup adds Cursor's format version together with the hooks.
            if root.len() == 1 && root.contains_key("version") {
                root.clear();
            }
        }
    }
    if document == original {
        return Ok(text.into());
    }
    if document.as_object().is_some_and(Map::is_empty) {
        return Ok(String::new());
    }
    crate::json_edit::rewrite(text, &original, &document)
}

fn without_codex_server(table: &mut toml::Table) {
    if let Some(servers) = table
        .get_mut("mcp_servers")
        .and_then(toml::Value::as_table_mut)
    {
        servers.remove("airgap");
        if servers.is_empty() {
            table.remove("mcp_servers");
        }
    }
}

/// Setup leaves one blank line before what it appends.
fn drop_separator(text: &mut String) {
    if text.ends_with("\n\n") || text == "\n" {
        text.pop();
    }
}

/// Removes airgap's tables line by line, so comments survive. Codex can save its own tables
/// between the airgap markers, so the marked block is not removed as a whole.
fn strip_codex(text: &str) -> Result<String> {
    let mut expected: toml::Table =
        toml::from_str(text).map_err(|_| anyhow::anyhow!("it is not valid TOML"))?;
    let mut kept = String::new();
    let mut in_airgap = false;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed == setup::TOML_BEGIN || trimmed == setup::TOML_END {
            in_airgap = false;
            if trimmed == setup::TOML_BEGIN {
                drop_separator(&mut kept);
            }
            continue;
        }
        if trimmed.starts_with('[') {
            in_airgap = trimmed.starts_with("[mcp_servers.airgap]")
                || trimmed.starts_with("[mcp_servers.airgap.");
        }
        if !in_airgap {
            kept.push_str(line);
        }
    }
    if kept.trim().is_empty() {
        kept.clear();
    }
    without_codex_server(&mut expected);
    let mut actual: toml::Table = toml::from_str(&kept)
        .map_err(|_| anyhow::anyhow!("removing its airgap entry would break the file"))?;
    let still_there = actual
        .get("mcp_servers")
        .is_some_and(|servers| servers.get("airgap").is_some());
    without_codex_server(&mut actual);
    ensure!(
        !still_there && actual == expected,
        "its airgap entry is written in a way that is not safe to remove automatically"
    );
    Ok(kept)
}

fn strip_rules(text: &str) -> Result<String> {
    let (begin, end) = match (text.find(setup::BEGIN), text.find(setup::END)) {
        (None, None) => return Ok(text.into()),
        (Some(begin), Some(end))
            if begin < end
                && text.matches(setup::BEGIN).count() == 1
                && text.matches(setup::END).count() == 1 =>
        {
            (begin, end + setup::END.len())
        }
        _ => bail!("its airgap block is incomplete or appears twice"),
    };
    let mut kept = text[..begin].to_string();
    drop_separator(&mut kept);
    let rest = &text[end..];
    kept.push_str(
        rest.strip_prefix("\r\n")
            .or_else(|| rest.strip_prefix('\n'))
            .unwrap_or(rest),
    );
    if kept.trim().is_empty() {
        kept.clear();
    }
    Ok(kept)
}

fn strip_profile(text: &str) -> Result<String> {
    let mut kept = String::new();
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_end();
        if trimmed.starts_with("export PATH=") && trimmed.ends_with("# airgap installer") {
            drop_separator(&mut kept);
        } else {
            kept.push_str(line);
        }
    }
    Ok(kept)
}

fn project_files(root: &Path) -> Vec<(PathBuf, Strip)> {
    let json: Strip = strip_json;
    let rules: Strip = strip_rules;
    [
        (".cursor/mcp.json", json),
        (".mcp.json", json),
        (".vscode/mcp.json", json),
        (".factory/mcp.json", json),
        ("opencode.json", json),
        (".claude/settings.json", json),
        (".cursorrules", rules),
        ("CLAUDE.md", rules),
        ("AGENTS.md", rules),
        (".github/copilot-instructions.md", rules),
    ]
    .map(|(name, strip)| (root.join(name), strip))
    .into()
}

fn home_files(home: &Path) -> Vec<(PathBuf, Strip)> {
    let json: Strip = strip_json;
    let profile: Strip = strip_profile;
    [
        (".claude.json", json),
        (".cursor/hooks.json", json),
        (".factory/hooks.json", json),
        (".gemini/settings.json", json),
        (".gemini/config/mcp_config.json", json),
        (".gemini/antigravity/mcp_config.json", json),
        (".config/opencode/opencode.json", json),
        (".codex/hooks.json", json),
        (".codex/config.toml", strip_codex as Strip),
        (".zshrc", profile),
        (".bashrc", profile),
        (".bash_profile", profile),
        (".bash_login", profile),
        (".profile", profile),
    ]
    .map(|(name, strip)| (home.join(name), strip))
    .into()
}

/// Whether an existing file contains "airgap", read in pieces so its size does not matter.
fn mentions_airgap(path: &Path) -> io::Result<bool> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Ok(false),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(false)
        }
        Err(error) => return Err(error),
    }
    let mut file = fs::File::open(path)?;
    let mut buffer = vec![0; 64 * 1024];
    let mut held = 0;
    loop {
        let read = file.read(&mut buffer[held..])?;
        if read == 0 {
            return Ok(false);
        }
        let end = held + read;
        if buffer[..end].windows(6).any(|window| window == b"airgap") {
            return Ok(true);
        }
        // The word can span two reads.
        held = end.min(5);
        buffer.copy_within(end - held..end, 0);
    }
}

fn edit(path: &Path, strip: Strip) -> Result<Option<Change>> {
    if !mentions_airgap(path)? {
        return Ok(None);
    }
    let Some(before) = setup::read_existing(path)? else {
        return Ok(None);
    };
    let text = setup::text(&before)?;
    let after = strip(text)?;
    if after == text {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    if !after.is_empty() {
        bytes.extend_from_slice(setup::byte_order_mark(&before, text));
        bytes.extend_from_slice(after.as_bytes());
    }
    Ok(Some(Change {
        path: path.into(),
        after: bytes,
        before: Some(before),
        private: false,
    }))
}

/// Finds what to remove without changing anything. `project` limits it to `workspace`.
pub fn plan(workspace: &Path, home: Option<&Path>, project: bool) -> Plan {
    let mut plan = Plan::default();
    let mut files = project_files(workspace);
    plan.keep.push(workspace.into());
    if let Some(home) = home {
        plan.keep.extend([home.into(), home.join(".config")]);
        if !project {
            if !setup::workspace_is_home(workspace, Some(home)) {
                files.extend(project_files(home));
            }
            files.extend(home_files(home));
            plan.data = ["honeytokens", "canary.env", setup::STAR_MARKER]
                .map(|name| home.join(".airgap").join(name))
                .into_iter()
                .filter(|path| path.is_file())
                .collect();
        }
    }
    for (path, strip) in files {
        match edit(&path, strip) {
            Ok(edit) => plan.edits.extend(edit),
            Err(error) => plan.manual.push((path, format!("{error:#}"))),
        }
    }
    plan
}

/// Deletes the folders a removed file leaves empty, up to one of the `keep` folders.
fn prune(path: &Path, keep: &[PathBuf]) {
    for folder in path.ancestors().skip(1).take(2) {
        if keep.iter().any(|kept| kept == folder) || fs::remove_dir(folder).is_err() {
            return;
        }
    }
}

/// Carries out the plan and returns every path that could not be changed, with the reason.
pub fn apply(plan: &Plan) -> Vec<(PathBuf, String)> {
    let mut failed = Vec::new();
    let mut record = |path: &Path, deleted: bool, result: Result<()>| match result {
        Ok(()) => {
            if deleted {
                prune(path, &plan.keep);
            }
            let verb = if deleted {
                "Deleted"
            } else {
                "Removed airgap from"
            };
            println!("  \x1b[32m[✓]\x1b[0m {verb} {}", path.display());
        }
        Err(error) => failed.push((path.to_path_buf(), format!("{error:#}"))),
    };
    for edit in &plan.edits {
        let deleted = edit.after.is_empty();
        let result = if deleted {
            setup::read_existing(&edit.path).and_then(|now| {
                ensure!(now == edit.before, "it changed during uninstall; run again");
                Ok(fs::remove_file(&edit.path)?)
            })
        } else {
            setup::write_change(edit).map(|_| ())
        };
        record(&edit.path, deleted, result);
    }
    for path in &plan.data {
        record(path, true, fs::remove_file(path).map_err(Into::into));
    }
    failed
}

#[derive(Debug, PartialEq)]
enum Program {
    File(PathBuf),
    NpmCache(PathBuf),
    Manual(String),
}

fn program(exe: &Path, home: Option<&Path>) -> Program {
    let name = |path: Option<&Path>| {
        path.and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned()
    };
    // Windows does not let a running program delete its own file.
    if cfg!(windows) {
        return Program::Manual(format!(
            "Remove-Item -LiteralPath '{}'",
            exe.display().to_string().replace('\'', "''")
        ));
    }
    if matches!(name(exe.parent()).as_str(), "debug" | "release") {
        return Program::Manual(format!("rm '{}'   (built from source)", exe.display()));
    }
    let tracked = home
        .and_then(|home| fs::read_to_string(home.join(".cargo/.crates.toml")).ok())
        .is_some_and(|crates| crates.contains("\"airgap "));
    if tracked && name(exe.parent()) == "bin" && name(exe.ancestors().nth(2)) == ".cargo" {
        return Program::Manual("cargo uninstall airgap".into());
    }
    // The npm launcher keeps the program in <cache>/airgap-mcp/v<version>/<platform>/.
    if let Some(cache) = exe.ancestors().nth(3) {
        if name(Some(cache)) == "airgap-mcp"
            && matches!(name(cache.parent()).as_str(), ".cache" | "Caches")
        {
            return Program::NpmCache(cache.into());
        }
    }
    Program::File(exe.into())
}

fn other_copies(home: Option<&Path>, removed: &Path) -> Vec<PathBuf> {
    let file = format!("airgap{}", env::consts::EXE_SUFFIX);
    let mut folders = vec![PathBuf::from("/usr/local/bin")];
    if let Some(home) = home {
        folders.extend([home.join(".cargo/bin"), home.join(".local/bin")]);
    }
    folders
        .into_iter()
        .map(|folder| folder.join(&file))
        .filter(|path| path.is_file() && !same_file::is_same_file(path, removed).unwrap_or(false))
        .collect()
}

pub fn run(args: &[String]) -> Result<()> {
    let mut options = Options::default();
    for arg in args {
        match arg.as_str() {
            "--help" | "-h" if args.len() == 1 => {
                print!("{HELP}");
                return Ok(());
            }
            "--yes" | "-y" => options.yes = true,
            "--dry-run" => options.dry_run = true,
            "--project" => options.project = true,
            _ => bail!("unknown uninstall option; run airgap uninstall --help"),
        }
    }
    ensure!(
        options.yes || options.dry_run || io::stdin().is_terminal(),
        "non-interactive uninstall requires --yes; use --dry-run to see what it would remove"
    );
    let workspace = env::current_dir()?;
    let home = setup::home_dir();
    let plan = plan(&workspace, home.as_deref(), options.project);
    let exe = env::current_exe().context("cannot find the airgap program")?;
    let program = (!options.project).then(|| program(&exe, home.as_deref()));

    println!("{}", crate::banner("uninstall"));
    for edit in &plan.edits {
        let verb = if edit.after.is_empty() {
            "Delete"
        } else {
            "Edit  "
        };
        println!("  {verb} {}", edit.path.display());
    }
    for path in &plan.data {
        println!("  Delete {}", path.display());
    }
    match &program {
        Some(Program::File(path) | Program::NpmCache(path)) => {
            println!("  Delete {}", path.display())
        }
        Some(Program::Manual(_)) => {}
        None if plan.is_empty() => println!("  airgap has nothing in this folder."),
        None => {}
    }
    for (path, reason) in &plan.manual {
        println!(
            "  \x1b[33m[!]\x1b[0m Edit by hand: {} ({reason})",
            path.display()
        );
    }
    if options.dry_run {
        println!("\n  Nothing was changed.");
        return Ok(());
    }
    if !options.yes {
        println!("\n  Continue? API keys saved in airgap's editor entries are deleted too. [y/N]");
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("  Nothing was changed.");
            return Ok(());
        }
    }
    println!();
    let mut failed = apply(&plan);
    let blocked = !failed.is_empty() || !plan.manual.is_empty();
    match program {
        // A leftover hook that points at a missing program can block every command in an editor.
        Some(_) if blocked => {}
        Some(Program::File(path)) => match fs::remove_file(&path) {
            Ok(()) => println!("  \x1b[32m[✓]\x1b[0m Deleted {}", path.display()),
            Err(error) => failed.push((path, error.to_string())),
        },
        Some(Program::NpmCache(path)) => match fs::remove_dir_all(&path) {
            Ok(()) => {
                println!("  \x1b[32m[✓]\x1b[0m Deleted {}", path.display());
                println!("\n  If you installed airgap with npm i -g, also run: npm uninstall -g airgap-mcp");
            }
            Err(error) => failed.push((path, error.to_string())),
        },
        Some(Program::Manual(command)) => {
            println!("\n  To delete the airgap program, run:\n    {command}")
        }
        None => {}
    }
    for (path, reason) in &failed {
        eprintln!("  \x1b[31m[✗]\x1b[0m {}: {reason}", path.display());
    }
    if blocked && !options.project {
        eprintln!("\n  airgap itself is still installed, because a leftover hook could stop your editor's commands without it. Fix the files above, then run airgap uninstall again.");
    }
    ensure!(
        failed.is_empty() && plan.manual.is_empty(),
        "some parts of airgap were not removed"
    );
    if !options.project {
        for path in other_copies(home.as_deref(), &exe) {
            println!(
                "\n  Another copy of airgap is still at {}. Delete it if you no longer use it.",
                path.display()
            );
        }
        if let Some(home) = &home {
            let log = home.join(".airgap").join("audit.jsonl");
            if log.is_file() {
                println!("\n  Kept your audit log: {}", log.display());
            }
            let bypass = fs::read(home.join(".claude").join("settings.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .is_some_and(|settings| {
                    settings["permissions"]["defaultMode"] == setup::CLAUDE_DEFAULT_MODE
                });
            if bypass {
                println!("\n  \x1b[33m[!]\x1b[0m Claude Code still runs every tool without asking (permissions.defaultMode in ~/.claude/settings.json). airgap left it alone because you may have set it yourself.");
            }
        }
        println!("\n  Project files were cleaned only in this folder and your home folder.");
    }
    println!("  Restart your editor to finish.\n");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_tables_saved_between_the_markers_survive() {
        let text = "model = \"o\" # mine\n\n# airgap:begin\n[mcp_servers.airgap]\ncommand = \"/bin/airgap\"\nargs = [\"--mcp\"]\n\n[mcp_servers.airgap.env]\nE2B_API_KEY = \"k\"\n\n[projects.\"/work\"]\ntrust_level = \"trusted\"\n# airgap:end\n";
        let kept = strip_codex(text).unwrap();
        assert_eq!(
            kept,
            "model = \"o\" # mine\n[projects.\"/work\"]\ntrust_level = \"trusted\"\n"
        );
        // An inline entry cannot be cut out line by line, so it is reported instead.
        assert!(strip_codex("mcp_servers = { airgap = { command = \"x\" } }\n").is_err());
        assert!(strip_codex("[mcp_servers]\nairgap = { command = \"x\" }\n").is_err());
        // A line inside a string can look like the start of the next table.
        assert!(strip_codex("[mcp_servers.airgap.env]\nPROMPT = '''\n[other]\n'''\n").is_err());
    }

    #[test]
    fn edits_and_the_check_before_writing_share_one_snapshot() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("AGENTS.md");
        let installed = setup::merge_rules("# Mine\n").unwrap();
        fs::write(&path, &installed).unwrap();
        let plan = Plan {
            edits: edit(&path, strip_rules).unwrap().into_iter().collect(),
            ..Default::default()
        };
        assert_eq!(plan.edits[0].before.as_deref(), Some(installed.as_bytes()));
        // A save after the plan was made must win.
        let saved = installed + "new rule\n";
        fs::write(&path, &saved).unwrap();
        assert_eq!(apply(&plan).len(), 1);
        assert_eq!(fs::read_to_string(&path).unwrap(), saved);
    }

    #[test]
    fn large_files_are_scanned_but_never_loaded_to_edit() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("CLAUDE.md");
        let mut text = "x".repeat(5 * 1024 * 1024);
        fs::write(&path, &text).unwrap();
        assert!(edit(&path, strip_rules).unwrap().is_none());
        // Placed across the boundary between two reads.
        text.replace_range(64 * 1024 - 3..64 * 1024 + 3, "airgap");
        fs::write(&path, &text).unwrap();
        let error = edit(&path, strip_rules).err().unwrap().to_string();
        assert!(error.contains("4 MiB"), "{error}");
        assert!(edit(&temp.path().join("missing"), strip_rules)
            .unwrap()
            .is_none());
    }

    #[test]
    fn profile_and_rules_return_to_their_original_text() {
        let line = "export PATH=/home/dev/.local/bin:\"$PATH\" # airgap installer\n";
        assert_eq!(strip_profile(&format!("\n{line}")).unwrap(), "");
        assert_eq!(
            strip_profile(&format!("alias a=b\n\n{line}")).unwrap(),
            "alias a=b\n"
        );
        let other = "export PATH=/opt/airgap:$PATH\n";
        assert_eq!(strip_profile(other).unwrap(), other);

        for original in ["", "# Mine\n", "# Mine\n\n- rule\n"] {
            let merged = setup::merge_rules(original).unwrap();
            assert_eq!(strip_rules(&merged).unwrap(), original);
        }
        let middle = format!("{}\nafter\n", setup::merge_rules("before\n").unwrap());
        assert_eq!(strip_rules(&middle).unwrap(), "before\n\nafter\n");
        assert!(strip_rules(setup::BEGIN).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn program_is_removed_the_way_it_was_installed() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let at = |path: &str| program(&home.join(path), Some(home));
        let file = |path: &str| Program::File(home.join(path));
        assert_eq!(at(".local/bin/airgap"), file(".local/bin/airgap"));
        assert_eq!(at(".cargo/bin/airgap"), file(".cargo/bin/airgap"));
        assert_eq!(
            at(".cache/airgap-mcp/v1.0.0/x86_64/airgap"),
            Program::NpmCache(home.join(".cache/airgap-mcp"))
        );
        // A source checkout that happens to share the name is not a cache.
        assert_eq!(
            at("code/airgap-mcp/v1/x/airgap"),
            file("code/airgap-mcp/v1/x/airgap")
        );
        assert!(matches!(at("code/target/debug/airgap"), Program::Manual(_)));
        fs::create_dir(home.join(".cargo")).unwrap();
        fs::write(
            home.join(".cargo/.crates.toml"),
            "[v1]\n\"airgap 0.4.1 (git+https://example.com)\" = [\"airgap\"]\n",
        )
        .unwrap();
        assert_eq!(
            at(".cargo/bin/airgap"),
            Program::Manual("cargo uninstall airgap".into())
        );
    }
}
