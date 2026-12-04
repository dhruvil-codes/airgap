//! Claude Code `PreToolUse` hook: blocks host shell commands that install dependencies, build,
//! or run tests, and points the agent at the airgap sandbox tools instead.

use std::{
    env,
    io::{self, Read},
};

use anyhow::{bail, Result};
use serde_json::{json, Value};

pub const HELP: &str = "Usage: airgap hook claude [--only-with-key]\n\nClaude Code PreToolUse hook. Reads the hook event JSON on stdin and denies Bash or PowerShell\ncommands that install dependencies, build, or run tests on the host, telling the agent to use\nairgap_sandbox_run instead. Other commands get no decision and pass through unchanged.\n--only-with-key: pass everything through unless a sandbox backend is configured\n(an AgentBox or E2B key, or AIRGAP_SANDBOX_BACKEND=docker).\nSet AIRGAP_HOOK_ALLOW=1 in Claude Code's environment to disable the check for a session.\nInstall with: airgap setup --claude-hook\n";

const MAX_INPUT_BYTES: u64 = 4 * 1024 * 1024;

pub fn run(args: &[String]) -> Result<()> {
    let only_with_key = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["claude"] => false,
        ["claude", "--only-with-key"] => true,
        ["--help" | "-h"] | ["claude", "--help" | "-h"] => {
            print!("{HELP}");
            return Ok(());
        }
        _ => bail!("unknown hook arguments; run airgap hook --help"),
    };
    let mut input = String::new();
    io::stdin()
        .take(MAX_INPUT_BYTES)
        .read_to_string(&mut input)?;
    if let Some(output) = respond(&input, only_with_key, |name| env::var(name).ok()) {
        println!("{output}");
    }
    Ok(())
}

/// Returns the hook's stdout, or `None` for no decision. Unreadable input also yields no
/// decision: a guard that failed closed on a format change would stop every shell command.
pub fn respond(
    input: &str,
    only_with_key: bool,
    var: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let set = |name: &str| var(name).is_some_and(|value| !value.trim().is_empty());
    if var("AIRGAP_HOOK_ALLOW").is_some_and(|value| value.trim() == "1") {
        return None;
    }
    let docker = var("AIRGAP_SANDBOX_BACKEND")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("docker"));
    if only_with_key
        && !docker
        && ![
            "GMI_AGENTBOX_API_KEY",
            "GMI_API_KEY",
            "CLAUDE_PLUGIN_OPTION_GMI_AGENTBOX_API_KEY",
            "E2B_API_KEY",
        ]
        .into_iter()
        .any(set)
    {
        return None;
    }
    let event: Value = serde_json::from_str(input).ok()?;
    let command = event.get("tool_input")?.get("command")?.as_str()?;
    let label = blocked(command)?;
    let reason = format!(
        "airgap blocked `{label}` on this machine: it installs dependencies or runs repository code (lifecycle scripts, build scripts, tests). Run it in a disposable microVM with the airgap_sandbox_run MCP tool instead, airgap_verify_pr for a GitHub pull request, or `airgap exec --file <path> -- '<command>'` from the terminal. If the user explicitly wants this command on the host, ask them to restart Claude Code with AIRGAP_HOOK_ALLOW=1 or remove the airgap hook. Do not rewrite the command to get around this check."
    );
    Some(
        json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        })
        .to_string(),
    )
}

/// The `program subcommand` label of the first segment that installs, builds or tests.
pub fn blocked(command: &str) -> Option<String> {
    if let Some(local) = after_airgap_exec(command) {
        return blocked(local);
    }
    command
        .split(['\n', ';', '|', '&', '`', '(', ')', '{', '}'])
        .find_map(|segment| {
            let words: Vec<String> = segment
                .split_whitespace()
                .map(|word| word.trim_matches(['"', '\'']).to_string())
                .filter(|word| !word.is_empty())
                .collect();
            classify(&words)
        })
}

fn classify(words: &[String]) -> Option<String> {
    let mut index = 0;
    while let Some(word) = words.get(index) {
        let is_assignment = word.split_once('=').is_some_and(|(name, _)| {
            !name.is_empty()
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !name.starts_with(|c: char| c.is_ascii_digit())
        });
        let wrapper = matches!(
            program(word).as_str(),
            "sudo" | "doas" | "env" | "time" | "nice" | "nohup" | "command" | "exec"
        );
        if is_assignment
            || wrapper
            || (index > 0 && word.starts_with('-') && words_are_wrapped(words, index))
        {
            index += 1;
        } else {
            break;
        }
    }
    let words = &words[index..];
    let name = program(words.first()?);
    let rest = &words[1..];
    let sub = rest
        .iter()
        .find(|word| !word.starts_with('-'))
        .map(String::as_str);
    let label = |sub: Option<&str>| match sub.filter(|s| safe_label(s)) {
        Some(sub) => format!("{name} {sub}"),
        None => name.clone(),
    };
    let hit = match name.as_str() {
        "bash" | "sh" | "zsh" | "dash" | "pwsh" | "powershell" | "cmd" => {
            let at = rest.iter().position(|word| {
                matches!(
                    word.to_ascii_lowercase().as_str(),
                    "-c" | "-lc" | "-command" | "/c"
                )
            })?;
            return blocked(&rest[at + 1..].join(" "));
        }
        "npm" | "cnpm" | "pnpm" | "yarn" | "bun" => {
            let shorthand_scripts = name != "npm" && name != "cnpm";
            match sub {
                None => name == "yarn",
                Some(
                    "install" | "i" | "in" | "ci" | "add" | "isntall" | "update" | "up" | "upgrade"
                    | "rebuild" | "test" | "t" | "tst" | "it" | "cit" | "install-test"
                    | "install-ci-test",
                ) => true,
                Some("exec" | "x" | "dlx") => {
                    let at = rest.iter().position(|word| Some(word.as_str()) == sub)?;
                    return runner(&rest[at + 1..]);
                }
                Some("run" | "run-script" | "rum" | "urn") => {
                    let at = rest.iter().position(|word| Some(word.as_str()) == sub)?;
                    let script = rest[at + 1..].iter().find(|word| !word.starts_with('-'));
                    return script.filter(|s| code_script(s)).map(|s| {
                        if safe_label(s) {
                            format!("{name} run {s}")
                        } else {
                            format!("{name} run")
                        }
                    });
                }
                Some(script) => shorthand_scripts && code_script(script),
            }
        }
        "npx" | "pnpx" | "bunx" => return runner(rest),
        "jest" | "vitest" | "mocha" | "ava" | "playwright" | "cypress" | "pytest" | "py.test"
        | "tox" | "nox" | "make" | "gmake" | "cmake" | "ninja" | "gradle" | "gradlew" | "mvn"
        | "mvnw" | "rake" => true,
        "node" => rest.iter().any(|word| word == "--test"),
        "pip" | "pip3" => sub == Some("install"),
        "uv" => match sub {
            Some("pip") => rest.iter().any(|word| word == "install"),
            Some("sync" | "add" | "run") => true,
            _ => false,
        },
        "poetry" => matches!(sub, Some("install" | "add" | "update" | "run")),
        "pipenv" => matches!(sub, Some("install" | "sync" | "run")),
        "conda" | "mamba" | "micromamba" => matches!(sub, Some("install" | "create")),
        "cargo" => matches!(
            sub,
            Some(
                "build"
                    | "b"
                    | "test"
                    | "t"
                    | "run"
                    | "r"
                    | "bench"
                    | "install"
                    | "check"
                    | "c"
                    | "clippy"
                    | "nextest"
                    | "doc"
                    | "d"
            )
        ),
        "go" => matches!(
            sub,
            Some("test" | "build" | "run" | "install" | "generate" | "get")
        ),
        "dotnet" => matches!(
            sub,
            Some("build" | "test" | "run" | "restore" | "pack" | "publish")
        ),
        "bundle" | "bundler" => matches!(sub, Some("install" | "exec")),
        "gem" => sub == Some("install"),
        "composer" => matches!(sub, Some("install" | "update" | "require")),
        _ if name == "py" || name.starts_with("python") => {
            let module = rest
                .iter()
                .position(|word| word == "-m")
                .and_then(|at| rest.get(at + 1));
            return match module.map(String::as_str) {
                Some("pip") => rest
                    .iter()
                    .any(|word| word == "install")
                    .then(|| format!("{name} -m pip install")),
                Some(m @ ("pytest" | "unittest" | "tox" | "nox" | "build")) => {
                    Some(format!("{name} -m {m}"))
                }
                _ => (sub == Some("setup.py")).then(|| format!("{name} setup.py")),
            };
        }
        _ => false,
    };
    hit.then(|| label(sub))
}

/// `env -i`, `nice -n 10` and similar: flags right after a wrapper belong to the wrapper.
fn words_are_wrapped(words: &[String], index: usize) -> bool {
    matches!(
        program(&words[index - 1]).as_str(),
        "sudo" | "doas" | "env" | "time" | "nice" | "nohup" | "command" | "exec"
    )
}

fn runner(args: &[String]) -> Option<String> {
    let tool = args.iter().find(|word| !word.starts_with('-'))?;
    let name = program(tool);
    let name = name.split('@').next().unwrap_or_default();
    matches!(
        name,
        "jest" | "vitest" | "mocha" | "ava" | "playwright" | "cypress"
    )
    .then(|| name.to_string())
}

fn code_script(script: &str) -> bool {
    let script = script.to_ascii_lowercase();
    [
        "test", "build", "e2e", "check", "compile", "coverage", "prepare", "install", "ci",
    ]
    .iter()
    .any(|word| {
        script == *word
            || script.starts_with(&format!("{word}:"))
            || script.starts_with(&format!("{word}-"))
    })
}

/// For `airgap exec [options] -- <command>`, the part of `command` that still runs on this
/// machine: everything after a quoted remote command, or after the first shell separator.
fn after_airgap_exec(command: &str) -> Option<&str> {
    let command = command.trim_start();
    let mut words = command.split_whitespace();
    if program(words.next()?) != "airgap" || words.next() != Some("exec") {
        return None;
    }
    let remote = command[command.find(" -- ")? + 4..].trim_start();
    match remote.chars().next() {
        Some(quote @ ('"' | '\'')) => Some(&remote[remote[1..].find(quote)? + 2..]),
        _ => Some(
            remote
                .find(['\n', ';', '|', '&', '`', '(', ')', '{', '}'])
                .map_or("", |at| &remote[at..]),
        ),
    }
}

fn program(word: &str) -> String {
    let base = word
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(word)
        .to_ascii_lowercase();
    for suffix in [".exe", ".cmd", ".bat", ".ps1"] {
        if let Some(stripped) = base.strip_suffix(suffix) {
            return stripped.to_string();
        }
    }
    base
}

fn safe_label(word: &str) -> bool {
    word.len() <= 40
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_install_build_and_test_commands() {
        for (command, label) in [
            ("npm install", "npm install"),
            ("npm i lodash", "npm i"),
            ("npm ci --ignore-scripts", "npm ci"),
            ("pnpm i", "pnpm i"),
            ("pnpm test", "pnpm test"),
            ("yarn", "yarn"),
            ("yarn build", "yarn build"),
            ("bun install", "bun install"),
            ("npm test -- --watch=false", "npm test"),
            ("npm run test:unit", "npm run test:unit"),
            ("npm run build", "npm run build"),
            ("npx vitest run", "vitest"),
            ("npm exec jest", "jest"),
            ("pip install -r requirements.txt", "pip install"),
            ("python3 -m pip install requests", "python3 -m pip install"),
            ("python -m pytest -q", "python -m pytest"),
            ("python setup.py install", "python setup.py"),
            ("uv sync", "uv sync"),
            ("uv pip install flask", "uv pip"),
            ("poetry install", "poetry install"),
            ("pytest tests/", "pytest"),
            ("cargo test --all-targets", "cargo test"),
            ("cargo build --release", "cargo build"),
            ("go test ./...", "go test"),
            ("make", "make"),
            ("./gradlew test", "gradlew test"),
            ("dotnet test", "dotnet test"),
            ("node --test", "node"),
            ("cd web && npm install", "npm install"),
            ("git pull; cargo check", "cargo check"),
            ("CI=1 NODE_ENV=test npm test", "npm test"),
            ("sudo -E npm install -g pkg", "npm install"),
            ("bash -c \"npm install\"", "npm install"),
            ("C:\\tools\\npm.cmd install", "npm install"),
            ("echo start\nnpm ci", "npm ci"),
            ("$(npm bin)/jest", "jest"),
            ("airgap exec -- 'npm test'; npm install", "npm install"),
            ("airgap exec -- npm ci && npm test", "npm test"),
            (
                "airgap exec --file a -- \"cargo test\" | cargo build",
                "cargo build",
            ),
        ] {
            assert_eq!(blocked(command).as_deref(), Some(label), "{command}");
        }
    }

    #[test]
    fn unrelated_commands_pass_through() {
        for command in [
            "ls -la",
            "git status",
            "git commit -m \"run npm test later\"",
            "echo npm install",
            "cat package.json",
            "npm ls",
            "npm view react version",
            "npm run lint",
            "npm run dev",
            "npm --version",
            "pnpm",
            "cargo fmt --check",
            "cargo add serde",
            "pip list",
            "python script.py",
            "python -m json.tool data.json",
            "go vet ./...",
            "node server.js",
            "npx prettier --check .",
            "rg 'cargo test' src",
            "airgap exec -- npm test",
            "airgap exec --file package.json -- 'npm ci && npm test'",
            "airgap.exe exec --timeout 300 -- \"cargo build && cargo test\"",
            "airgap exec --help",
            "",
        ] {
            assert_eq!(blocked(command), None, "{command}");
        }
    }

    fn event(command: &str) -> String {
        json!({"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":command}})
            .to_string()
    }

    #[test]
    fn denies_with_hook_output_and_honors_escape_and_key_gate() {
        let none = |_: &str| None;
        let out = respond(&event("npm install"), false, none).unwrap();
        let value: Value = serde_json::from_str(&out).unwrap();
        let specific = &value["hookSpecificOutput"];
        assert_eq!(specific["hookEventName"], "PreToolUse");
        assert_eq!(specific["permissionDecision"], "deny");
        let reason = specific["permissionDecisionReason"].as_str().unwrap();
        assert!(reason.contains("`npm install`") && reason.contains("airgap_sandbox_run"));
        assert_eq!(respond(&event("git status"), false, none), None);
        assert_eq!(respond("not json", false, none), None);
        assert_eq!(respond("{\"tool_input\":{}}", false, none), None);
        let allow = |name: &str| (name == "AIRGAP_HOOK_ALLOW").then(|| "1".to_string());
        assert_eq!(respond(&event("npm install"), false, allow), None);
        assert_eq!(respond(&event("npm install"), true, none), None);
        let empty_key = |name: &str| {
            (name == "CLAUDE_PLUGIN_OPTION_GMI_AGENTBOX_API_KEY").then(|| " ".to_string())
        };
        assert_eq!(respond(&event("npm install"), true, empty_key), None);
        let plugin_key = |name: &str| {
            (name == "CLAUDE_PLUGIN_OPTION_GMI_AGENTBOX_API_KEY").then(|| "k".to_string())
        };
        assert!(respond(&event("npm install"), true, plugin_key).is_some());
    }
}
