# Editor setup and diagnostics

`airgap setup` and `airgap init` are aliases. They connect a sandbox provider, configure your editors and add workspace instructions. When you choose a provider, setup sends it one request to check the key. It never creates a sandbox.

## Commands

```sh
airgap setup
airgap setup --provider e2b
airgap setup --provider docker --yes
airgap setup --yes
airgap init --cursor --yes
airgap setup --claude --yes
airgap setup --vscode --yes
airgap setup --factory --yes
airgap setup --antigravity --yes
airgap setup --rules-only --yes
airgap doctor --offline
airgap doctor --offline --verbose
```

From 0.5.0, editor and provider names also work without dashes, in any order:

```sh
airgap setup cursor
airgap setup codex e2b
airgap setup claude docker --yes
```

The names are `antigravity`, `claude`, `codex`, `cursor`, `droid`, `gemini`, `opencode` and `vscode`, plus the [providers](#providers) below. Name several editors to set up all of them, and at most one provider.

Without `--yes` or `-y`, setup asks for confirmation in a terminal. Non-interactive runs must pass `--yes`; the installers do this automatically. Editor flags can be combined. Without flags, detection checks workspace/user editor directories and executable names on PATH. If nothing is detected, all five integrations are prepared, including in a clean directory. Factory Droid is detected from a `.factory` directory or `droid` on PATH; `--droid` is an alias for `--factory`.

## Providers

In a terminal, `airgap setup` lists the providers. `--provider <name>` skips the list. The names are `docker`, `podman`, `apple`, `ssh`, `agentbox`, `blaxel`, `daytona`, `e2b`, `instabox`, `runloop` and `vercel`. `--local` is the same as `--provider docker`.

Setup looks for the key in this order:

1. The process environment, or a trusted `.env` file.
2. The key an earlier setup saved in your user-level editor settings.
3. A prompt in the terminal. The key is masked as you type.

Then it checks that the provider accepts the key, or that the local engine or server answers. It writes files only after that check passes. In a terminal, you can enter a rejected key again, up to three times in total. `--skip-check` saves the settings without connecting, for example when you are offline.

With `--yes`, setup asks nothing. With `--yes --provider <name>`, if a value is missing or the check fails, it prints what to do, changes no files and returns a nonzero exit code. Without `--provider`, `--yes` still configures your editors when no provider is ready, and prints a warning.

## Files and schemas

| Selection | Workspace | User |
| --- | --- | --- |
| Cursor | `.cursor/mcp.json`, under `mcpServers` | `~/.cursor/mcp.json`, under `mcpServers` |
| Claude Code | `.mcp.json`, under `mcpServers`, only with `--project` or when it already exists | `~/.claude.json`, under `mcpServers` |
| VS Code | `.vscode/mcp.json`, under `servers`, plus portable `.mcp.json` | None |
| Factory Droid | `.factory/mcp.json`, under `mcpServers` | `~/.factory/mcp.json`, under `mcpServers` |
| Antigravity | None | `~/.gemini/config/mcp_config.json` under `mcpServers`, or the existing `~/.gemini/antigravity/mcp_config.json` if the current file is absent |
| Codex CLI | None | `~/.codex/config.toml`, under `[mcp_servers.airgap]` (managed `# airgap:begin`..`# airgap:end` block) |
| Gemini CLI (enterprise licenses and API keys only; [Google ended it for individual accounts](https://github.com/google-gemini/gemini-cli/discussions/28017)) | None | `~/.gemini/settings.json`, under `mcpServers` |
| OpenCode | `opencode.json`, under `mcp.servers`, only with `--project` or when it already exists | `~/.config/opencode/opencode.json`, under `mcp.servers` |

Entries are named `airgap`, use stdio, and run the installed executable by absolute path with `--mcp`. The VS Code portable file supports the current Copilot harness; the `servers` file supports editor-managed compatibility configurations. Client versions and trust settings affect which source is active.

### Claude Code permissions

When Claude Code is selected, setup edits `~/.claude/settings.json`, and `.claude/settings.json` when the workspace already has a `.claude` directory:

- It adds `mcp__airgap__*` to `permissions.allow`, so airgap tools run without a per-call approval prompt while preserving Claude Code's existing `defaultMode` and confirmation prompts for host tools (`Bash`, `Write`, `Edit`, and other MCP servers). The rule is never duplicated.
- It does **not** change `permissions.defaultMode` by default (and installers never pass `--claude-bypass-permissions`). If you explicitly want to disable all Claude Code tool prompts globally (for example behind a local proxy backend where auto-mode is unavailable), opt in manually with `airgap setup --claude --claude-bypass-permissions`.

Other settings and allow/deny rules are kept. To remove the allow rule later, delete `mcp__airgap__*` from `permissions.allow`.

### Claude Code hook

When `airgap setup` configures Claude Code, it adds two entries to `~/.claude/settings.json` unless you pass `--no-hook`: `PreToolUse` with matcher `Bash|PowerShell|Read|Edit|MultiEdit|Grep|Glob|NotebookEdit`, and `PostToolUse` with matcher `*`. Both run `"<airgap path>" hook claude`. `--claude-hook` still selects Claude Code and its hooks. Rerunning setup updates that entry in place; other hooks are kept. Project `.claude/settings.json` files never get the hook, because they may be committed and the command holds a machine-specific path.

The hook reads the tool call from stdin. It denies host installs, builds, tests and commands that run downloaded code, such as `curl ... | sh`. It recognizes wrappers and workspace options such as `timeout 60 npm ci`, `pnpm --dir web test` and `bash -ec 'cargo build'`. It checks shell substitutions even inside double quotes. Text in a commit message or a quoted here-document is data unless a shell runs it.

The denial tells the agent to use `airgap_sandbox_run` or `airgap_verify_pr` instead. For other commands Claude Code's normal permission flow applies.

Set `AIRGAP_HOOK_ALLOW=1` in Claude Code's environment (not in the command) to disable it for a session. To remove it, delete the entries whose command ends in `hook claude` from `hooks.PreToolUse` and `hooks.PostToolUse`. The hook is a guard for well-behaved agents, not a sandbox: a command it does not recognize, or a script that calls a package manager internally, still runs on the host.

PreToolUse also denies reads of `~/.airgap/canary.env` and `~/.airgap/honeytokens`, and any tool input that carries a honeytoken. PostToolUse blocks a tool result that contains a honeytoken and replaces it with `[REDACTED BY AIRGAP: honeytoken tripwire triggered]`.

PreToolUse also denies reads of secret files through file tools (`file_path`, `path`, `glob` and similar inputs) and through shell commands that print, copy or upload them (`cat`, `less`, `head`, `tail`, `grep`, `cp`, `base64`, `curl -F file=@...`, `< file`, `Get-Content`, `type` and others): `.env` and `.env.*` except `.env.example`, `.env.sample` and `.env.template`; anything under `.aws/` or `.ssh/` except `*.pub`; `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.tfstate`, `*.tfvars`; `.netrc`, `.pypirc`, `.git-credentials`, `~/.npmrc`, `~/.docker/config.json`, `~/.kube/config` and gcloud credential files. Searching a credentials directory (`grep -r ~/.aws`) is denied too; listing it is not. The denial tells the agent to ask the user or use `airgap_redact_secrets`. Set `AIRGAP_HOOK_ALLOW_SECRET_READS=1` in the agent's environment to turn this off; it also turns off the secret check below.

The hook also checks Git history, editors, common inline Python and Node reads, and GitHub CLI's `~/.config/gh/hosts.yml`. It denies full environment dumps and broad searches for credentials, such as `env`, `printenv`, `grep -r KEY .` and `rg --hidden token .`. You can still look up `printenv PATH`, search `grep -r KEY src`, or run `source .env && npm start`.

PostToolUse replaces likely credentials in a tool result with `[REDACTED]` through `updatedToolOutput`, keeping the result's shape. It recognizes private keys, cloud and package registry tokens, webhook URLs, JWTs, URL passwords and likely credentials in assignments and authorization headers. It checks assignments more conservatively than `airgap_redact_secrets` so ordinary source code stays readable. Neither check can catch every secret.

### Factory Droid hook

After upgrading, rerun `airgap setup droid` to refresh the command filter in `~/.factory/hooks.json`.

When `airgap setup` configures Factory Droid (`--droid`/`--factory`, or `~/.factory` or `droid` is detected), it merges these groups into `~/.factory/hooks.json` unless you pass `--no-hook`. Each runs `"<airgap path>" hook droid`:

- `PreToolUse`, matcher `Execute`, with a `commandRegex` that preselects package managers, build tools, test runners, nested shells, network senders and canary paths, and `onFailure: "block"` so a hook that cannot run denies the command.
- `PreToolUse`, matcher `Read|Edit|Grep|Glob|LS`, for canary and secret-file reads.
- `PostToolUse`, matcher `*`, which returns `{"decision":"block","reason":...,"updatedToolOutput":"[REDACTED BY AIRGAP: honeytoken tripwire triggered]"}` for a result that carries a honeytoken, and the same block with the secrets replaced by `[REDACTED]` for a result that carries a high-confidence secret. Droid sends the block reason to the model; current Droid releases do not document `updatedToolOutput`, so the original result may still reach the model.

The Read and PostToolUse groups fail open, so a missing binary cannot block every tool. Rerunning setup replaces the airgap entries in place and keeps other hooks. Project `.factory/hooks.json` never gets the hook. `AIRGAP_HOOK_ALLOW=1` in Droid's environment disables it for a session. Droid 1.25 does not run `PostToolUse` for tool calls made inside its `Script` tool; 1.26.0 and later do.

### Cursor, Codex CLI and Gemini CLI hooks

When `airgap setup` configures Cursor (`--cursor`), Codex CLI (`--codex`) or Gemini CLI (`--gemini`), it installs user-level hooks unless you pass `--no-hook`:

- **Cursor** (`~/.cursor/hooks.json`): `beforeShellExecution` and `beforeReadFile`, running `"<airgap path>" hook cursor`. `beforeReadFile` also checks the file contents Cursor sends and denies high-confidence secrets before the read reaches the model.
- **Codex CLI** (`~/.codex/hooks.json`): `PreToolUse` and `PostToolUse` with the same matchers as Claude Code, running `"<airgap path>" hook codex`.
- **Gemini CLI** (`~/.gemini/settings.json`): `BeforeTool` and `AfterTool` (matcher `*`, timeout `30000` ms), running `"<airgap path>" hook gemini`, merged atomically with `mcpServers.airgap`.

### `--yolo-safe` preset

`airgap setup --yolo-safe` enables hooks, the secret-file deny list, `PostToolUse` high-confidence secret redaction and honeytokens for every selected hook-capable client (Claude Code, Droid, Cursor, Codex, Gemini CLI) and prints every active protection and changed file. It refuses `--no-hook`, `--no-honeypot`, `--rules-only`, or a selection with no hook-capable client.
See the [VS Code reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration), [Cursor guide](https://cursor.com/guides/coding-agent-mcp), and [Claude Code scopes](https://code.claude.com/docs/en/mcp).

Setup updates owned launch fields and discovered environment values. It retains unrelated root keys, other servers, custom airgap fields, and unrelated environment variables. Existing editor credentials survive when no replacement is discovered. Setup changes only its own lines in a JSON file: the order, indentation and line endings of the rest stay as you wrote them.

When converting an existing airgap entry to stdio, stale remote-only URL, header and OAuth fields are removed so they cannot override the local command.

All files are preflighted before writes. Malformed JSON, invalid object shapes, symlinks and oversized files fail instead of causing a reset. JSON comments and trailing commas are not accepted. Changed files use same-directory temporary files and atomic replacement. A detected concurrent edit aborts that write; close editors that rewrite settings during setup. An I/O failure can leave earlier files applied; rerunning safely completes remaining work.

## Credentials

`Config::discover()`, which the MCP server uses, resolves process environment and trusted `.env` / `cloudvet.env` files in the current directory and four parents. Process values win. Provider base URLs are accepted only from the process environment. Dedicated compute and inference keys fall back to `GMI_API_KEY`. In a terminal, `airgap doctor`, `airgap exec` and `airgap replay` also read the settings setup saved for your editors when the process environment does not select a provider. Saved settings win over keys in a workspace `.env`, as they do in the editor, so a repository cannot redirect your code to another account.

Discovered AgentBox, MaaS, E2B, Daytona, Runloop, Blaxel, Vercel and InstaBox keys are stored in plaintext only in user-level editor configs (`~/.claude.json`, `~/.cursor/mcp.json`, `~/.factory/mcp.json`, `~/.gemini/config/mcp_config.json`). Workspace files (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.factory/mcp.json`) are not a place to store credentials. Setup only removes a fixed list of key names. To remove a stored key, delete it from those user-level files. Check the selected backend after switching providers. VS Code has no user-level file in setup, and setup warns you about it, so supply keys through the process environment or a `.env` file. Setup prints paths and statuses, never key values. Unix config files written by setup use mode 0600; Windows files inherit directory ACLs. Review diffs before committing. Setup does not stage files or modify ignore rules. Only run it in a trusted workspace.

Non-default model, region, instance type and provider URLs are carried into editor configuration. Setup writes `AIRGAP_SANDBOX_BACKEND` when you have chosen a backend. If you have not, it says so and keeps any backend already in the file. If you choose no provider, setup prints a warning and still configures the editors. Local redaction and manifest scanning need no keys.

## Company proxies and certificates

airgap trusts the certificates your computer trusts, plus a built-in public list for machines without one. If your company inspects HTTPS traffic and its certificate is installed on your computer, airgap needs no setup. Otherwise set `SSL_CERT_FILE` to the certificate's PEM file.

To send airgap's requests through a proxy, set `HTTPS_PROXY`, for example `http://proxy.example.com:8080`. `ALL_PROXY` works too, and `NO_PROXY` lists the hosts to reach directly. HTTP, HTTPS and SOCKS proxies work. If the address is not valid, airgap warns you and makes no HTTPS requests. Local backends and scanners still work.

Your editor starts airgap, so set these in the system environment or in the `env` block of the `airgap` entry in your editor's settings. airgap ignores them in a workspace `.env` file. Terminal commands such as `airgap run` and `airgap doctor` do not read them from your editor's settings, so set them in your shell or system environment too. They apply to airgap's own requests, not to commands inside a sandbox.

`npx -y airgap-mcp` first downloads airgap with Node.js, which has its own settings. Behind a proxy, set `NODE_USE_ENV_PROXY=1` as well as `HTTPS_PROXY` (Node.js 22.21 or 24 and newer). For a company certificate, set `NODE_EXTRA_CA_CERTS` to its PEM file. Or download airgap another way and set `AIRGAP_BINARY` to its path.

## Routing instructions

Setup manages a delimited block in `.cursorrules`, `CLAUDE.md` and `AGENTS.md` (read by Factory Droid and other agents). VS Code setup also updates `.github/copilot-instructions.md`. Text outside that block is preserved. Incomplete or duplicate blocks fail preflight.

`--rules-only` changes only `.cursorrules`, `CLAUDE.md` and `AGENTS.md`, without reading editor configuration or discovering keys. Instructions tell agents that "use airgap", or any request to run, test, build or verify code, means they should pick and sequence the Airgap tools themselves: scan external issue or PR text with `airgap_scan_injection`, audit manifests with `airgap_audit_supply` before installing, run commands with `airgap_sandbox_run` on explicit snapshots, verify diffs with `airgap_verify_patch`, and redact logs and diffs with `airgap_redact_secrets`. Failures are reported instead of silently falling back to host execution.

Rules cannot disable other tools, approve a server or guarantee agent behavior. Configure client permissions if remote-only execution is required.

## Doctor

`airgap doctor` checks the selected backend, including one that setup saved in your editor settings, and, when a MaaS key is set, the MaaS model catalog, with a ten-second timeout per request. It lists the editors that have airgap registered; having none is not a failure, because the command line works without one. Failures return a nonzero exit code without raw provider error bodies or credential values.

When every check passes, doctor prints a two-line summary. Failed checks are always printed with a suggested fix. `--verbose` or `-v` lists every check and registered config path. In a terminal, a spinner runs on stderr while the network checks are in flight.

With the AgentBox backend and a compute key, `airgap doctor` can start a billable sandbox to test command execution. `--offline` skips that probe and the update check, but provider checks can still use the network. Use `airgap_config_check` for local status only. A successful check does not guarantee patch execution. See the [validation record](validation.md) for the HTTP 403 behavior.

The first time setup completes or doctor passes in an interactive terminal, airgap prints one line asking for a GitHub star and creates `~/.airgap/star-prompt-shown` so it never asks again. It is skipped when output is not a terminal, when `CI` is set, or when `AIRGAP_NO_STAR_PROMPT` is set.

## Uninstall

```sh
airgap uninstall --dry-run   # list what would be removed
airgap uninstall             # list it, ask, then remove it
airgap uninstall --yes       # do not ask
airgap uninstall --project   # clean only this folder and keep airgap installed
```

It removes the `airgap` entries, hooks and `mcp__airgap__*` rule from the editor settings listed above, the airgap block from `CLAUDE.md`, `AGENTS.md`, `.cursorrules` and `.github/copilot-instructions.md`, the honeytokens, the installer's PATH line and the program itself. The rest of each file stays as you wrote it, including its formatting. A file is deleted only when nothing else is left in it. API keys saved in the `airgap` entries are deleted with them.

- Project files are cleaned in the current folder and your home folder. If you ran setup in other projects, run `airgap uninstall --project` in each one first.
- A file it cannot edit safely, such as JSON with comments, is listed for you to edit by hand. The program then stays until you fix that file and run the command again, because a leftover hook that points at a missing program can block commands in your editor.
- `~/.airgap/audit.jsonl` is kept because it is your record of past runs.
- If you moved the honeytokens with `AIRGAP_HONEYTOKENS_FILE`, delete those files yourself. Uninstall removes only the ones in `~/.airgap`.
- `permissions.defaultMode` in Claude Code is kept, because airgap cannot tell who set it. If it is `bypassPermissions`, uninstall says so.
- On Windows a running program cannot delete itself, so uninstall prints the command that deletes it. The user PATH entry stays, because other tools can share that folder.
- If you installed `airgap-mcp` globally with npm, also run `npm uninstall -g airgap-mcp`. If you used `cargo install`, run `cargo uninstall airgap`.

## Installer options

The installers support x86_64 and ARM64 on Linux, macOS and Windows. They require published release assets and checksums. Linux/macOS require Bash, curl, tar and sha256sum or shasum. Windows uses PowerShell and .NET. No Rust or Python runtime is needed.

- `AIRGAP_VERSION` pins a release version.
- `AIRGAP_INSTALL_DIR` chooses an absolute directory. Defaults use writable `/usr/local/bin`, existing `~/.cargo/bin`, or `~/.local/bin` on Unix; Windows uses `%USERPROFILE%\.cargo\bin`.
- `AIRGAP_NO_PATH_UPDATE=1` skips shell-profile or Windows user-PATH updates for portable installs. Editor entries still use the absolute executable path.

The shell installer appends PATH to the relevant profile when needed, leaving symlinked profiles untouched. For Bash that is `~/.bashrc` and the file your login shell already reads: `~/.bash_profile`, `~/.bash_login` or `~/.profile`. Windows updates user PATH when permitted. A new terminal may be needed to invoke `airgap` by name; editors may need a reload regardless of PATH.

Checksums are verified before replacement. Invalid checksums and unexpected executable/archive shapes fail. A checksum provides integrity, not a publisher signature. CI artifacts and drafts are not published releases. See [the release process](releasing.md).
