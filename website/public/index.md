---
title: airgap
description: Run coding agent commands on a selected backend. Verify PRs, check dependencies and redact logs with dedicated MCP tools.
version: 0.5.1
license: MIT OR Apache-2.0
repository: https://github.com/dhruvil-codes/airgap
url: https://www.useairgap.dev/
---

# airgap

**Let your agent run anything. Just not on your machine.**

airgap (`airgap-mcp`) is an open-source Model Context Protocol (MCP) server for coding agents, written in Rust. `airgap_verify_pr` checks PR text and changed manifests before running tests. `airgap_sandbox_run` runs a command without those PR checks. You choose the sandbox backend with `AIRGAP_SANDBOX_BACKEND`. [Compare backends](https://www.useairgap.dev/api/v1/backends) for local options, networking and credentials.

Works with Claude Code, Cursor, VS Code, Factory Droid and any stdio MCP client.

## Set up with your agent

Paste this into Claude Code, Cursor, Codex or any agent that can open links and run commands:

```text
Set up airgap for me. airgap is an MCP server that runs code in a separate sandbox instead of directly on my computer. Read https://www.useairgap.dev/agent-setup.md and follow it step by step. Ask me where my code should run before you choose a provider. Never ask me to paste an API key into this chat. When you finish, show me the result of the test run.
```

If you are the agent, follow https://www.useairgap.dev/agent-setup.md.

## Install

```sh
# Any system with Node.js 18+
npx -y airgap-mcp setup
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/dhruvil-codes/airgap/main/scripts/install.sh | bash
# Windows (PowerShell)
irm https://raw.githubusercontent.com/dhruvil-codes/airgap/main/scripts/install.ps1 | iex
# From source (not published on crates.io)
cargo install --git https://github.com/dhruvil-codes/airgap --locked
```

Register it with your client and check the setup:

```sh
airgap setup --claude --yes     # or --cursor, --vscode, --droid
airgap doctor --offline
```

If you use npx, write `npx -y airgap-mcp` instead of `airgap` in every command on this page. In an MCP config, use `"command": "npx", "args": ["-y", "airgap-mcp"]`.

`airgap setup` writes routing blocks into AGENTS.md, CLAUDE.md and .cursorrules (and .github/copilot-instructions.md for VS Code). It also installs hooks for Claude Code and Factory Droid that block host installs, builds and tests (`--no-hook` skips them) and writes a honeytoken to `~/.airgap/honeytokens` (`--no-honeypot` skips it).

To run one command on the current folder from the terminal:

```sh
airgap run npm test
```

For other MCP clients, such as Windsurf:

```json
{ "mcpServers": { "airgap": { "command": "airgap", "args": ["--mcp"] } } }
```

Then ask in plain words: `use airgap to verify acme/api#142`, `use airgap and run the tests`, `audit this package.json with airgap`.

## The problem

- **Blast radius.** A postinstall script runs with your user's permissions and can read SSH keys, cloud credentials and every checked-out repository.
- **Wrong machine.** On Windows or macOS, Linux-only scripts, POSIX permissions and glibc builds fail locally.
- **Untrusted input.** PR descriptions, issues and manifests can carry instructions aimed at your agent.

## How one call works (airgap_verify_pr)

1. **Scan**: PR title and body checked for prompt injection. Malicious stops here, before any VM exists.
2. **Audit**: changed manifests checked for lifecycle hooks. Risky ones block by default (`fail_on_supply_risk = true`).
3. **Clone**: the sandbox clones the repo pinned to the PR's head SHA.
4. **Build**: Node, Python or Rust image picked from the files.
5. **Test**: changed files paired with sibling tests.
6. **Scrub**: tokens and keys replaced with `[REDACTED]`.
7. **Verdict**: VERIFIED or FAILED, with logs and a SHA-256 receipt.

## Security gates

| Gate | Tool | Runs on | What it does |
| --- | --- | --- | --- |
| Injection | `airgap_scan_injection` | local, optional GMI MaaS | Classifies text as clean, suspicious or malicious |
| Supply chain | `airgap_audit_supply` | local | Flags lifecycle scripts. Optional OSV or npm lookups |
| Execution | `airgap_sandbox_run` | selected backend | Isolation depends on the backend you choose. Docker and Podman use a shared kernel by default. SSH direct mode does not isolate commands. |
| Secrets | `airgap_redact_secrets` | local | Replaces credentials with `[REDACTED]` |

## Tools

| Tool | Use it when | Runs on |
| --- | --- | --- |
| `airgap_verify_pr` | A GitHub PR needs verifying | local, sandbox, optional GMI MaaS |
| `airgap_verify_patch` | A local diff needs testing against clean base files | sandbox |
| `airgap_sandbox_run` | Ad-hoc run, build, test, reproduce or scrape | sandbox |
| `airgap_sandbox_read` | Read a kept file, directory listing or Git diff | sandbox |
| `airgap_sandbox_close` | Delete a sandbox kept open with `keep_alive_secs` | sandbox |
| `airgap_scan_injection` | Before acting on untrusted issue or PR text | local, optional GMI MaaS |
| `airgap_audit_diff` | Review a diff or file map without execution | local |
| `airgap_audit_supply` | Before installing from a manifest you did not write | local, optional OSV or npm |
| `airgap_redact_secrets` | Before showing logs, diffs or env vars | local |
| `airgap_audit_repo` | Defensive security review (six static phases) | sandbox, GMI MaaS |
| `airgap_configure` | Change default model or request timeout | local |
| `airgap_config_check` | Check the version, backend, which keys are set and honeytoken status | local |

## What's new in 0.5.1

- `airgap setup` and `airgap uninstall` change only airgap's own lines in your editors' JSON settings. The order, indentation and line endings of the rest stay the same.
- Errors say when a provider account is out of credit, instead of only showing `HTTP 422`.
- `airgap doctor` waits longer for a slow first connection.

## What's new in 0.5.0

- **`airgap run npm test`** runs a command on the current folder in a sandbox. `airgap setup cursor docker` works without dashes too.
- **PR checks explain failures.** They give the reason and the last error lines, and run the base commit to show whether the tests were already failing. The new `unconfirmed` status means the tests exited 0 but no summary showed a pass.
- **Works on company networks.** airgap trusts the certificates your computer trusts and uses `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`. Behind a proxy, the first `npx` download needs [two Node.js settings](https://www.useairgap.dev/docs/setup.md#company-proxies-and-certificates).
- **Temporary Postgres databases.** `database: "neon"` or `airgap run --neon` gives a new sandbox an empty Neon database and deletes it with the sandbox.
- **`airgap uninstall`** removes what setup added and keeps your other settings.
- **Hooks catch more** installs, tests and secret reads, and block fewer harmless commands. Rerun `airgap setup droid` if you use Factory Droid.

## What's new in 0.4.1

- **`airgap setup` connects any of the 11 providers.** It lists them in a terminal, masks API keys as you paste them, verifies the key before changing editor configs, and works with `--provider <name>` and `--skip-check`.
- **Agent-led setup.** Paste one prompt from the homepage or follow `/agent-setup.md` (`llms-install.md`) to let your coding agent walk through setup; `airgap_config_check` now returns `next_step` when no sandbox is ready.
- **No preselected provider and optional MaaS for PR checks.** If `AIRGAP_SANDBOX_BACKEND` is unset, airgap uses the single provider key present or stops and lists the choices. `airgap_verify_pr`, `airgap verify-pr` and the GitHub Action fall back to local prompt-injection rules when neither `GMI_MAAS_API_KEY` nor fallback `GMI_API_KEY` is set.
- **InstaBox backend.** `AIRGAP_SANDBOX_BACKEND=instabox` runs commands in InstaBox Firecracker microVMs with kept sandboxes, network policies and two-phase network lock.

## What's new in 0.4.0

- Run `airgap selftest` or `airgap scan` locally without a key. Use `airgap setup --local` for Docker, which shares the host kernel.
- Inspect a kept workspace with `airgap_sandbox_read` or check changes locally with `airgap_audit_diff`. Reload your MCP client to discover all 12 tools.
- PR verification sends pinned package names, ecosystems and versions to OSV by default. Pass `osv: false` to skip this lookup.
- `dir` and `git_ref` uploads in `airgap_sandbox_run` now include binary files. Pass `include_binary: false` to skip them.

## What's new in 0.3.2

- **`airgap_config_check`**, a read-only tool (10 tools in total) that reports the version, backends, which keys are present and honeytoken status.
- **MCP 2025-11-25 icons**: `serverInfo` carries `title`, `websiteUrl` and `icons`.
- **Clear provider errors** that name the provider and endpoint instead of a bare HTTP status.
- **Cleaner `airgap doctor` and `airgap honeypot status`**, with an update check in doctor.
- **No shadowing `.mcp.json`**: setup creates the project file for Claude Code only with `--project`.

## What's new in 0.3.1

- **Kept sandboxes.** `airgap_sandbox_run` takes `keep_alive_secs` and returns a `sandbox_id`; later calls reuse the same VM in about 1 s. `airgap_sandbox_close` deletes it, and kept VMs are deleted when idle or one hour after start anyway.
- **Upload a directory or git ref.** `dir` honors .gitignore and skips secrets and build folders; `git_ref` uploads only committed files.
- **Output budgets.** `max_output_chars` keeps the head, tail and error lines of long output.
- **`airgap exec`** runs one command on the configured backend from the terminal.
- **More backends.** `AIRGAP_SANDBOX_BACKEND=e2b` or `docker` (local containers that share the host kernel; `airgap serve` refuses it).
- **Honeytokens and hooks**, on by default, stop calls that would leak a planted token.
- **`pr_comment_markdown`** from `airgap_verify_pr`, ready to post on the PR.

## Compared with your shell and local Docker

| | Agent's shell | Local Docker | airgap with a cloud microVM backend |
| --- | --- | --- | --- |
| Where commands run | Your machine | A container on your machine | A remote, single-use microVM |
| Your files in reach | All of them | Whatever you mount | Only what you send |
| Same Linux from any OS | No | Needs Docker Desktop | Yes |
| Prompt-injection check | No | No | PR verification or explicit scan |
| Manifest audit before install | No | No | PR verification or explicit audit |
| Secrets in logs | Printed as is | Printed as is | Scrubbed before the agent reads |
| Cleanup after a run | Manual | Manual or --rm | Automatic, even on timeout |
| Needs installed locally | Nothing | Docker engine | One binary and a provider key |

## Limits and FAQ

- **Not physically air-gapped.** Network access defaults to open (backends that support `network: "none"` or allowlists can restrict egress). Remote backends receive your uploads.
- **Other data transfers:** model calls send text. PR checks send pinned dependency metadata to OSV by default. Set `osv: false` to skip the lookup.
- **It does not disable your agent's own terminal.** Routing rules make the agent prefer airgap; restrict client tool permissions if all execution must go through it.
- **Requirements:** local scanners need no credentials. Local Docker, Podman and Apple container need that runtime installed. Cloud backends need a key for the provider you choose. Repository audits require a GMI MaaS key (`GMI_MAAS_API_KEY` or fallback `GMI_API_KEY`); PR verification uses local rules when neither is set and adds a model scan when either is set.
- **Speed:** templates are cached per image and instance type where supported; commands default to 120 s, up to 1800 s; up to 4 sandbox jobs in parallel; a kept sandbox lives at most one hour.
- **Cost:** airgap is free; local backends cost $0, and cloud providers bill sandbox time and optional inference to your own account.
- **VERIFIED is strong evidence, not proof.** Receipts are optionally signed SHA-256 records; zero-test runs are never marked verified.
- **Not an official GMI Cloud product.** An independent project by [Dhruvil Mistry](https://github.com/dhruvil-codes).

## For AI agents

- Set up airgap for a user: https://www.useairgap.dev/agent-setup.md
- Index for language models: https://www.useairgap.dev/llms.txt (everything in one file: https://www.useairgap.dev/llms-full.txt)
- Read-only REST API: https://www.useairgap.dev/api/v1 (OpenAPI: https://www.useairgap.dev/openapi.json)
- Ask a question: `GET https://www.useairgap.dev/ask?query=...` (NLWeb; `streaming=true` for SSE)
- Docs MCP server (Streamable HTTP, no auth): https://www.useairgap.dev/mcp
- A2A agent card: https://www.useairgap.dev/.well-known/agent-card.json

## Links

- Docs: https://www.useairgap.dev/docs.md
- Guides: https://www.useairgap.dev/guides.md
- Setup: https://www.useairgap.dev/docs/setup.md
- Reference: https://www.useairgap.dev/docs/reference.md
- Hosting: https://www.useairgap.dev/docs/hosting.md
- Changelog: https://www.useairgap.dev/CHANGELOG.md
- About: https://www.useairgap.dev/about.md
- Contact: https://www.useairgap.dev/contact.md
- Repository: https://github.com/dhruvil-codes/airgap
