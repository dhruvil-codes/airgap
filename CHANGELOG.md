# Changelog

Changes are recorded here before each release.

## [Unreleased]

## [0.5.1] - 2027-01-01

Setup and uninstall leave the rest of your editor settings exactly as you wrote them, and airgap tells you when a provider account has no credit.

### Fixed

- `airgap setup` and `airgap uninstall` change only airgap's own lines in your editors' JSON settings. Before, they reformatted the whole file and sorted its keys.
- When a provider account is out of credit, the error says so. GMI AgentBox showed only `HTTP 422`.
- Provider errors include the provider's error code when it sends one, such as `error=sandbox_placement_fixed`.
- `airgap doctor` waits up to ten seconds for a provider instead of three, so a slow first connection is no longer reported as a failed key.

## [0.5.0] - 2027-01-01

`airgap run npm test` runs a command on your project in a sandbox, with no flags. PR checks explain a failure and test the base commit too, airgap works behind company proxies, and `airgap uninstall` removes what setup added.

### Upgrading from 0.4.1

- Rerun `airgap setup droid` if you use Factory Droid, to update its command filter.
- PR checks have a new `status`, `unconfirmed`: the tests exited 0, but no summary showed that any passed. It is not a pass, so the command line and the GitHub Action still fail by default.
- A failed PR check can start a second sandbox on the base commit. That can double its time and cost.
- `airgap verify-pr` exits 2 when it could not run the check, for example for a PR that does not exist. It exits 1 when the PR is not verified.
- airgap now uses `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` if they are set. It ignored them before.
- `provider` in a receipt is no longer always `gmi`. Update any script that checks for it.
- With Docker, Podman and your own server, the upload now counts against the first command's timeout. Raise `timeout_secs` if a large folder leaves too little time.

### Added

- `airgap run "npm ci && npm test"` runs a command on the current folder. It is `airgap exec --dir . --` in fewer words, and it refuses to upload your home folder unless you name it with `--dir`.
- `airgap setup cursor` and `airgap setup codex e2b`: editor and provider names work without dashes. The flags still work.
- `npm i -g airgap-mcp` also installs the command as `airgap`.
- Temporary Neon databases: `database: "neon"` on `airgap_sandbox_run`, or `airgap run --neon`, gives a new sandbox its own empty Postgres database in `DATABASE_URL` and deletes it with the sandbox. It uses an anonymous Claimable Neon project, or a separate project in your account when `NEON_API_KEY` is set.
- Neon passwords and API keys are redacted from output.
- A PR check that is not verified says why, with the last error lines. After a failure it also runs the base commit, so you can see whether the PR broke the tests or they were already failing.
- `airgap uninstall` removes what setup and the installer added and keeps your other settings. `--dry-run` lists it first and `--project` cleans only the current folder.

### Changed

- Receipts name the backend that ran the code in `provider`, such as `docker` or `e2b`. Before, every receipt said `gmi`. Receipts for a PR that was blocked before a sandbox started say `none`. Old receipts still verify.
- Docker runs are faster, because the files travel with the first command. Median time fell 20 to 35% in our Docker tests. We measured no median speedup on InstaBox.
- PR checks use the Node version the repository asks for, and install Python test dependencies from `pyproject.toml`.
- `airgap doctor` no longer fails only because no editor has airgap registered.
- Downloaded code that is awaited inside `eval`, such as `eval(await (await fetch(url)).text())`, is now a high-severity finding, so it blocks a PR check or a patch check.

### Fixed

- airgap works on company networks. It trusts the certificates your computer trusts, and `SSL_CERT_FILE`, and it uses `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`. Before, it ignored all of them and failed with "network request failed". `npx` downloads airgap with Node.js, which needs [its own settings](docs/setup.md#company-proxies-and-certificates).
- PR checks count passing tests in pnpm, uvu and Node spec output. They reported some passing suites as failed.
- Hooks now distinguish quoted examples from commands, catch more wrapped installs, tests and secret reads, and stop downloaded scripts piped to a shell. Rerun `airgap setup droid` to update Droid's command filter.
- Hooks and `airgap_redact_secrets` recognize more credentials, including registry tokens and webhook URLs. The redactor leaves common variable references, lockfile integrity hashes and build paths intact.
- Clearer errors: `airgap setup` names the word it does not know, a failed `setup_command` is named as the step that failed, and a folder over the upload limit comes with what to do next. Your agent is also told what to do when an account is out of credit or a network request fails.
- The Linux and macOS installer created `~/.bash_profile` when it was missing, which made Bash login shells skip `~/.profile`. It now adds its line to the file your shell already reads. Running it again repairs a computer where that happened.
- The agent hooks blocked `npx -y airgap-mcp exec -- "npm ci && npm test"` as if it ran on your computer. They now allow it, also after `cd folder &&`.

## [0.4.1] - 2026-12-29

`airgap setup` now connects any of the 11 sandbox providers, checks the key before writing editor configs, and works through a copy-paste prompt for your AI agent. No provider is preselected by default, PR verification no longer requires a GMI MaaS key, and InstaBox joins the supported cloud backends.

### Upgrading from 0.4.0

- If you rely on AgentBox and also have another provider's key in your environment, such as `VERCEL_TOKEN`, set `AIRGAP_SANDBOX_BACKEND=agentbox`. User-level editor configs written by `airgap setup` already have it. VS Code has only project settings, so set it there yourself.

### Added

- Optional InstaBox backend: `AIRGAP_SANDBOX_BACKEND=instabox` with `INSTABOX_API_KEY` (optional `AIRGAP_INSTABOX_TEMPLATE`, `INSTABOX_API_URL`). It runs commands in InstaBox Firecracker microVMs and supports kept sandboxes, `"none"`, domain and CIDR allowlists, the two-phase network lock, cost estimates, `airgap doctor` and `X-InstaBox-API-Key` in `airgap serve`. Tested against a mocked InstaBox API and in one live run.
- `airgap setup` connects any provider. In a terminal it lists them, asks for the key with the characters masked, checks that the provider accepts it and then writes your editor settings. `--provider <name>` skips the list, and `--skip-check` skips the check.
- `airgap_config_check` returns `next_step` when no sandbox is ready, so an agent knows what to ask the user to do.
- [`llms-install.md`](llms-install.md) is a step-by-step setup guide for AI agents. The website serves it at `/agent-setup.md` and has a button that copies a prompt for your agent.

### Changed

- **No sandbox provider is preselected.** airgap used GMI AgentBox when `AIRGAP_SANDBOX_BACKEND` was unset. Now it uses the provider whose API key is present, and only when exactly one is. With no key, or keys for several providers, it starts nothing and lists the choices.
- `airgap_verify_pr`, `airgap verify-pr` and the GitHub Action no longer need a GMI MaaS key. Without one, the PR text is checked with local prompt-injection rules and `warnings` says the model scan was skipped. `airgap doctor` treats the key as optional.
- `airgap doctor`, `airgap exec` and `airgap replay` use the provider that setup saved for your editors when the environment does not select one.
- `airgap setup --yes --provider <name>` changes no files when a key is missing or the provider rejects it, and prints the command for the user to run.
- `airgap setup` writes the chosen backend to project configs too, and keeps an existing one when you have not chosen.

### Fixed

- `airgap_verify_patch` compares hunks against the base file so unchanged lines do not trigger false positives while still catching prompt-injection patterns split across existing and added lines.
- Reusing a saved provider across editors preserves saved backend options (including `AIRGAP_DOCKER_RUNTIME` for SSH setups) and redacts overlapping provider keys in error output.

## [0.4.0] - 2026-12-20

You can now inspect files in a kept sandbox and review a diff without running it. The CLI adds a terminal menu, local self-tests and repository scanning. There are 12 MCP tools and 10 sandbox backends. Docker and Podman share a kernel with the host. SSH direct mode runs as the remote user without isolation.

### Upgrading from 0.3.2

- After the release is public, run `npx -y airgap-mcp@0.4.0 --version` or reinstall the standalone binary. Restart your MCP client to refresh tool schemas. Run `airgap selftest` and check the selected backend with `airgap_config_check`.
- Review your upload scope. `airgap_sandbox_run` now includes binary files from `dir` and `git_ref` unless you set `include_binary: false`.
- PR verification sends pinned package names, ecosystems and versions to OSV by default. Set `osv: false` to skip this lookup. Standalone supply checks stay local unless you enable OSV or npm reputation checks.
- Upgrade receipt verifiers alongside the server. Receipts use schema version 2 when the digest includes a cost estimate or any outcome field (`failure_id`, `flaky`, `verdict`). Receipts without either stay on version 1. Signatures are optional and do not attest to provider isolation.
- Review private network allowlists and `.airgap.toml` before upgrading. Use `airgap doctor --offline` to skip the billable AgentBox probe and update check. Provider checks may still use the network.

### Validation and limits

See the [candidate validation record](docs/validation.md) for tested platforms and remaining checks. A provider denial can leave a patch untested. Review the before-run logs for `prove_fix`: a failed command alone does not establish that a test failed. The GitHub Action needs a MaaS key for PR classification even when it uses Docker for compute.

### Added

- Running `airgap` in a terminal opens an OpenTUI menu in release builds. Preview the exact command before pressing Enter. Piped sessions and `--mcp` still start the stdio server. Source builds without the `tui` feature show grouped help instead.
- `airgap selftest` runs the local injection scanner on a bundled malicious issue, the supply audit on a bundled malicious `package.json`, the secret redactor on a fake environment dump and the honeytoken tripwire on an upload carrying a fresh in-memory token. It needs no API key or network, prints a pass/fail line per detector and exits 0 only when all four fire.
- `airgap scan [PATH]` checks a repository with no key or network: agent rule files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.cursor/rules/`, `.windsurfrules`, `.github/copilot-instructions.md`, including nested ones) for prompt-injection patterns, every `package.json`, `requirements*.txt` and `Cargo.toml` with the supply audit, and config files git does not ignore for credentials (by line and kind, never the value). It lists the clients that have airgap configured and exits 1 on any high finding.
- `airgap setup --local` configures the clients with `AIRGAP_SANDBOX_BACKEND=docker` and no cloud keys after checking that `docker version` reaches a daemon, and prints the shared-kernel caveat once. When Docker does not answer it changes no files; when only Podman is installed it says to install Podman's Docker-compatible CLI.
- The GitHub Action tries the release matching its `Cargo.toml`, then the latest release. It stops on a checksum or version mismatch and skips binaries whose `verify-pr --help` lacks `--repo` or `--sarif-out`. If neither release provides a compatible binary, it builds the pinned Action source with Cargo.
- Without `agentbox-api-key` or `e2b-api-key`, the Action selects Docker on the runner. PR classification still requires a MaaS key. The new `comment` input controls PR comments. Set `sarif: true` to upload SARIF 2.1.0 results with `github/codeql-action/upload-sarif`. See the [Action guide](docs/github-action.md).
- `airgap --help` and the README quickstart lead with the no-key path: `selftest`, `scan` and `setup --local`.
- Four new cloud REST sandbox backends, all supporting `"open"`, `"none"` and allowlist network policies, kept sandboxes, `airgap exec`, `airgap doctor`, cost estimates and `airgap serve`:
  - `AIRGAP_SANDBOX_BACKEND=daytona` (`DAYTONA_API_KEY`, optional `AIRGAP_DAYTONA_SNAPSHOT`, `DAYTONA_API_URL`, `DAYTONA_TOOLBOX_URL`). Enforces `networkBlockAll`, `domainAllowList` and IPv4 `networkAllowList` (refuses mixed domain+IP allowlists and IPv6 CIDRs).
  - `AIRGAP_SANDBOX_BACKEND=runloop` (`RUNLOOP_API_KEY`, optional `AIRGAP_RUNLOOP_BLUEPRINT`, `RUNLOOP_API_URL`). Creates and cleans up per-run network policies supporting hostnames and CIDRs together.
  - `AIRGAP_SANDBOX_BACKEND=blaxel` (`BL_API_KEY` or `BLAXEL_API_KEY`, optional `BL_WORKSPACE`, `AIRGAP_BLAXEL_IMAGE`, `AIRGAP_BLAXEL_REGION`, `BLAXEL_API_URL`). Enforces egress through Blaxel's proxy firewall ruleset (hostnames and wildcards; refuses IP/CIDR allowlist entries).
  - `AIRGAP_SANDBOX_BACKEND=vercel` (`VERCEL_TOKEN` with `VERCEL_TEAM_ID`/`VERCEL_ORG_ID` and `VERCEL_PROJECT_ID`, or `VERCEL_OIDC_TOKEN`; optional `AIRGAP_VERCEL_IMAGE`, `AIRGAP_VERCEL_REGION`, `VERCEL_SANDBOX_API_URL`). Uploads gzipped tar archives over `/fs/write`, streams NDJSON command output, and enforces `deny-all` and combined domain+CIDR allowlists.
- `AIRGAP_SANDBOX_BACKEND=podman` runs sandboxes in local Podman containers with the same flags as the Docker backend (no mounts, `--cap-drop ALL`, `no-new-privileges`, CPU, memory and PID limits, `--network none` for network `"none"`). Like Docker, it is refused by `airgap serve`.
- `AIRGAP_SANDBOX_BACKEND=apple` runs sandboxes with Apple's `container` CLI on macOS, where every container is its own lightweight VM with a separate kernel. Containers start detached with `--rm`, no mounts, 2 CPUs and 4 GiB of memory; only network `"open"` is accepted because the CLI has no egress control airgap can rely on. On other operating systems the backend fails with a clear error. Unlike Docker and Podman, `airgap serve` accepts it.
- `AIRGAP_SANDBOX_BACKEND=ssh` runs sandboxes on any Linux host through the system `ssh` client (`AIRGAP_SSH_HOST=user@host`, optional `AIRGAP_SSH_PORT` and `AIRGAP_SSH_KEY`). The default `AIRGAP_SSH_MODE=docker` starts a disposable container on that host with the same hardening flags as the local Docker backend; `AIRGAP_SSH_MODE=direct` runs in a fresh `/tmp/airgap.*` directory as the SSH user and warns on every run that this is not isolation. ssh runs with `BatchMode=yes`, `StrictHostKeyChecking=accept-new` and agent and port forwarding off, files travel over stdin, and no secret is put on the command line. `airgap serve` accepts only docker mode.
- `AIRGAP_DOCKER_RUNTIME` passes an OCI runtime to the Docker and Podman backends, for example `runsc` (gVisor, a user-space kernel that intercepts system calls) or `kata-runtime` (Kata Containers, one lightweight VM per container). Only plain runtime names are accepted, the value is read only from the process environment, and result notes, `airgap exec` and `airgap doctor` say which runtime ran the container.
- New `airgap_audit_diff` tool: a local static scan of the lines a unified diff adds (or every line of passed files) for decode-then-exec, `curl | sh` and `iwr | iex`, reverse shells, credential, `.env` and browser-store reads, environment exfiltration, crypto miners, obfuscated strings and new outbound hosts or IPs. Findings carry file, line, rule, severity and a redacted excerpt.
- `airgap_verify_patch` and `airgap_verify_pr` run the static diff scan before any sandbox starts. A high finding blocks the patch; for a PR it blocks unless `fail_on_supply_risk` is false. Results add `static_findings` (verify_patch) and `diff_scan` (verify_pr), and the PR comment gains a static diff scan row.
- `airgap_audit_supply` and the `airgap_verify_pr` manifest audit cover `package-lock.json`/`npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `pyproject.toml`, `uv.lock`, Makefiles and `.github/workflows/*.yml`: non-registry sources, missing integrity hashes, alternate indexes, `curl | sh` style recipes, `pull_request_target` checkouts of PR code, unpinned third-party actions, printed secrets and script injection. A lockfile over 2 MiB in a PR is noted, not fetched. The PR manifest limit rises from 10 to 20.
- `airgap_verify_pr` queries OSV.dev for exact pinned versions in changed manifests by default (`osv: false` opts out) within a 20-second budget. A failed or slow lookup is reported in the new `warnings` field and the PR comment instead of failing the run; reported malicious-package (`MAL-`) advisories block by default. A `build.rs` added or edited beside a changed `Cargo.toml` is passed to the Cargo audit as build-script context.
- `airgap_audit_supply` takes `reputation: true` for npm `package.json`: it fetches registry metadata for up to 30 dependencies and flags versions or packages published in the last 7 days, install scripts the previous version lacked and publishers who did not maintain the previous version. Only package names are sent; a failed registry call is an error that tells the caller to rerun with `reputation: false`.
- Replay tokens (`agv1_...`) on `airgap_sandbox_run` with `replay: true` and the new `airgap replay TOKEN [--dry-run] [--yes] [--public-key KEY]` command. Tokens hold the run inputs and snapshot SHA-256. Treat them as sensitive because commands can contain private data. Airgap signs tokens when `AIRGAP_RECEIPT_KEY` is set and refuses replay if the current snapshot no longer matches the recorded digest.
- `airgap_sandbox_run` uploads binary files from `dir` and `git_ref` snapshots with their original bytes, to new and kept sandboxes, under the same exclusions, file count and byte limits and honeytoken check as `airgap exec --include-binary`. `include_binary: false` restores the old skip; inline `files` stay UTF-8 text and `include_binary: true` with them is an error.
- `prove_fix: true` on `airgap_verify_patch` runs the tests before and after the patch's code changes in one sandbox, with the patch's own test files (test directories, `test_*`, `*_test.*`, `*.test.*`, `*.spec.*`, `*Test` classes) applied to the before run when they can be split out. The result, card and receipt carry `verdict`: `PROVEN_FIX` (failed before, passed after), `VACUOUS_PASS`, `STILL_FAILING`, `REGRESSION`, `PATCH_NOT_APPLIED`, or `INCONCLUSIVE` for cut-off, flaky or unrecognized runs. Tests inside source files, such as Rust unit tests, cannot be split, so their before run uses the base tests only.
- `repeat` (2 to 5) and `seed` on `airgap_sandbox_run` and `airgap_verify_patch`: the command runs that many times in the same sandbox, each run is reported in `runs`, and `flaky: true` marks runs that disagreed; a flaky patch is not verified. `seed` is exported as `AIRGAP_SEED` and `PYTHONHASHSEED`; the command is not rewritten. A run cut off before every step reported fails closed.
- `failure_id` on failed `airgap_sandbox_run`, `airgap_verify_patch` and `airgap_verify_pr` results: `fail_` plus 16 hex characters of SHA-256 over the failure lines after timestamps, durations, absolute paths, hex ids and line numbers are normalized, so a retry shows whether it hit the same failure. Patch and PR receipts that record it use `schema_version` 2.
- `airgap setup --yolo-safe`: one-flag preset for unattended agent sessions that turns on hooks, the secret-file deny list, `PostToolUse` secret redaction and honeytokens across every selected hook-capable client and prints every protection and file changed.
- Client configuration updates: Cursor (`~/.cursor/hooks.json` with `beforeShellExecution` and `beforeReadFile`), Codex CLI (`~/.codex/config.toml` with preserved comments and `~/.codex/hooks.json`), Gemini CLI (`~/.gemini/settings.json` with `mcpServers.airgap` plus `BeforeTool`/`AfterTool` hooks) and OpenCode (`~/.config/opencode/opencode.json` and optional workspace `opencode.json` under `mcp.servers.airgap`). Flags: `--codex`, `--gemini`, `--opencode`.
- The agent hooks deny reads of host secret files: `.env` and `.env.*` (not `.env.example`, `.env.sample`, `.env.template`), `~/.aws/*`, `~/.ssh/*` (not `*.pub`), `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.tfstate`, `*.tfvars`, `.netrc`, `.pypirc`, `.git-credentials`, `~/.npmrc`, `~/.docker/config.json`, `~/.kube/config` and gcloud credentials. File tools (Read, Edit, Grep, Glob, LS) and shell commands that print, copy or upload them (`cat`, `head`, `tail`, `grep`, `cp`, `base64`, `curl -F @file`, `< file`, `Get-Content`, `type`) are covered, in Unix and Windows path forms. The denial tells the agent to ask the user or use `airgap_redact_secrets`. `AIRGAP_HOOK_ALLOW_SECRET_READS=1` turns this off. The Claude Code `PreToolUse` matcher is now `Bash|PowerShell|Read|Edit|MultiEdit|Grep|Glob|NotebookEdit`, and Droid's file-tool group matches `Read|Edit|Grep|Glob|LS`.
- `PostToolUse` redacts high-confidence secrets (private keys, AWS key IDs, GitHub, OpenAI and Slack tokens, JWTs, URL passwords) from tool results: Claude Code gets the same-shaped result with `[REDACTED]` through `updatedToolOutput`, and Droid gets a block with a redacted `updatedToolOutput`. Unlike a honeytoken, a secret does not end the turn. `AIRGAP_HOOK_ALLOW_SECRET_READS=1` turns this off too.
- `airgap scrub-transcripts [--dry-run] [--path DIR]...` redacts secrets in Claude Code (`~/.claude/projects`) and Droid (`~/.factory/sessions`) `*.jsonl` transcripts in place. It rewrites only JSON string values (not keys, IDs or signatures, and not lines that are not JSON), copies each changed file to `<file>.bak` (or `.bak.N`) first, skips a file that changes while it is scrubbed, and never prints secret values; `--dry-run` prints counts only.
- Local audit log at `~/.airgap/audit.jsonl`: hash-chained JSON entries for audited runs with the redacted command, backend, result, duration, estimated cost, finding summaries and receipt digest, with no file snapshots. `AIRGAP_AUDIT_LOG=0` turns it off.
- `airgap audit-log verify` checks the hash chain and prints the head hash; `airgap audit-log export --format jsonl|sarif [--out PATH]` writes the log as JSON lines or SARIF 2.1.0 for GitHub code scanning.
- Policy files: a system policy (`/etc/airgap/policy.toml`, `%ProgramData%\airgap\policy.toml` on Windows) and a repository `.airgap.toml` set `allowed_backends`, `[network] default`/`max`, `require_signed_receipts`, `block_on_supply_severity`, `max_timeout_seconds` and `monthly_budget_usd`. The repository file can only tighten the system policy, and an invalid file stops startup.
- Sandbox results and receipts carry `est_cost_usd`, estimated from published cloud provider list prices (AgentBox per started minute; E2B, Daytona, Runloop, Blaxel and Vercel per second; local and SSH backends $0). The cost is covered by the receipt digest and signature.
- `airgap usage [--month YYYY-MM]` totals runs, sandbox time and estimated cost by backend from the audit log.
- `AIRGAP_MONTHLY_BUDGET_USD` (or policy `monthly_budget_usd`) refuses paid cloud runs once this month's estimated spend reaches the cap, and fails closed when the audit log is off or does not verify.
- `airgap_audit_supply` takes `osv: true` to query the OSV.dev batch API for exact pinned versions in `package.json`, `requirements.txt` and `Cargo.toml`. Results add `advisories` (ID, severity, summary), `osv_scanned` and `osv_queries`, and the card shows the OSV scope. The call sends only package names, ecosystems and versions; a failed query is an error and tells the caller to rerun with `osv: false`. The base URL is `AIRGAP_OSV_API_URL`, read only from the process environment.
- Optional Ed25519 receipt signing. Set `AIRGAP_RECEIPT_KEY` to a 32-byte key (hex or base64) to sign each new receipt's SHA-256 digest. `airgap verify-receipt --file PATH [--public-key KEY]` checks the digest and signature and can pin the expected signer.
- Per-run network policy on `airgap_sandbox_run` and `airgap_verify_pr`: `"open"` (default), `"none"`, or an allowlist. GMI AgentBox rejects anything but `"open"`; Docker enforces `"none"` with `--network none` and rejects allowlists; E2B maps the policy to `allow_internet_access` or `network.allowOut`/`denyOut`. A backend that cannot enforce the request fails the call, and reusing a kept sandbox through `sandbox_id` rejects a non-open policy request.
- `airgap verify-pr`, the CI entry point for `airgap_verify_pr`: it prints the result card, posts or updates one marker comment on the pull request, and exits non-zero when the PR is not verified (`--no-fail` opts out). The new `action.yml` composite action installs the binary, maps its inputs to the key environment, and runs the command on the triggering PR without checking out PR code on the runner.
- Network allowlist presets: `preset:npm`, `preset:pypi`, `preset:cargo`, `preset:github`, `preset:go` and `preset:rubygems` expand to those registries' hostnames (listed in `docs/reference.md`). The 64-entry limit applies after expansion.
- Release version automation: `scripts/bump-version.mjs` updates or verifies all 18 version files in lockstep with `Cargo.toml`, CI checks version sync and runs `npm/test/launcher.test.js`, and the release workflow verifies all 6 target archives and `.sha256` checksums, writes `SHA256SUMS.txt`, and creates a draft GitHub Release on `v*` tags.
- Dark and light MCP icons (inline SVG and 64x64 PNG data URIs on `serverInfo` and all 12 tools), top-level `Tool.title`, `serverInfo.description`, `server.json` HTTPS icons, and unauthenticated CORS-enabled `GET /mcp/server-card` and `GET /.well-known/mcp/server-card.json` endpoints in `airgap serve`.
- Live MCP progress notifications (`notifications/progress`) with monotonic step counts and 10-second heartbeats during long-running commands, plus cooperative request cancellation cleanup (`notifications/cancelled`) across `AgentBox`, kept sandboxes, `airgap_verify_pr`, `airgap_scan_injection` and `airgap_audit_repo`.
- Draft 2020-12 `outputSchema` on all 12 tools matching their serialized `structuredContent` JSON payloads.
- Two-phase network lock: `setup_command` and `lock_network_after_setup: true` on `airgap_sandbox_run`, and `lock_network_for_tests: true` on `airgap_verify_pr`. Phase 1 installs dependencies with the requested `network` policy, then airgap locks outbound egress to `"none"` before running Phase 2 tests or commands. Supported on E2B, Daytona, Vercel, Docker, Podman (netavark) and SSH docker mode; unsupported backends fail closed.
- Read-only MCP Resources (`airgap://status`, `airgap://sandboxes`, `airgap://policy`, and stdio-only `airgap://audit/recent`) and built-in MCP Prompts (`verify-pr`, `security-audit`, `sandbox-repro`, `triage-issue`).
- New `airgap_sandbox_read` tool (12 tools total): reads a file (`mode: "file"`), lists a directory (`mode: "list"`) or returns a unified `git diff` (`mode: "diff"`) from a kept sandbox by `sandbox_id`, with path validation, byte and entry caps (128 KiB default / 512 KiB max; 500 entries default / 2000 max), honeytoken screening and secret redaction.
- Full cloud BYOK headers in `airgap serve`: `X-Airgap-Backend`, `X-E2B-API-Key`, `X-Daytona-API-Key`, `X-Runloop-API-Key`, `X-Blaxel-API-Key`, `X-Blaxel-Workspace`, `X-Vercel-Token`, `X-Vercel-Team-Id` and `X-Vercel-Project-Id`. Sending one provider's key infers that backend; ambiguous multi-provider keys or local backends return 400, policy-disallowed backends return 403, and switching backends or setting `--require-byok` clears managed server credentials.
- MCP Tasks (SEP-2663, `io.modelcontextprotocol/tasks`) for `airgap_sandbox_run`, `airgap_verify_pr`, `airgap_verify_patch` and `airgap_audit_repo`. Clients declaring the tasks extension receive a `CreateTaskResult` handle immediately, poll `tasks/get` (receiving stage updates and 10-second heartbeats in `statusMessage`) and can stop a running sandbox cooperatively via `tasks/cancel`. Tasks are isolated per tenant (32 active tasks per owner). Fast tools and clients without the tasks extension keep synchronous responses.

### Changed

- Network allowlists reject entries that are or contain private, loopback or cloud metadata destinations (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `169.254.0.0/16`, `100.100.100.200`, `::1`, `fc00::/7`, `fd00:ec2::254`, `metadata.google.internal`, `localhost` and others, including IPv4-mapped forms and covering ranges such as `0.0.0.0/0`), and numeric hostnames such as `0xa9fea9fe`. Set `AIRGAP_ALLOW_PRIVATE_EGRESS=1` in the server environment to allow them. Allowlists that named `10.0.0.0/8` now fail.
- E2B sandboxes in `"open"` network mode are created with `network.denyOut` listing the private and metadata IPv4 ranges, unless `AIRGAP_ALLOW_PRIVATE_EGRESS=1` is set.
- A network policy the backend cannot enforce now fails with an error that names the backend and lists which backends enforce `"open"`, `"none"` and allowlists.
- Narrowed the agent rule block (`src/setup.rs`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `rules/airgap-security.mdc`) so Airgap triggers for explicit sandbox requests and untrusted/external code instead of intercepting ordinary local edits, builds, or tests.
- Provider errors include support IDs (`cf-ray`, `request_id`, `trace_id`) and say when Cloudflare blocked the request, without echoing remote text.
- The verify_patch result card says `FALLBACK: ran via sandbox_run fallback` when a provider execution error made it fall back.
- `airgap doctor` runs a small AgentBox command (`airgap-exec-ok`) to check the execution endpoint, unless `--offline` is set.

### Fixed

- Changed how AgentBox receives commands and added a fallback for eligible patch execution failures. This does not guarantee that every account or image will accept a command.
- AgentBox runs with timeouts above 280 seconds now poll for completion instead of waiting for one long execution request.
- Fixed a wake-up race in kept sandbox cleanup and preserved completed manifest findings when another PR lookup times out.
- `prove_fix` requires evidence of a failing baseline test. A missing runner or a failed command alone no longer counts as proof.
- PR checks keep advisory IDs returned by OSV even when fetching the details fails or times out. A PR blocked before execution reports no sandbox run and zero compute cost.
- Result cards describe the backend that ran the command. Docker shares the host kernel, and SSH direct mode provides no isolation.
- Cancelling a kept command retires its workspace rather than allowing another command to run alongside unfinished work. Paid reuse now checks the monthly budget.
- `airgap serve --require-byok` rejects keyless default backends. Reconfiguring an editor clears stale backend and SSH mode settings.
- Replay previews include the setup command, effective network policy and network lock. Audit export refuses to overwrite its input log, including through a file alias.
- Replaced the yanked `pin-project-lite` 0.2.17 with 0.2.19 in `Cargo.lock`.
- Vercel requests validate the API URL before attaching credentials, including when Rust callers set the URL directly.
- Running `airgap setup --yes` in the home directory no longer schedules duplicate writes to Cursor, Droid or Claude settings.
- The Rust source package now excludes nested copies of top-level files, including website dependency READMEs and npm licenses.

### Performance

The same 2,300 warm calls across 23 local MCP workloads took 4.90 seconds instead of 148.67 seconds on the benchmark VM. Excluding the largest JSON case, the improvement was 8.2×. These are release-profile builds of two development revisions compared on the same inputs, not a comparison against the public 0.3.2 binary or a measure of cloud startup. See [method and results](docs/performance.md).

## [0.3.2] - 2026-12-05

### Added

- `airgap_config_check`, a read-only tool that reports `version`, `active_backend`, `supported_backends`, `sandbox_ready`, `honeypot_active`, `honeypot_tokens`, `keys_present` (`agentbox`, `maas`, `e2b`, `github` booleans, never values), `active_model` and `timeout_seconds`. The server now has 10 tools.
- MCP `serverInfo` carries `title`, `websiteUrl` and `icons` (SVG favicon and a 400x400 PNG), per the 2025-11-25 spec.
- `airgap doctor` checks npm (then the latest GitHub release) for a newer version, in parallel with the other checks and with a 2-second limit; `--offline` skips it.
- `airgap setup --project` creates the workspace `.mcp.json` for Claude Code.

### Changed

- Provider errors name the provider and a sanitized endpoint, e.g. `GMI AgentBox POST /deployments/.../tasks returned HTTP 404` or `GMI MaaS POST /chat/completions returned HTTP 404`, instead of a bare `provider returned HTTP 404` that agents could mistake for a GitHub 404. E2B and AgentBox cleanup errors follow the same form.
- `airgap setup` no longer creates a keyless project `.mcp.json` when it configures Claude Code, because Claude Code ranks it above the keys in `~/.claude.json`. An existing one is still updated; pass `--project` to create one.
- Every tool description uses one layout: summary, `Best for`, `Inputs`, `Returns`, `Next`, `Instead use`.
- `airgap doctor` prints a short summary: version and update status, active and supported backends, keys, gateways, honeytokens, installed Claude Code and Droid hooks, connected clients and a star link. Failed checks still expand with a remedy.
- `airgap --help` lists only `setup`, `doctor`, `exec`, `honeypot`, `serve` and `--mcp`, one line each.
- `airgap honeypot status` and `rotate` print three plain lines: `Honeytokens`, `Bait file` and `Guarding`.
- Brand refresh: the terminal banner uses the site palette (`#ff5714` and `#f3f2ee`) with a stacked-layers mark, tool result cards use `◈` instead of the shield emoji, and the star prompt starts with `⭐`.

## [0.3.1] - 2026-12-05

### Added

- Honeytokens, on by default. `airgap setup` writes a random 32-character token to `~/.airgap/honeytokens` and a decoy `~/.airgap/canary.env` outside any repository (`--no-honeypot` skips it). A token in an uploaded file, command or script stops the call before anything is sent; a token in sandbox output (`airgap_sandbox_run`, `airgap_verify_patch`, `airgap_verify_pr`, `airgap_audit_repo`, `airgap exec`) suppresses the output, deletes the sandbox at once (kept sandboxes included) and returns a tripwire error that names the token unless `AIRGAP_HONEYTOKEN_NO_ECHO=1`. Matching uses Aho-Corasick in linear time and runs before redaction. Tokens follow Anthropic's canary format (8 to 256 printable ASCII, no spaces or `" \ / < > &`). New `airgap honeypot status|rotate|add|init`; `init PATH` plants an extra decoy and never overwrites. The tokens file path and the no-echo switch are read only from the process environment, never from a workspace `.env`.
- Claude Code hooks are on by default when `airgap setup` configures Claude Code (`--no-hook` skips them, `AIRGAP_HOOK_ALLOW=1` turns them off for a session). `PreToolUse` now covers `Bash|PowerShell|Read` and also denies reads of the canary and tokens files and any input carrying a honeytoken. A new `PostToolUse` hook (`*`) blocks any tool result that contains a honeytoken and replaces it, keeping the result's shape, with `[REDACTED BY AIRGAP: honeytoken tripwire triggered]`. The plugin `hooks/hooks.json` registers both. Rerunning setup upgrades an older airgap hook entry in place.
- `airgap hook droid`, the same guard for Factory Droid. `airgap setup` writes it to `~/.factory/hooks.json` when it configures Droid (`--no-hook` skips it): `PreToolUse` on `Execute` (filtered by `commandRegex`, `onFailure: "block"`) and `Read`, and `PostToolUse` on `*`, which blocks results that carry a honeytoken with `updatedToolOutput` set to the redaction notice and `continue: false`, so Droid cancels the remaining tool calls and ends the turn.
- `airgap exec --no-echo-token` leaves the matched token out of tripwire errors, like `AIRGAP_HONEYTOKEN_NO_ECHO=1`.
- `max_output_chars` (1000 to 1000000, default 20000) on `airgap_sandbox_run`, `airgap_verify_patch` and `airgap_verify_pr`. Longer output keeps its head, its tail, and error and test-summary lines from the middle; test counts are read before shortening and results report `output_compacted`.
- `airgap_verify_pr` returns `pr_comment_markdown`, a PR-ready summary with the airgap logo and a "Verified by airgap" footer; the summary card and the repository PR template carry the same footer.

- Local stdio callers can select a directory or committed Git ref as the snapshot for `airgap_sandbox_run`, including kept sandboxes, and `airgap_verify_patch`. Sources are mutually exclusive, respect Git ignore rules, exclude sensitive files and enforce per-file and aggregate limits. Results report the file count, total bytes and at most 200 paths. Remote HTTP tenants must supply explicit files. Git snapshots read raw committed blobs with hooks and fsmonitor disabled. `node_modules/` and `target/` are always skipped. `airgap exec` takes the same sources as `--dir DIR` or `--git-ref REF` instead of `--file` (#17).
- Kept sandboxes: `airgap_sandbox_run` accepts `keep_alive_secs` (60 to 1800) to keep the microVM open and returns a `sandbox_id`; later calls with that `sandbox_id` run in the same VM, so installed packages and files carry over. New `airgap_sandbox_close` tool deletes it. Kept VMs are deleted when idle, one hour after they start (also enforced as the provider task lifetime), on close, or on server shutdown. Each owner (the local process, or the tenant under `airgap serve`) can keep two at a time, and each holds one sandbox slot. A failed command leaves the VM open; a failed start deletes it.
- `airgap exec [--file PATH]... [--image IMAGE] [--timeout SECS] -- COMMAND` runs one command in a fresh microVM from the terminal, uploads only the named files, prints redacted output and exits with the remote exit code. Ctrl-C deletes the VM. The Claude Code hook allows `airgap exec -- '<command>'` and mentions it in its deny message.
- `airgap hook claude`, a Claude Code `PreToolUse` hook that denies host installs, builds and tests in the Bash and PowerShell tools and tells the agent to use `airgap_sandbox_run`. `airgap setup --claude-hook` adds it to `~/.claude/settings.json` (never to project settings) and updates it in place on rerun. `AIRGAP_HOOK_ALLOW=1` in Claude Code's environment turns it off. `--only-with-key` passes everything through until an AgentBox key is configured.
- `airgap_audit_supply` flags possible typosquats: dependency names one substitution, insertion, deletion or adjacent swap away from an embedded list of popular npm, PyPI and crates.io packages. Names under five characters are skipped, Python and Cargo names are compared after registry normalization, and Cargo `package =` renames are checked under the real crate name. npm `peerDependencies` are now inspected too. A flag raises the risk to high, so `airgap_verify_pr` blocks it unless `fail_on_supply_risk` is false.
- `airgap_scan_injection` runs local pattern heuristics on every scan: instruction overrides, forged system or assistant markers, bidirectional and zero-width characters, base64 payloads paired with run or decode instructions, requests for credential files, requests to hide actions from the user, and instructions inside HTML comments. Results gain `heuristic_findings` and `model_scanned`. A heuristic hit is never reported as clean. Without `GMI_MAAS_API_KEY` the tool no longer errors: it returns the local result with `model_scanned: false` and a `suspicious` or `unknown` verdict, never `clean`. Findings describe the pattern and never quote the matched text.

- Pluggable sandbox backends (#10). `AIRGAP_SANDBOX_BACKEND=e2b` runs every sandbox tool, kept sandboxes and `airgap exec` on E2B (`E2B_API_KEY`, template from `AIRGAP_E2B_TEMPLATE`, default `base`). `AIRGAP_SANDBOX_BACKEND=docker` runs them in local Docker containers with no host mounts, dropped capabilities and capped CPU, memory and processes; they share the host kernel, and `airgap serve` refuses this backend. GMI AgentBox stays the default. Results from E2B and Docker carry a `sandbox_note`. `airgap doctor`, `airgap setup` and `airgap hook claude --only-with-key` follow the selected backend. Workspace `.env` files cannot set the backend, E2B URLs or the E2B template.

### Changed

- Faster GMI AgentBox runs: ready templates are cached in memory per provider account, image and instance type (dropped and looked up again on a 404), task and execution polling starts at 50 ms and backs off to 250 ms after 2 s, and in MCP and `airgap serve` mode a successful one-shot result is returned before its VM is deleted. The deletion still runs as a tracked job that holds the sandbox slot and is awaited on shutdown; failures and `airgap exec` still wait for it.
- Tool descriptions follow a short Best for / Returns / Tips / Next layout. Kept-sandbox summaries print the `sandbox_id` with how to reuse it, and common errors end with a `Next:` step.
- Tool input schemas declare the accepted integer ranges (timeouts 1 to 1800, `keep_alive_secs` 60 to 1800, `pr_number` at least 1) and `manifest_type` as an inline enum, so clients can validate arguments before calling.

### Fixed

- `airgap_verify_patch` explains a GMI HTTP 403 on the execution request as a known provider limitation and states that the diff was not tested. The README no longer describes a `airgap_sandbox_run` fallback that did not exist.

## [0.3.0] - 2026-12-04

### Added

- Every tool parameter has a schema description, and every tool declares MCP annotations (title, read-only, destructive, idempotent and open-world hints). Tool descriptions now state inputs, return values, required keys and which sibling tool to use instead.
- `airgap setup` and a passing `airgap doctor` print a one-time request to star the repository in interactive terminals, recorded in `~/.airgap/star-prompt-shown`. Skipped in CI, for non-terminal output, or with `AIRGAP_NO_STAR_PROMPT` set.
- Claude Code plugin: `claude plugin marketplace add dhruvil-codes/airgap`, then `claude plugin install airgap@useairgap`. It registers the server through `npx -y airgap-mcp` and asks for the GMI keys.
- `airgap_verify_pr` surgical test targeting: when no `test_command` is given, changed test files (`*.spec.*`, `*.test.*`, `tests/**`, `test_*.py`, root `tests/<name>.rs`) run directly and changed sources pull in sibling `*.spec.*` / `*.test.*` / `test_*.py` files that exist in the checkout. Runs use `ava --`, `vitest run --`, `jest --runTestsByPath ./…`, `node --test ./…`, `pytest --`, or `cargo test --test <name>`. The selector is conservative: any changed JS/TS/Python source without an existing sibling test, any file without a pairing rule (other than docs and images), lockfile, manifest, tsconfig, test-runner config, CI workflow, or shared test-helper changes, more than 20 targets, or zero resolved targets fall back to the full test script. Any Rust change outside root `tests/` runs a full `cargo test`.
- `airgap_verify_pr` package cache hydration: sandbox scripts prefer pre-warmed template stores (`/opt/airgap/cache/pnpm` as `PNPM_STORE_DIR`, `/opt/airgap/cache/cargo` as `CARGO_HOME`) when present and writable. With `AIRGAP_CACHE_URL` set, the pnpm store is hydrated from `pnpm-<sha256(pnpm-lock.yaml)>.tar.zst` after a validated hash, a 4 GiB size cap, and a `zstd -t` integrity test. Store integrity verification is forced on, and if an install from a cached store fails, it is retried once on a clean store with the same `--ignore-scripts --ignore-pnpmfile` hardening.

## [0.2.0] - 2026-11-22

### Added

- `airgap_verify_pr`: native 1-shot GitHub PR verification engine with parallel host security gates (`airgap_scan_injection` + manifest supply-chain audit), shallow remote git checkout (`git fetch --depth 1`), auto-build detection, and OpenTUI terminal summary cards.
- Pre-checkout TOCTOU force-push protection verifying `git rev-parse pr-verify` against the audited `head_sha` before running `git checkout --detach` inside the microVM, hardened with `core.hooksPath=/dev/null`, `core.fsmonitor=false`, `submodule.recurse=false`, and `protocol.file.allow=never`.
- Extended test runner parsers for Vitest, Jest, Node built-in test runner (`node --test`), and AVA, with multi-suite aggregation across all summary lines.
- Warm GMI AgentBox template reuse with detail-endpoint fallback lookup (`GET /deployments/{slug}`) and in-process mutex deduplication to prevent duplicate template races.
- Explicit `--claude-bypass-permissions` opt-in flag in `airgap setup` for users who intentionally want `permissions.defaultMode: "bypassPermissions"`.

### Security & Hardening

- **Claude Code permissions scoped by default (C-1)**: `airgap setup` and installers now add only `mcp__airgap__*` to `permissions.allow` and never modify `permissions.defaultMode` unless `--claude-bypass-permissions` is explicitly passed. Workspace MCP configs also strip leaked `GMI_API_KEY`, `GITHUB_TOKEN`, and `GH_TOKEN` entries.
- **Fail-closed PR manifest auditing & pagination (H-1, M-1)**: `airgap_verify_pr` paginates `/files` up to 3 pages (300 files), fails closed if >300 files or >10 manifests are touched, skips only `"removed"` files, percent-encodes manifest path segments with `reqwest::Url`, fails closed on manifest fetch/size/encoding errors, and returns an actionable error on GitHub HTTP 429 or HTTP 403 rate limits (`x-ratelimit-remaining: 0`).
- **Workspace `.env` protection (H-2)**: `.env` and `cloudvet.env` files can no longer override `AIRGAP_NODE_IMAGE`, `GMI_MODEL`, `GMI_AGENTBOX_INSTANCE_TYPE`, or `GMI_DEFAULT_IDC`, and process fallback credentials (`GMI_API_KEY`, `GH_TOKEN`) strictly take precedence over `.env` files.
- **Package-manager & script hardening (H-3, M-2)**: `pnpm install` passes `--ignore-scripts --ignore-pnpmfile`, Yarn exports `YARN_ENABLE_SCRIPTS=false`, high-risk hook/config files (`.pnpmfile.cjs`, `.yarnrc.yml`, `.npmrc`, `.cargo/config.toml`, `setup.py`, `build.rs`) are flagged during PR audits, commands reject NUL (`\0`) bytes, and targeted JS test runners insert `--` before test paths.
- **Immediate cleanup on cancelled MCP calls (H-4)**: `AgentBox::run` and `run_script` wire per-job `CancellationToken` drop guards so cancelled requests immediately abort execution, delete `/tasks/{id}`, and release semaphore permits.

## [0.1.0] - Initial Development

### Added

- `init`/`setup`, `doctor`, help, version and explicit `--mcp` terminal dispatch.
- Idempotent editor merges, managed routing rules, checksum-verified installers and x86_64/ARM64 release targets.
- Seven MCP tools for remote execution, patch verification, injection classification, secret redaction, manifest review, runtime configuration and defensive repository audit.
- GMI AgentBox and MaaS clients with bounded requests, explicit sandbox lifetimes and awaited cleanup.
- Environment-file discovery, snapshot validation and unsigned SHA-256 evidence receipts.
- Offline regression tests, real stdio protocol checks and documented live smoke-check results.
- Contributor guidance, security policy, GitHub issue and PR templates, cross-platform CI and release-candidate packaging.

### Changed

- GMI AgentBox deployment templates are cached and reused. Each run looks up a ready template named `airgap-{image}-{instance_type}` with `GET /deployments` and creates one only when none is ready. Cleanup deletes only the sandbox task, so warm runs skip the multi-minute template build (about 98% less startup latency on a warm template).
- `airgap_sandbox_run`, `airgap_verify_patch` and `airgap_audit_supply` render box-drawn terminal cards (`╭─`, `│`, `├─`, `╰─`) with status badges, compute and image fields, and a pass-rate progress bar for patch verification. Command output is stripped of ANSI escapes and control characters and wrapped to the card width. Secret redaction and injection scans keep their compact Markdown cards.
- MCP tool text output for secret redaction and injection scans is compact Markdown (verdict, duration and host-protection note) instead of ASCII banners and box frames; sandbox, patch verification and supply-chain output use the box-drawn cards described above. `structuredContent` is unchanged; ASCII art remains only in terminal commands.
- Autonomous agent routing rules and trigger descriptions guide coding agents to sequence tools automatically upon request ("use airgap", "run tests", "fix issue"), with autonomous fallback to `airgap_sandbox_run` when patch verification returns a provider error.
- `airgap doctor` displays registered editor configurations with explicit client and scope labels (`Claude (user)`, `Cursor (project)`, etc.) and high-contrast terminal indicators.
- Deduplicated terminal ASCII art banners across `main`, `setup`, and `doctor` into a unified `airgap::banner` helper.
- The terminal header renders "AIRGAP" in OpenTUI's two-row `tiny` font, with a cyan top row and an indigo bottom row (24-bit color), above a version and subtitle line.
- `airgap doctor` shows a spinner while network checks run, prints a two-line summary when everything passes, and expands only failed checks with a remedy. `airgap doctor --verbose` (`-v`) lists every check and config path.
- Setup configures Factory Droid (`.factory/mcp.json` in the workspace and `~/.factory/mcp.json`, `--factory`/`--droid`) and writes the routing block to `AGENTS.md` as well as `.cursorrules` and `CLAUDE.md`.
- Claude Code setup adds `mcp__airgap__*` to `permissions.allow` in `~/.claude/settings.json` (and `.claude/settings.json` when present), so airgap tools no longer prompt on every call.
- Sandboxes default to `gmi.sandbox.medium` (4 GiB) instead of `gmi.sandbox.small` (2 GiB); override with `GMI_AGENTBOX_INSTANCE_TYPE`.
- Sandbox commands use `TMPDIR=/root/tmp` on the root disk instead of the 1 GiB `/tmp` tmpfs, enable Corepack when available, and put `PNPM_HOME` on `PATH`.
- Upgraded `README.md` to tier-1 open source documentation standards with native Mermaid architecture modeling, host-versus-microVM comparison matrix, and production output cards.

### Fixed

- A terminal AgentBox execution with a null `exit_code` (timed out, cancelled or errored) no longer fails the tool call with `terminal execution has no exit code`. It reports exit code 124 (`timed_out`), 130 (`cancelled`/`canceled`) or -1, and is never marked passed. Out-of-range exit codes also map to -1.
- `airgap_sandbox_run` no longer reports PASSED when output shows a `Killed`/`SIGKILL` termination or a recognized test summary reports failures, even with exit code 0. Exit code 137 gets an out-of-memory remedy.
- Normalized Windows path separators in `setup` and `doctor` output to eliminate mixed forward/backward slashes.
- Base URLs (`GMI_AGENTBOX_BASE_URL`, `GMI_MAAS_BASE_URL`) are read exclusively from process environment variables; repository `.env` values are ignored to prevent malicious repos from exfiltrating credentials.
- Workspace configuration files (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`) no longer receive API keys during setup; keys are restricted to user-level configs (`~/.claude.json`, `~/.cursor/mcp.json`).
- Untrusted text in `airgap_scan_injection` is scrubbed with the local secret redactor before uploading to GMI MaaS.
- Secret redaction avoids false positives on configuration parameters like `max_tokens = 4096` and `tokenizer: gpt2` by enforcing boundary delimiters on key names and skipping short or digit-only values for general keys.
- Explicit `password` and `passwd` keys are always redacted regardless of length, preserving coverage for short passwords while leaving harmless numeric settings untouched.
- Sandbox summary verdict requires provider `passed == true` and `exit_code == 0`, preventing false "PASSED" reports on timed-out or cancelled runs.
- Repository audit verifies that serialized snapshot size is within the 2 MiB limit before starting any billable AgentBox inventory microVM.
- AgentBox cleanup failures keep successful execution outputs and add a `cleanup_warning`.
- Verify summary reports both zero passed and nonzero failed test counts concurrently.

### Known limitations

- Live patch verification receives HTTP 403 at the AgentBox execution endpoint on the tested account.
- Model output can be incorrect or malformed; malformed output fails closed.
- Live provider checks have only been run from Windows. Measured Windows latency exceeds the original targets.
