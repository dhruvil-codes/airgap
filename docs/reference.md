# Tool and configuration reference

Start with the [project README](../README.md) for installation and an overview.

For automatic registration, use `airgap setup --yes`. The [setup guide](setup.md) covers CLI dispatch, editor detection, credential storage, routing rules and doctor. The manual JSON examples below remain available as an alternative.

airgap runs commands on the backend you choose. No provider is preselected ([how the choice works](#sandbox-backends)). Docker and Podman run locally and share a kernel by default. SSH direct mode runs as the remote user without isolation. [Compare backend requirements and network controls](https://www.useairgap.dev/api/v1/backends).

The name describes the intended host boundary. Sandboxes have outbound internet unless you restrict it on a backend that supports that, so this is not a physically air-gapped or offline system. Files sent to a sandbox or inference model leave your machine. Provider isolation, network policy, account permissions, and image trust remain part of the security boundary.

## Build and run

Requires Rust 1.89 or newer and a native linker. The server needs no local Docker or Python installation.

```sh
git clone https://github.com/dhruvil-codes/airgap.git
cd airgap
cargo build --release --locked
cargo install --path . --locked
airgap
```

With either stream redirected, `airgap` speaks newline-delimited MCP JSON-RPC on stdin/stdout. `airgap --mcp` always selects this mode. Diagnostics go to stderr. On Windows the binary is `target/release/airgap.exe`.

In a terminal, release builds open a command menu. Use the arrow keys or `j` and `k` to preview a command, Enter to run it, or `q` or Esc to quit. Setup still asks for confirmation. `airgap --help`, `TERM=dumb`, a nonempty `NO_COLOR`, and builds without OpenTUI show the command list instead.

To build the interactive menu from source, use Python 3 to fetch the pinned native library for your platform. The script verifies its checksum before extraction. Python is not needed at runtime.

```sh
export OPENTUI_LIB_DIR="$(python3 scripts/fetch-opentui.py)"
cargo run --locked --features tui
```

```powershell
$env:OPENTUI_LIB_DIR = python scripts/fetch-opentui.py
cargo run --locked --features tui
```

For a cross-build, pass the Rust target triple to `scripts/fetch-opentui.py` and use the same `--target` with Cargo. `airgap --licenses` prints the bundled OpenTUI notices.

Set the backend and its credentials in the environment that starts the MCP client. This example uses GMI AgentBox; [other backends](#sandbox-backends) need their own key, or none. AgentBox usually needs a compute-scoped key; an inference-only key may not authorize sandbox operations.

```sh
export AIRGAP_SANDBOX_BACKEND="agentbox"
export GMI_AGENTBOX_API_KEY="your-compute-key"
export GMI_MAAS_API_KEY="your-inference-key"
```

PowerShell:

```powershell
$env:AIRGAP_SANDBOX_BACKEND = "agentbox"
$env:GMI_AGENTBOX_API_KEY = "your-compute-key"
$env:GMI_MAAS_API_KEY = "your-inference-key"
```

Local scanners and tool discovery work without credentials. Cloud tools return a tool error when credentials are absent. No cloud calls occur on startup.

## MCP client setup

For Cursor, put this in `.cursor/mcp.json`. For Claude Desktop, use its `claude_desktop_config.json`. The `env` values below are placeholders; keep real keys out of version control.

```json
{
  "mcpServers": {
    "airgap": {
      "command": "airgap",
      "env": {
        "AIRGAP_SANDBOX_BACKEND": "agentbox",
        "GMI_AGENTBOX_API_KEY": "your-compute-key",
        "GMI_MAAS_API_KEY": "your-inference-key"
      }
    }
  }
}
```

For Claude Code, the same `mcpServers` block can be added to the appropriate user MCP configuration in `~/.claude.json`. The client must be able to find `airgap` on PATH; otherwise use an absolute binary path. Restart the client after changing its configuration.

Adding an MCP server does not disable an agent's other terminal tools. Configure the client's tool permissions separately if all execution must pass through airgap.

## Tools

| Tool | Inputs | Behavior |
| --- | --- | --- |
| `airgap_verify_pr` | `pr_url` or `repo` and `pr_number`; optional `test_command`, `build_command`, `build_first`, `image`, `timeout_secs`, `max_output_chars`, `fail_on_supply_risk`, `allow_install_scripts`, `network`, `lock_network_for_tests`, `osv` | Scans PR text with local rules, and with MaaS when a MaaS key is set (`warnings` says when it is not), checks manifests and added lines, then builds and tests the pinned head SHA if the gates pass. `status` is `verified`, `failed`, `unconfirmed` (the command exited 0 but no test summary confirmed a pass) or `blocked`; a run that is not verified adds `failure_reason` and a redacted `failure_excerpt`. A failed PR also gets `base_comparison`, described under `airgap verify-pr`. OSV receives pinned package names, ecosystems and versions by default. Pass `osv: false` to skip it. Check `warnings` for incomplete lookups. |
| `airgap_sandbox_run` | `command`; one optional source from `files`, `dir`, `git_ref`; optional `image`, `timeout_secs`, `max_output_chars`, `keep_alive_secs`, `sandbox_id`, `network`, `setup_command`, `lock_network_after_setup`, `repeat`, `seed`, `include_binary`, `replay`, `database` | Reuses a ready template, uploads an in-memory tar.gz, executes remotely and redacts output. Returns execution evidence and a bounded snapshot manifest. With `keep_alive_secs` the sandbox stays open for later calls that pass its `sandbox_id`; see [kept sandboxes](#kept-sandboxes). `network` sets the egress policy where the backend enforces it; `setup_command` with `lock_network_after_setup: true` runs setup under `network` and then locks egress to `"none"` before running `command`. `repeat` (2 to 5) runs the command that many times in the same sandbox, lists each run in `runs` and sets `flaky` when they disagree; `seed` is exported as `AIRGAP_SEED` and `PYTHONHASHSEED`. `replay: true` returns a `replay_token` (agv1_) recording the run's inputs and snapshot digest for the [`airgap replay`](#terminal-airgap-replay) CLI; a secret-looking command, source or image never gets a token. `database: "neon"` gives a new sandbox its own [temporary Postgres database](#temporary-neon-database). |
| `airgap_sandbox_read` | `sandbox_id`; optional `mode` (`"file"`, `"list"`, `"diff"`), `path`, `max_bytes`, `max_entries`, `timeout_secs` | Reads a regular file (UTF-8 or base64 for binary), lists directory entries or returns a unified `git diff` plus untracked paths from a kept sandbox under `/workspace`. Enforces path checks, byte caps (1024 to 524288, default 131072), entry caps (1 to 2000, default 500), honeytoken screening and secret redaction. |
| `airgap_sandbox_close` | `sandbox_id` | Deletes a sandbox kept open by `airgap_sandbox_run`. Returns `closed: true`. |
| `airgap_verify_patch` | `diff`, `test_command`; exactly one of `files`, `dir`, `git_ref`; optional `image`, `timeout_secs`, `max_output_chars`, `repeat`, `seed`, `prove_fix` | Applies a diff to the selected base snapshot using `git apply --check` and `git apply`, then runs tests (`repeat` times when set; disagreeing runs are `flaky` and never verified). With `prove_fix: true` the tests also run first with only the patch's test files applied, and `verdict` reports `PROVEN_FIX`, `VACUOUS_PASS`, `STILL_FAILING`, `REGRESSION`, `PATCH_NOT_APPLIED` or `INCONCLUSIVE`. Returns execution evidence, the bounded snapshot manifest and a SHA-256 receipt, signed when `AIRGAP_RECEIPT_KEY` is set. |
| `airgap_scan_injection` | `text_content`; optional `source_label` | MaaS classification into clean, suspicious, or malicious, plus local pattern heuristics reported in `heuristic_findings`. Invalid, truncated or refused output is an error, never a clean verdict, and any heuristic hit upgrades clean to suspicious. Without `GMI_MAAS_API_KEY` only the heuristics run: `model_scanned` is false and the verdict is `suspicious` or `unknown`. |
| `airgap_redact_secrets` | `raw_text` | Local regex and entropy scrubbing with a merged-match count. |
| `airgap_audit_diff` | exactly one of `diff`, `files` | Local static scan of added diff lines, or of every line of the given files. Returns `risk_level`, `findings` (file, line, rule_id, severity, message, redacted excerpt), `files_scanned`, `added_lines_scanned` and `limitations`. `airgap_verify_patch` and `airgap_verify_pr` run the same scan; high findings block patches and block PRs by default. |
| `airgap_audit_supply` | `manifest_type`: npm/python/cargo/package-lock/pnpm-lock/yarn-lock/pyproject/uv-lock/makefile/github-workflow; `manifest_content`; optional `osv`, `reputation`, `cargo_build_rs` | Local review of lifecycle hooks, explicit build scripts and implicit Cargo hooks when the caller reports a sibling `build.rs`, alternate dependency sources and possible typosquats (one edit from an embedded list of popular npm, PyPI and crates.io names; names under five characters are skipped). With `osv: true`, queries OSV.dev for exact pinned versions and returns `advisories` (ID, severity, summary), `osv_scanned` and `osv_queries`. A failed OSV call is an error, not a partial result. With `reputation: true` (npm `package.json` only), checks up to 30 dependencies against the npm registry and flags versions or packages published in the last 7 days, install scripts the previous version lacked and publishers who did not maintain the previous version; a failed registry call is an error. |
| `airgap_configure` | optional `model`, `timeout_seconds` | Atomically changes defaults for subsequent requests. Does not change provider URLs or credentials. |
| `airgap_config_check` | none | Returns `version`, `active_backend`, `supported_backends`, `sandbox_ready`, `honeypot_active`, `honeypot_tokens`, `keys_present` (booleans only), `active_model` and `timeout_seconds`. When `sandbox_ready` is false, it also returns `next_step`. No network calls. |
| `airgap_audit_repo` | `files`; optional `image` | Fixed remote inventory followed by six defensive static-review phases. Returns report Markdown, source-reviewed findings, rejected hypotheses and a receipt. |

Example `airgap_sandbox_run` arguments:

```json
{
  "command": "cargo test --quiet",
  "files": {
    "Cargo.toml": "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    "src/lib.rs": "#[test]\nfn arithmetic() { assert_eq!(2 + 2, 4); }\n"
  },
  "timeout_secs": 120
}
```

Local discovery is available to stdio callers only. Remote HTTP tenants must use explicit `files`. For a directory snapshot, use `"dir": "."` instead of `files`. For a committed-tree snapshot, use `"git_ref": "HEAD"`. Sandbox commands that need no files can omit all three. Every other combination is rejected; sources are never merged. `dir` is relative to the server working directory. `git_ref` names a revision in the Git repository discovered from that directory, and must resolve to one committed tree. A subdirectory selects that subtree for `dir`; `git_ref` always packs the repository's whole tree.

Directory walks honor `.gitignore`, `.git/info/exclude` and standard global excludes. They do not run Git commands or repository hooks. Git snapshots run only fixed `git rev-parse --verify`, `git ls-tree` and `git cat-file --batch` commands. Raw committed blobs are read without Git attribute processing. Discovered snapshots never follow symlinks or junctions. A committed symlink or submodule rejects the Git snapshot. Dirty and untracked files never enter a Git snapshot.

Both discovered sources always exclude `.git`, `.airgap`, `.env`, `.env.*`, private-key names and extensions, and common credential stores including `.ssh`, `.gnupg`, `.aws`, `.docker`, `.kube`, `.config/gcloud`, `.netrc`, `.npmrc`, `.pypirc` and Terraform `*.tfstate` files, plus `node_modules` and `target` directories. Ignore negations cannot override these exclusions. The server checks exclusions before opening file contents. Directory snapshots skip files over 1 MiB, and non-UTF-8 files everywhere except `airgap_sandbox_run` (see [binary fixtures](#binary-fixtures-and-warm-commands-main-only)). A Git snapshot fails if an otherwise eligible committed file exceeds 1 MiB. Explicit `files` retain their original behavior and are not filtered for secrets.

Successful structured results include `snapshot_file_count`, `snapshot_total_bytes`, up to 200 `snapshot_file_paths`, and `snapshot_paths_truncated`. The byte total includes path and content bytes and matches the aggregate snapshot limit. Paths use forward slashes and are relative to the uploaded workspace. Verification counts only base files, not the internal `.airgap/patch.diff`. Provider errors report the file count without the path list and never report successful verification.

The default image is `docker.io/library/rust:1-bookworm` for a root Cargo.toml, `docker.io/library/node:20-bookworm` for a root package.json, or `docker.io/library/python:3.12-bookworm` otherwise. Override it for other stacks. Images must provide `sh`, `tar`, `mkdir` and `sleep`; verification also needs `git`. Pin an image digest for repeatable runs. Files are UTF-8 regular files with mode 0644, without executable bits or symlinks. The remote working directory is `/workspace`. `/tmp` is a 1 GiB tmpfs, so commands run with `TMPDIR=/root/tmp` on the root disk. Setup runs `corepack enable` when the image has Corepack, so `pnpm` and `yarn` work without a global npm install, and `PNPM_HOME=/root/.local/share/pnpm` is on `PATH`.

A sandbox run is `passed` only when the exit code is 0, the output contains no `Killed` or `SIGKILL` marker, and any recognized Rust or pytest summary reports zero failures. Exit code 137 is reported as an out-of-memory kill with a suggestion to use a larger instance type.

Patch verification requires a clean base snapshot because a diff alone cannot reconstruct a repository. It reads the host working tree only when `dir` is selected; `git_ref` reads a committed tree instead. `verified` requires command exit 0, untruncated logs, a recognized Rust or pytest summary, at least one passing test, and zero reported failures. Unknown summaries return null counts and `verified: false`, even if `command_passed` is true. Test summaries and exit codes are evidence supplied by the remote process; hostile tests can forge them. Exit zero cannot prove all intended tests ran. Zero-test runs are never verified.

Repository audit uses six phases: recon, control inventory, candidate identification, skeptical verification, consolidation, and reporting. It never runs generated exploits, generates attack scripts, or probes external targets. The compatibility field `confirmed_vulnerabilities` contains model source-review judgments whose exact file/line quotes matched the snapshot. It does **not** establish runtime exploitability. Unmatched quotes become rejected hypotheses. This is a defensive workflow inspired by staged reviews; it is not a certified implementation of a Cloudflare methodology. Reports are returned through MCP; the server does not write a local REPORT.md.

## Terminal: `airgap run`

Newer than 0.4.1. The short way to run a command on your project:

```sh
airgap run npm test
airgap run "npm ci && npm test"
airgap run --neon "npm ci && npm test"
airgap run --image golang:1.24 go test ./...
```

`airgap run` takes the same options as [`airgap exec`](#terminal-airgap-exec), with two differences. It uploads the current folder, as `--dir .` does, unless you pass `--file`, `--dir` or `--git-ref`. The command starts at the first word that is not an option, so `--` is not needed. Put options before the command. Quote the command to keep `&&` and pipes for the sandbox. In your home folder it stops and asks for `--dir`. `--neon` adds a [temporary database](#temporary-neon-database). Add `--dry-run` to see which files would be sent.

## Terminal: `airgap exec`

Preview the input locally before choosing a backend. No credentials, upload, provider calls or command execution are required:

```sh
airgap exec --dry-run --dir .
airgap exec --dry-run --dir . --include-binary
airgap exec --dry-run --git-ref HEAD
```

The JSON preview lists every selected relative path, not file contents. Treat filenames as private. This is a point-in-time selection, not an authorization or a reserved snapshot. A later execution reads its inputs again. The CLI skips non-UTF-8 files unless you pass `--include-binary`. For `airgap_sandbox_run`, directory and Git inputs include them by default unless you pass `include_binary: false`.

Compare `snapshot_sha256` with the digest on the actual run. It covers the selected paths and bytes, not the command, runtime, retained files, setup changes or a subsequent patch. `snapshot_source` is `files`, `dir`, `git_ref` or `none`. `snapshot_binary_count` counts included non-UTF-8 files. Git snapshots report the resolved `snapshot_tree` and, when applicable, `snapshot_commit`. They exclude uncommitted edits. Directory snapshots include saved edits and can include untracked files. The CLI reports metadata on stderr; MCP run and patch results include it in the structured manifest. For patch verification this identifies the base, not the patched result.

```sh
airgap exec --file package.json --file src/index.js -- "npm ci && npm test"
```

Runs one command with `sh -c` in the workspace of the selected backend. Each `--file` (`-f`) uploads one UTF-8 regular file, given relative to the current directory, to the same path under `/workspace`. Absolute paths, `..`, directories and symlinks are rejected. Instead of `--file`, `--dir DIR` uploads the files below a directory and `--git-ref REF` uploads the committed tree of a revision in the current repository; both use the same walker, exclusions and limits as the `dir` and `git_ref` tool parameters, and only one of the three can be given. Words after `--` are joined with spaces, so quote the command to keep `&&` and pipes for the sandbox. `--image` sets the container image (default: detected from the files) and `--timeout` the command timeout (1 to 1800 seconds, default 120). Redacted stdout and stderr are printed as they came back, followed by a one-line summary on stderr. The exit code is the command's, or 1 when it was killed or the run failed. Ctrl-C requests cleanup before exiting. The hooks allow `airgap run`, `airgap exec` and their `npx airgap-mcp` forms, and still check anything chained after the quoted command.

### Binary fixtures and warm commands

By default, both `--dir` and `--git-ref` skip non-UTF-8 files. The CLI warns on stderr. MCP snapshot manifests report `skipped_binary_count` and up to 20 paths in `skipped_binary_files`. To send a ZIP fixture with its original bytes, use `--include-binary` with either source. `airgap_sandbox_run` includes binary files from `dir` and `git_ref` by default, for new and kept sandboxes; pass `include_binary: false` to skip them. Inline `files` stay UTF-8 text, and `airgap_verify_patch` still skips binary files. The same exclusions, file count and byte limits apply. Airgap checks the raw upload for honeytokens, not the contents of compressed archives.

```sh
airgap exec --git-ref HEAD --include-binary -- "pytest tests"
printf '%s\n' 'cargo test --locked' 'cargo test --locked --lib' | airgap exec --dir . --session -- "cargo fetch --locked"
```

`--session` uploads once. After the initial command succeeds, enter one command per line on stdin. Each gets a new shell in the same VM. Installed packages, build output and workspace edits persist. Host edits are not synced. Use one session per trusted revision. The session ends on a failed command, EOF, Ctrl-C, five minutes idle or the one-hour VM limit. Each command has its own `--timeout`. Separate invocations still start fresh.

## Terminal: `airgap verify-pr`

```sh
airgap verify-pr --repo OWNER/REPO --pr NUMBER [--test-command CMD] [--build-command CMD]   [--image IMAGE] [--timeout SECS] [--no-comment] [--no-fail]
```

Runs the same verification as `airgap_verify_pr` and prints the result card. With a GitHub token it posts the card as one marker comment and updates that comment on later runs instead of posting again. `--no-comment` skips posting. It exits 1 when the PR is not verified (failed, unconfirmed or blocked) unless you pass `--no-fail`. Bad arguments and call errors exit 2. GitHub request errors identify the PR and the endpoint when available. The [GitHub Action](github-action.md) downloads a release binary and verifies its checksum. Without a MaaS key, the PR text is checked with local rules only and the result says so.

For JavaScript and TypeScript, airgap checks `.nvmrc`, `.node-version`, single-major `engines.node` and then `node-version` entries in up to four GitHub Actions workflows at the head SHA. It uses the newest supported workflow version, accepts Node 18 through 26 and falls back to 22. An explicit image or a non-default `AIRGAP_NODE_IMAGE` skips the lookup. The lookup adds up to eight GitHub API requests after the checks pass. If pnpm or Yarn is missing and Node does not include Corepack, setup installs Corepack in the sandbox with lifecycle scripts disabled.

For Python, airgap uses `tomllib` to read `pyproject.toml` on Python 3.11 or newer. It installs index packages from static project dependencies and the `test`, `tests`, `testing` and `dev` groups and extras, then adds pytest if needed. By default pip uses wheels and tests import the working tree and `src` directly. Only `allow_install_scripts: true` also builds and installs the local project.

After a failed run, airgap can repeat verification at the exact base SHA in a fresh sandbox. Both runs get the same requested image, command options, network policy and timeout. This can double runtime and cost. `base_also_failed` does not mean the same tests failed. A blocked PR starts neither sandbox. An exit of 0 without a recognized default test summary is `unconfirmed`, not a pass or a failure. A successful custom command does not need a test summary.

## Configuration

The loader searches the current directory and four parents. In each directory it reads `.env` before `cloudvet.env`. The closest file wins, with the process environment taking precedence over all files. It parses values without executing shell commands or changing the process environment. Provider base URLs, `AIRGAP_SANDBOX_BACKEND`, template/snapshot/blueprint/image/region/workspace/team/project overrides, SSH settings, `AIRGAP_DOCKER_RUNTIME` and `AIRGAP_OSV_API_URL` are read only from the process environment; values in environment files are ignored so a cloned repository cannot redirect credentials or move execution onto your machine. A provider key in `.env` selects that provider only when `AIRGAP_SANDBOX_BACKEND` is unset and the process environment has no provider key. For CLI commands, a provider saved by `setup` also beats a key in `.env`. Start from a trusted directory because environment files still control credentials and models.

| Variable | Default / meaning |
| --- | --- |
| `GMI_API_KEY` | Fallback when a dedicated key is absent |
| `GMI_AGENTBOX_API_KEY` | Compute-scoped AgentBox key |
| `GMI_MAAS_API_KEY` | Inference key |
| `GMI_DEFAULT_IDC` | `us-central-iowa16` |
| `GMI_AGENTBOX_INSTANCE_TYPE` | `gmi.sandbox.medium` (2 vCPU, 4 GiB). `gmi.sandbox.small` is 1 vCPU, 2 GiB at about half the price; `gmi.sandbox.large` is 4 vCPU, 8 GiB |
| `GMI_MODEL` | `deepseek-ai/DeepSeek-V4.1-Flash` |
| `GMI_AGENTBOX_BASE_URL` | `https://api.gmi-serving.com/v1/agents` |
| `GMI_MAAS_BASE_URL` | `https://api.gmi-serving.com/v1` |
| `AIRGAP_SANDBOX_BACKEND` | No default. `agentbox`, `e2b`, `daytona`, `runloop`, `blaxel`, `vercel`, `instabox`, `docker`, `podman`, `apple` or `ssh`. See [sandbox backends](#sandbox-backends) |
| `AIRGAP_DOCKER_RUNTIME` | Optional OCI runtime for `docker`, `podman` and `ssh` docker mode, e.g. `runsc` (gVisor) or `kata-runtime` (Kata Containers) |
| `AIRGAP_SSH_HOST` | `host` or `user@host`, required with `AIRGAP_SANDBOX_BACKEND=ssh` |
| `AIRGAP_SSH_PORT` | Optional SSH port |
| `AIRGAP_SSH_KEY` | Optional path to the SSH private key file |
| `AIRGAP_SSH_MODE` | `docker` (default) or `direct`. Direct mode is not isolation |
| `E2B_API_KEY` | E2B API key, required with `AIRGAP_SANDBOX_BACKEND=e2b` |
| `AIRGAP_E2B_TEMPLATE` | `base`. E2B template every sandbox starts from |
| `E2B_API_URL` | `https://api.e2b.app` |
| `E2B_SANDBOX_URL` | `https://sandbox.e2b.app` (envd traffic, routed by sandbox ID) |
| `DAYTONA_API_KEY` | Daytona API key, required with `AIRGAP_SANDBOX_BACKEND=daytona` |
| `AIRGAP_DAYTONA_SNAPSHOT` | Optional Daytona snapshot name |
| `DAYTONA_API_URL` | `https://app.daytona.io/api` |
| `DAYTONA_TOOLBOX_URL` | `https://proxy.app.daytona.io/toolbox` (fallback when sandbox detail omits `toolboxProxyUrl`) |
| `RUNLOOP_API_KEY` | Runloop API key, required with `AIRGAP_SANDBOX_BACKEND=runloop` |
| `AIRGAP_RUNLOOP_BLUEPRINT` | Optional Runloop blueprint ID |
| `RUNLOOP_API_URL` | `https://api.runloop.ai` |
| `BL_API_KEY` | Blaxel API key (fallback `BLAXEL_API_KEY`), required with `AIRGAP_SANDBOX_BACKEND=blaxel` |
| `BL_WORKSPACE` | Optional Blaxel workspace header (fallback `BLAXEL_WORKSPACE`) |
| `AIRGAP_BLAXEL_IMAGE` | `blaxel/base-image:latest`. Blaxel sandbox image |
| `AIRGAP_BLAXEL_REGION` | Optional Blaxel region (for example `us-pdx-1`) |
| `BLAXEL_API_URL` | `https://api.blaxel.ai/v0` |
| `VERCEL_TOKEN` | Vercel token (or `VERCEL_OIDC_TOKEN` JWT carrying `owner_id` and `project_id`), required with `AIRGAP_SANDBOX_BACKEND=vercel` |
| `VERCEL_TEAM_ID` | Vercel team ID (fallback `VERCEL_ORG_ID`); optional when embedded in `VERCEL_OIDC_TOKEN` |
| `VERCEL_PROJECT_ID` | Vercel project ID; optional when embedded in `VERCEL_OIDC_TOKEN` |
| `AIRGAP_VERCEL_IMAGE` | Optional Vercel Container Registry image (defaults to Vercel's `universal` image) |
| `AIRGAP_VERCEL_REGION` | Optional Vercel region (for example `iad1`) |
| `VERCEL_SANDBOX_API_URL` | `https://api.vercel.com` |
| `INSTABOX_API_KEY` | InstaBox API key with the `machines:write` and `machines:delete` scopes, required with `AIRGAP_SANDBOX_BACKEND=instabox` |
| `AIRGAP_INSTABOX_TEMPLATE` | `agent-browser`. InstaBox template, or a snapshot ID (`sn_...`), every sandbox starts from. Workspace `.env` files cannot set it |
| `INSTABOX_API_URL` | `https://api.instabox.sh`. Workspace `.env` files cannot set it |
| `AIRGAP_OSV_API_URL` | `https://api.osv.dev`. Base URL for OSV advisories, on by default for PR verification and opt-in for `airgap_audit_supply` |
| `NEON_API_KEY` | Optional. Creates [temporary databases](#temporary-neon-database) in your Neon account instead of Claimable Neon. Does not select a sandbox backend |
| `NEON_ORG_ID` | Neon organization for those databases, needed with a personal API key. Workspace `.env` files cannot set it |
| `AIRGAP_RECEIPT_KEY` | Optional 32-byte ed25519 key, hex or base64, read from the process environment only. Signs every new receipt |
| `AIRGAP_AUDIT_LOG` | On by default. `0`, `false`, `off` or `no` stops writing `~/.airgap/audit.jsonl`. Read from the process environment only |
| `AIRGAP_MONTHLY_BUDGET_USD` | Optional cap on estimated paid cloud sandbox spend per UTC month. The lower of this and the policy `monthly_budget_usd` applies |

Model identifiers and regions must be available to your account. The requested default model is configurable; availability is not assumed or checked at startup. The MaaS base includes `/v1`, and the client appends `/chat/completions` once.

Provider overrides require HTTPS without URL credentials, queries, or fragments. Redirects and automatic proxies are disabled. Each HTTP operation has a bounded timeout and a 3 MiB response cap. Runtime execution defaults to 120 seconds, accepts 1..1800 seconds, and allows a further 600 seconds for provisioning. A fresh template build can take minutes. A sandbox gets an explicit lifetime of the command budget plus 180 seconds, which also covers readiness and extraction. Readiness taking longer can consume that lifetime.

At most four sandbox jobs and four inference requests run concurrently. Saturated requests fail with a retry message. Snapshots allow 2000 files and 8 MiB total path/content bytes. Discovered files have a separate 1 MiB per-file limit. Paths must be relative, without traversal, Windows drive prefixes, control characters, or `.git` metadata. Text scanner input is capped at 2 MiB. The serialized inference envelope must also fit 2 MiB; large audit snapshots may need to be reduced to relevant files. The server uploads local files only when the caller supplies them or selects `dir` or `git_ref`.

### Temporary Neon database

Pass `database: "neon"` to `airgap_sandbox_run`, or `--neon` to `airgap run` or `airgap exec`, and the new sandbox gets its own empty Postgres database. `setup_command` and `command` read it from `DATABASE_URL`:

```json
{
  "dir": ".",
  "setup_command": "npm ci && npm run migrate",
  "command": "npm test",
  "database": "neon"
}
```

| `NEON_API_KEY` | Where the database lives | Limits |
| --- | --- | --- |
| Not set | An anonymous [Claimable Neon](https://neon.com/docs/reference/claimable-neon) project. No signup or key | 100 MB of storage, 1 GB of transfer. Neon removes it after 72 hours if airgap could not |
| Set | A separate project named `airgap-sandbox-...` in your Neon account | Your Neon plan, which also bills it. Set `NEON_ORG_ID` for a personal API key |

- The database starts empty. airgap never branches from or connects to an existing database. A Neon branch would copy its data and, by default, its passwords.
- Only the connection string enters the sandbox. `NEON_API_KEY` and the Claimable Neon identity stay in the airgap process.
- The database is deleted with the sandbox: after a single run, or when a [kept sandbox](#kept-sandboxes) is closed or expires. If a delete fails, the warning names the Neon project. If the airgap process is killed, a project in your own account stays until you delete it in the Neon console.
- It needs `network: "open"`, and cannot be combined with `lock_network_after_setup`, `replay` or `sandbox_id`. A kept sandbox keeps the database it started with.
- Neon passwords and API keys in the output are redacted.
- In `airgap serve`, callers who must bring their own keys or who switch to another sandbox backend get Claimable Neon. Everyone else uses the operator's Neon account when `NEON_API_KEY` is set on the server.
### Sandbox backends

`AIRGAP_SANDBOX_BACKEND` picks where `airgap_sandbox_run`, `airgap_verify_patch`, `airgap_verify_pr`, kept sandboxes and `airgap exec` run. The tools, limits, redaction and cleanup are the same on every backend; only the provider calls differ. `airgap doctor` checks the selected backend.

No provider is preselected:

1. If `AIRGAP_SANDBOX_BACKEND` is set, airgap uses that backend.
2. If it is not set and exactly one provider's API key is present, airgap uses that provider. `GMI_MAAS_API_KEY` is for model scans and does not count.
3. Otherwise airgap starts nothing and returns an error that lists the choices. It never picks between two keys.

Older releases (0.4.0 and earlier) used `agentbox` when `AIRGAP_SANDBOX_BACKEND` was unset. Set the variable if you share configs across versions.

| Backend | Needs | Isolation | Image |
| --- | --- | --- | --- |
| `agentbox` | `GMI_AGENTBOX_API_KEY` | GMI Cloud microVM | Any container image; a template is built once per image |
| `e2b` | `E2B_API_KEY` | E2B Firecracker microVM | Always `AIRGAP_E2B_TEMPLATE` (default `base`) |
| `daytona` | `DAYTONA_API_KEY` | Daytona cloud sandbox | Default snapshot or `AIRGAP_DAYTONA_SNAPSHOT` |
| `runloop` | `RUNLOOP_API_KEY` | Runloop cloud devbox | Default blueprint or `AIRGAP_RUNLOOP_BLUEPRINT` |
| `blaxel` | `BL_API_KEY` (optional `BL_WORKSPACE`) | Blaxel cloud microVM | Always `AIRGAP_BLAXEL_IMAGE` (default `blaxel/base-image:latest`) |
| `vercel` | `VERCEL_TOKEN` + `VERCEL_TEAM_ID` + `VERCEL_PROJECT_ID` (or `VERCEL_OIDC_TOKEN`) | Vercel Sandbox cloud microVM | Default `universal` image or `AIRGAP_VERCEL_IMAGE` |
| `instabox` | `INSTABOX_API_KEY` | InstaBox Firecracker microVM | Always `AIRGAP_INSTABOX_TEMPLATE` (default `agent-browser`) |
| `docker` | A running Docker daemon and `docker` on `PATH` | Local container that **shares your kernel** (unless `AIRGAP_DOCKER_RUNTIME` says otherwise) | Any image Docker can pull |
| `podman` | `podman` on `PATH` (and a running `podman machine` on macOS or Windows) | Local container with the Docker flags; **shares your kernel** unless a runtime is set | Any image Podman can pull |
| `apple` | macOS with Apple's [`container`](https://github.com/apple/container) CLI and `container system start` | One lightweight VM with its own kernel per container | Any image the CLI can pull |
| `ssh` | `ssh` on `PATH`, `AIRGAP_SSH_HOST`, key-based login, and Docker on the host for docker mode | docker mode: container on the remote host that shares **that host's** kernel; direct mode: **no isolation** | docker mode: any image; direct mode: whatever the host has installed |

`airgap_sandbox_run` and `airgap_verify_pr` take a `network` policy: `"open"` (the default), `"none"`, or an allowlist such as `{"allow": ["preset:npm", "*.github.com"]}`. Enforcement depends on the backend: GMI AgentBox, `apple` and `ssh` direct mode expose no egress control and reject anything but `"open"`; Docker, Podman and `ssh` docker mode start a `"none"` container with `--network none` and reject allowlists; E2B, Daytona, Runloop, Blaxel, Vercel and InstaBox enforce `"none"` and allowlists at the provider layer. E2B, Runloop, Vercel and InstaBox accept mixed domain and CIDR allowlists; Daytona enforces either domains or IPv4 CIDRs per sandbox (failing closed on mixed lists or IPv6); Blaxel enforces domains and wildcards only (failing closed on IP/CIDR entries). In `"open"` mode E2B also gets `network.denyOut` with the private and metadata IPv4 ranges below. A backend that cannot enforce the requested policy fails the call instead of running with open network, and the error lists the backends that can.

| Mode | agentbox | e2b | daytona / runloop / blaxel / vercel / instabox | docker / podman | apple | ssh (docker) | ssh (direct) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `"open"` | yes | yes (private and metadata IPv4 ranges denied) | yes | yes | yes | yes | yes |
| `"none"` | refused | yes | yes | yes | refused | yes | refused |
| allowlist | refused | yes | yes (see backend notes) | refused | refused | refused | refused |
| two-phase lock | refused | yes | daytona, vercel, instabox (runloop, blaxel refused) | docker, podman (netavark) | refused | yes | refused |

Two-phase network lock lets you install dependencies with network access, then cut outbound internet to `"none"` before untrusted tests or commands run. Pass `setup_command` with `lock_network_after_setup: true` to `airgap_sandbox_run`, or `lock_network_for_tests: true` to `airgap_verify_pr`. Backends that cannot lock an existing sandbox in place fail closed before starting Phase 1.

Allowlist entries are hostnames, `*.` wildcard domains, IPv4 or IPv6 addresses, CIDR blocks, or presets, at most 64 after presets expand:

| Preset | Hostnames |
| --- | --- |
| `preset:npm` | `registry.npmjs.org`, `registry.yarnpkg.com` |
| `preset:pypi` | `pypi.org`, `files.pythonhosted.org` |
| `preset:cargo` | `crates.io`, `index.crates.io`, `static.crates.io` |
| `preset:github` | `github.com`, `api.github.com`, `codeload.github.com`, `objects.githubusercontent.com`, `raw.githubusercontent.com`, `release-assets.githubusercontent.com` |
| `preset:go` | `proxy.golang.org`, `sum.golang.org` |
| `preset:rubygems` | `rubygems.org`, `index.rubygems.org` |

An allowlist entry that is or contains a private, loopback or cloud metadata destination is rejected: `0.0.0.0/8`, `10.0.0.0/8`, `100.100.100.200`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `::`, `::1`, `64:ff9b::/96`, `fc00::/7` (including `fd00:ec2::254`), `fe80::/10`, IPv4-mapped forms of these, and `localhost`, `metadata` and `metadata.google.internal` with their subdomains, so `0.0.0.0/0` and `*.internal` are rejected too. Numeric hostnames such as `2852039166` or `0xa9fea9fe` are rejected as malformed. Set `AIRGAP_ALLOW_PRIVATE_EGRESS=1` in the server's process environment to allow these entries; it also stops E2B `"open"` mode from denying them. Hostnames are checked as written, not resolved, so a public name that resolves to a private address is not caught here. A kept sandbox keeps the policy it was created with; reuse through `sandbox_id` rejects a non-open `network` request, and `image` cannot change.

E2B runs templates, not container images, so the `image` argument and image auto-detection do not apply there. Results then carry a `sandbox_note` naming the template that ran. Build a custom E2B template with the toolchains you need (for example Rust) and set `AIRGAP_E2B_TEMPLATE` to it. Commands run as `root` through envd. Kept sandboxes are created with E2B's 3600-second timeout, which matches the Hobby plan's maximum runtime.

The other five cloud REST backends follow the same model: each runs the provider's configured snapshot, blueprint or image rather than arbitrary Docker Hub images (and reports a `sandbox_note` when an `image` argument is overridden):

- `daytona`: runs the default snapshot or `AIRGAP_DAYTONA_SNAPSHOT`. Enforces `"none"` (`networkBlockAll`), domain allowlists (`domainAllowList`), or IPv4 CIDR allowlists (`networkAllowList`), and rejects mixed domain+IP allowlists or IPv6 entries.
- `runloop`: runs the default blueprint or `AIRGAP_RUNLOOP_BLUEPRINT`. Creates a per-run network policy for `"none"` or allowlists (domains and CIDRs together) and deletes it on cleanup.
- `blaxel`: runs `AIRGAP_BLAXEL_IMAGE` (default `blaxel/base-image:latest`) in optional `AIRGAP_BLAXEL_REGION`. Enforces `"none"` and domain/wildcard allowlists through Blaxel's proxy firewall, and rejects IP/CIDR allowlist entries.
- `vercel`: runs Vercel's `universal` image or `AIRGAP_VERCEL_IMAGE` in optional `AIRGAP_VERCEL_REGION`. Authenticates with `VERCEL_TOKEN` plus `VERCEL_TEAM_ID` and `VERCEL_PROJECT_ID`, or `VERCEL_OIDC_TOKEN` (whose JWT claims supply team and project IDs). Enforces `"none"` and combined domain + IPv4/IPv6 CIDR allowlists.
- `instabox`: runs the `agent-browser` template, or the template or snapshot in `AIRGAP_INSTABOX_TEMPLATE`. Save a snapshot of a box with your toolchains to use a custom setup. Commands run as `root` through passwordless `sudo`. Your InstaBox vault and account secrets are never attached to these boxes. InstaBox ends one exec request after 600 seconds, so longer commands run in the background inside the box and airgap polls for the result. Enforces `"none"` (DNS included) and combined domain + CIDR allowlists. Domain rules work on resolved IP addresses, so other sites on the same shared CDN address can also be reachable. The free plan allows one box at a time and may ask for a payment card. A kept sandbox uses that one slot until you close it.

The `docker` backend is for trying airgap without a cloud account. Each container is started with `--rm`, no volumes or bind mounts, no host environment variables, `--cap-drop ALL` plus the few capabilities package managers need as root, `no-new-privileges`, 2 CPUs, 4 GiB of memory and 1024 processes. It keeps the default bridge network, so commands have outbound internet unless the call passes `network: "none"`, which starts the container with `--network none`. A container still shares the host kernel and Docker daemon, so a kernel or container escape reaches your machine. Results carry a `sandbox_note` saying so, and `airgap serve` refuses to start with this backend.

`podman` uses the same flags as `docker` with the `podman` binary, so the same limits and caveats apply.

`AIRGAP_DOCKER_RUNTIME` passes an OCI runtime to `docker run --runtime` (or to Podman's global `--runtime` option), for example `runsc` for gVisor or `kata-runtime` for Kata Containers. The runtime must already be installed and registered with the engine. gVisor runs a user-space kernel that intercepts the container's system calls; it narrows the host kernel's attack surface but is not a VM. Kata runs each container in a lightweight VM with its own guest kernel. airgap does not verify which runtime actually ran, so `airgap serve` still refuses `docker` and `podman` with any runtime. Only plain runtime names (letters, digits, `.`, `-`, `_`) are accepted.

The `apple` backend drives Apple's `container` CLI on macOS: `container run --detach --rm --name airgap-<id>`, then `container exec` and `container delete --force`. Each container runs in its own lightweight VM, so it does not share the Mac's kernel. It only accepts network `"open"`, starts with 2 CPUs and 4 GiB of memory, and fails with a clear error on other operating systems.

The `ssh` backend runs on any Linux host through your `ssh` client with `BatchMode=yes`, `StrictHostKeyChecking=accept-new`, `ConnectTimeout=15` and agent, X11 and port forwarding off. Set up key-based login first; airgap never prompts and never puts a secret on the command line (`AIRGAP_SSH_KEY` is a file path passed to `ssh -i`). Files are streamed over stdin.

- `AIRGAP_SSH_MODE=docker` (default) runs the same hardened `docker run` as the local backend on the remote host, including `--network none` and `AIRGAP_DOCKER_RUNTIME`. The SSH user must be able to run `docker` there. The container shares the remote host's kernel, so use a dedicated host.
- `AIRGAP_SSH_MODE=direct` creates a fresh `/tmp/airgap.XXXXXXXXXX` directory, maps `/workspace`, `/root` and `/tmp` paths in airgap's commands under it, and runs commands with `timeout` as the SSH user. **This is not isolation**: the code can read and change anything that user can. Every run prints a warning, results carry a `sandbox_note`, the `image` argument is ignored, only network `"open"` is accepted, and `airgap serve` refuses this mode. The host needs `sh`, `mktemp`, `tar` and GNU `timeout`.

The SSH settings and `AIRGAP_DOCKER_RUNTIME` are read only from the process environment, like the backend choice.

## Cleanup and evidence

### Kept sandboxes

`airgap_sandbox_run` with `keep_alive_secs` (60 to 1800) keeps the microVM open after the command and returns `sandbox_id`, `image`, `keep_alive_secs` and `lifetime_remaining_secs`. Pass `sandbox_id` on later calls to run in the same VM: files, installed packages and build output carry over, and any `files` you pass are extracted over `/workspace` first. `image` cannot change, and passing `keep_alive_secs` again replaces the idle timeout. Use `airgap_sandbox_read` to inspect generated files, directory listings or `git diff` output without shell-scraping stdout. `airgap_sandbox_close` deletes the VM, even while a command is running in it.

A kept VM is deleted when any of these happens:

- it has been idle for `keep_alive_secs` (checked every 15 seconds);
- an hour has passed since it started (the provider task is created with a 3600-second lifetime, so this holds even if airgap is killed);
- `airgap_sandbox_close` is called;
- the airgap server shuts down.

Each owner can keep two VMs at a time. The owner is the local process for stdio, or the authenticated tenant under `airgap serve`; another tenant's `sandbox_id` is reported as unknown. A kept VM holds one of the owner's four sandbox slots, runs one command at a time, and rejects a command whose timeout would outlast its remaining lifetime. Kept sandboxes live only as long as the airgap process; IDs do not survive a restart.

If a command in a kept VM fails to run (a provider error or a deadline), the VM stays open and the error says so. If starting a kept VM fails, it is deleted like a single-use run. Kept VMs are not single-use: anything an earlier command left behind, including processes and modified files, is visible to later commands.

### Single-use sandboxes
Cleanup is awaited on success, failure, timeout and graceful shutdown. A cancelled MCP caller cannot drop its cloud cleanup task. Cleanup deletes only the sandbox task and retries transient failures and conflicts. Templates are named `airgap-{image}-{instance_type}` (non-alphanumeric image characters become `-`) and are never deleted, so a later run finds a ready template through `GET /deployments` and skips the build. A terminal execution without an exit code reports 124 for `timed_out`, 130 for `cancelled`, and -1 otherwise, and is never marked passed. If a run succeeded but cleanup did not, the result is still returned with a `cleanup_warning`; if the run failed too, the error notes the cleanup failure. Graceful shutdown cancels active jobs and waits up to 35 seconds for cleanup. Forced termination, a lost create response or a provider outage can leave a resource behind. Sandbox expiry bounds sandbox lifetime. Templates persist by design; delete `airgap-*` templates in the console to reclaim them.

Receipts hash the serialized input and output with SHA-256, plus metadata and optional provider-reported token usage. To verify the outer hash, deserialize as `Receipt`, set `sha256` to an empty string, drop `signer` and `signature`, and hash the struct's JSON serialization in declared field order. `Receipt::verify` implements this. `provider` is the backend that ran the code, such as `docker` or `e2b`. It is `gmi` for an `airgap_audit_repo` review and `none` when a PR was blocked before a sandbox started. Receipts made before 0.5.0 say `gmi` for every backend and still verify.

When `AIRGAP_RECEIPT_KEY` holds a 32-byte ed25519 key (64 hex characters or base64), every new receipt is signed over its `sha256` digest. The receipt carries `signer` (the base64 public key) and `signature`; both fields are omitted on unsigned receipts, so the digest layout and old receipts are unchanged. A signature proves possession of the key, not that remote execution occurred, and anyone can sign with their own key, so `airgap verify-receipt --public-key` pins the expected signer. Sandbox execution has no model token usage, so its receipt usage is null. Patch input hashing includes the full request and base snapshot.

Secret scrubbing detects credential assignments, authorization headers, cloud and package registry tokens, Slack and Discord webhooks, JWTs, URL passwords, private keys and high-entropy strings. It skips common variable references, placeholders and lockfile integrity hashes. It can miss secrets and can redact harmless strings. It does not promise vectorization. Explicit files for sandbox execution and verification are uploaded unchanged. Audit source is heuristically scrubbed before upload and inference. Prompt classification is fallible and must never authorize sensitive actions by itself. Manifest checks do not download dependencies, inspect package code, or resolve transitive dependencies; `airgap_audit_supply` queries OSV.dev only when `osv: true`.

## Policy files

Airgap reads an optional system policy and an optional repository policy at startup:

- System: `/etc/airgap/policy.toml`, or `%ProgramData%\airgap\policy.toml` on Windows.
- Repository: the first `.airgap.toml` found in the working directory or up to four parent directories.

```toml
allowed_backends = ["agentbox", "docker"]
require_signed_receipts = true
block_on_supply_severity = "high"   # low, medium, high or critical
max_timeout_seconds = 600
monthly_budget_usd = 25.0

[network]
default = "none"   # applied when a call does not set network
max = "allowlist"  # none, allowlist or open
```

The system policy wins: the repository file can only tighten it (backend lists are intersected, limits take the lower value, booleans can only turn on). A file that cannot be read or parsed, or that has an unknown key, stops the server from starting. A backend outside `allowed_backends`, a network request above `max`, or a timeout above `max_timeout_seconds` fails the call. `require_signed_receipts` requires a valid `AIRGAP_RECEIPT_KEY`. `block_on_supply_severity` marks a PR as blocked in `airgap_verify_pr` when a supply-chain finding reaches that severity; flagged install scripts count as high.

## Audit log, usage and budget

An audited run appends one JSON line to `~/.airgap/audit.jsonl`: tool, source (MCP or CLI), repository and pinned SHA when known, redacted command, backend, network policy, result, exit code, duration, estimated cost, finding counts and short finding summaries, and the receipt digest. The log excludes MCP configuration calls, `airgap_sandbox_close` and `airgap_audit_diff`. Review redacted text before sharing it. Each line carries `prev_hash`, the SHA-256 of the line before it. Set `AIRGAP_AUDIT_LOG=0` to stop writing the log; a write failure prints a warning and does not fail the run.

```sh
airgap audit-log verify
airgap audit-log export --format sarif --out airgap.sarif
airgap usage --month 2026-05
```

`audit-log verify` checks the chain and prints the entry count and head hash. The chain detects edits and removed lines in the middle, but not removal of the newest lines, so keep the head hash elsewhere if that matters. `audit-log export` verifies first, then writes JSON lines or SARIF 2.1.0 for GitHub code scanning.

Sandbox results and receipts carry `est_cost_usd`, estimated from list prices (GMI AgentBox per started minute by instance size; E2B, Daytona, Runloop, Blaxel, Vercel and InstaBox per second; local and SSH backends $0); it is an estimate, not a bill. `airgap usage` totals runs, sandbox time and estimated cost by backend for a UTC month.

`AIRGAP_MONTHLY_BUDGET_USD` or the policy `monthly_budget_usd` caps estimated paid cloud backend spend per UTC month. Before each paid run, airgap verifies the audit log and refuses the run when this month's spend has reached the cap, when the log is turned off, or when the chain does not verify. Concurrent runs can overshoot the cap by the cost of the runs already started.
## Terminal: `airgap verify-receipt`

```sh
airgap verify-receipt --file receipt.json --public-key <hex-or-base64-key>
```

Checks a receipt file's digest and, when present, its ed25519 signature. `--public-key` is the base64 or hex ed25519 public key to require (a signed receipt's `signer`), not the private seed in `AIRGAP_RECEIPT_KEY`; omit it to verify against the key embedded in the receipt. An unsigned receipt passes the digest check and prints `Signature unsigned`. The command exits non-zero when the digest or signature does not verify.

## MCP protocol capabilities

- **Output schemas.** All 12 tools publish a Draft 2020-12 `outputSchema` that matches their `structuredContent` JSON object, along with a top-level `title` and dark/light SVG and 64x64 PNG icons.
- **Progress and cancellation.** When a client supplies `_meta.progressToken`, long-running tools emit monotonic `notifications/progress` updates per stage plus 10-second elapsed heartbeats. Sending `notifications/cancelled` stops in-flight execution and tears down the microVM.
- **Read-only resources.** `resources/list` and `resources/read` return JSON snapshots for `airgap://status` (runtime config and readiness), `airgap://sandboxes` (caller's active kept sandboxes), `airgap://policy` (effective policy limits) and `airgap://audit/recent` (last 20 audit log entries, local stdio only).
- **Workflow prompts.** `prompts/list` and `prompts/get` provide four reusable templates: `verify-pr`, `security-audit`, `sandbox-repro` and `triage-issue`.
- **Async tasks (SEP-2663).** The server advertises `io.modelcontextprotocol/tasks`. When a client also declares that extension, `airgap_sandbox_run`, `airgap_verify_pr`, `airgap_verify_patch` and `airgap_audit_repo` return a `CreateTaskResult` handle immediately. Clients poll `tasks/get` (stage progress and 10-second heartbeats appear in `statusMessage`) and can cancel cooperatively via `tasks/cancel`, which requests cleanup of the sandbox. Tasks are isolated per owner (32 active tasks per tenant). The returned `ttlMs` covers provisioning, execution and cleanup, plus time for PR checks, a patch retry or six audit phases as applicable. Fast tools and clients without the tasks extension stay synchronous.

## Verification

```sh
cargo fmt --check
cargo check --locked
cargo test --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
cargo build --release --locked
```

Tests use a real child process for MCP initialize/list/call, local HTTP mocks for lifecycle, failure, cancellation, timeouts and inference parsing, and unit tests for path validation, archives, configuration, receipts and scanners. They need no GMI credentials and create no billable resources. Mock coverage does not prove live provider compatibility. Separate credentialed smoke checks verified live sandbox execution, file upload, redaction, injection classification and the six-phase audit. The v0.3.2 release reports an AgentBox execution HTTP 403 without retrying. Version 0.4.0 retries eligible execution errors through the sandbox runner. See the [validation record](validation.md).

Release builds use LTO, one codegen unit, stripped symbols and abort-on-panic. A Linux static build requires a musl target and its linker:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
```

The <3 ms startup, <10 MB resident memory, <8 MB binary and sub-millisecond protocol latency figures in the design brief are targets, not established guarantees. See [the validation record](validation.md) for measurements on this machine. Native Windows builds are not Linux static artifacts.

## Provider contracts

The AgentBox client follows the official [GMI Python SDK 0.1.0b8 request shapes](https://pypi.org/project/gmi-agentbox-sdk/) using the gateway at `/v1/agents`: create/read/delete `/deployments`, launch `/deployments/{slug}/tasks`, poll/delete `/tasks/{id}`, upload multipart `/tasks/{id}/files?path=...`, and run/poll/cancel `/tasks/{id}/executions`. No Python code is used at runtime.

GMI also documents a [console v2 control API and direct sandbox data plane](https://www.gmicloud.ai/en/blog/agentbox-v2-one-agent-ran-47-trending-github-repos-in-47-sandboxes). Its raw paths and credentials differ from the SDK gateway. The client does not guess interchangeable endpoints. Inference follows the [official OpenAI-compatible API](https://www.gmicloud.ai/en/developers).

No specific CVE mitigation claim is made. Host loopback is not mounted or forwarded by this server; remote network reachability and microVM isolation are provider responsibilities.

## License

MIT OR Apache-2.0.
