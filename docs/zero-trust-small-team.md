# Zero-trust AI agent security and cloud credential protection for small teams

Small engineering teams adopting Claude Code, Cursor, VS Code, and Factory Droid face three recurring failure modes:

1. **Prompt injection turning into host execution:** Hidden instructions inside GitHub issues, PR descriptions, comments, or scraped docs direct the agent to run shell commands or exfiltrate local files.
2. **Supply-chain install hooks running on developer laptops:** `npm install`, `pip install`, and `cargo test` execute `postinstall`, `setup.py`, and `build.rs` hooks directly next to `~/.aws`, `~/.config/gcloud`, `~/.ssh`, and `.env` files.
3. **Secret leakage into model context and logs:** Failing tests or debug commands print API keys, bearer tokens, JWTs, or database URL passwords into `stdout`/`stderr`, which the agent ingests into chat context.

## Pre-run audit and zero-trust execution pipeline

airgap enforces four ordered controls before and after code runs:

1. **Scan untrusted text before acting (`airgap_scan_injection`):** Local heuristics flag instruction overrides, forged role markers, invisible Unicode controls, base64 execution payloads, credential-file requests, and hidden HTML comments. When `GMI_MAAS_API_KEY` is configured, redacted text is also classified by a model; malicious verdicts stop execution before any VM exists.
2. **Audit dependency manifests before installing (`airgap_audit_supply`):** Inspects `package.json`, `requirements.txt`, and `Cargo.toml` for lifecycle scripts, remote/local overrides, and likely package typosquats. In `airgap_verify_pr`, `fail_on_supply_risk` defaults to `true` and `allow_install_scripts` defaults to `false`.
3. **Isolate execution off the laptop (`airgap_verify_pr`, `airgap_verify_patch`, `airgap_sandbox_run`):** Code runs inside a fresh remote Linux microVM (GMI Cloud AgentBox v2 or E2B Firecracker) with zero access to laptop `~/.aws`, `~/.ssh`, `~/.azure`, or `.env` files. Directory (`dir`) and committed-tree (`git_ref`) snapshots honor `.gitignore` and hard-exclude sensitive files before upload. Every one-shot sandbox is deleted immediately on exit.
4. **Honeytokens, client hooks, and local secret redaction (`airgap_redact_secrets`):** `airgap setup` installs `PreToolUse` and `PostToolUse` hooks for Claude Code and Factory Droid plus a decoy `~/.airgap/canary.env` honeytoken. Any honeytoken match blocks uploads or kills the sandbox and redacts tool output; all returned logs pass through local regex, URL userinfo password, and Shannon-entropy redaction before reaching the agent.

## Team rollout options

- **Per-developer stdio install (2 minutes):** Run `npx -y airgap-mcp setup --yes` and `airgap doctor` on each workstation. Routing rules are written to `CLAUDE.md`, `.cursorrules`, and `AGENTS.md`.
- **Shared remote HTTP server (`airgap serve`):** Deploy a single Streamable HTTP instance behind bearer authentication (`AIRGAP_AUTH_KEY`), host/origin allowlists, and optional per-tenant BYOK provider headers (`X-GMI-AgentBox-Key`, `X-GMI-MaaS-Key`, `X-GitHub-Token`). See [docs/hosting.md](hosting.md).

## Honest security scope

- Cloud sandboxes have outbound internet by default (`airgap` refers to the boundary around the developer's host machine, not a physically offline environment).
- Files uploaded in tool calls leave the workstation; do not pass production cloud admin credentials into sandboxes. Pair airgap with short-lived IAM/STS sessions (`aws sso login`) or OIDC workload identity.
- See [docs/security-model.md](security-model.md) and [docs/benchmarks.md](benchmarks.md) for the full threat model and reproducible local security benchmark.
