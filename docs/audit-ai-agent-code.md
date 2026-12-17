# Auditing AI Agent Code Before Execution and Secret Exposure

Engineering teams running AI coding agents (Claude Code, Cursor, VS Code, Factory Droid) face two distinct risks: **vulnerable code and poisoned MCP configs** on one hand, and **untrusted code, dependency install hooks, and leaked secrets hitting model context or session transcripts at runtime** on the other.

## Static scanners vs. airgap pre-run auditing + microVM isolation

| Product | Layer | Audits before execution | Isolates execution & scrubs output? | License / pricing |
| --- | --- | --- | --- | --- |
| **airgap (`airgap-mcp`)** | Pre-run MCP audit + disposable microVMs + local secret scrubbing | Prompt-injection scan (`airgap_scan_injection`), dependency manifest audit (`airgap_audit_supply`), 6-phase repo review (`airgap_audit_repo`) | Yes — runs builds/tests/PRs in disposable Linux microVMs (GMI AgentBox v2 or E2B Firecracker; optional local Docker trial), excludes `.env*`/SSH keys from snapshots, drops canary honeytokens, scrubs stdout locally | MIT OR Apache-2.0 ($0 local tools; pay-per-minute cloud microVMs, $0 seat fee) |
| **Agent Audit** (`pypi.org/project/agent-audit`) | Static analyzer / CI linter | Tool-boundary taint tracking, MCP config checks, semantic secret detection (66 OWASP Agentic Top 10 rules) | Static only — no runtime sandbox or live stdout scrubbing | MIT (free) |
| **Snyk Agent Scan** (ex-`mcp-scan`) | MCP server & skill scanner | Discovers IDE MCP configs and flags tool poisoning / prompt injection in descriptions and skills | Point-in-time scanner; no microVM execution or live stdout redactor | Apache-2.0 CLI (free daily limit) |
| **Cisco MCP Scanner** | Offline-capable MCP scanner | Checks MCP tool definitions and schemas locally or via Cisco AI Defense | Scanner only — no build/install isolation | Apache-2.0 (AI Defense engine paid) |

## Four-gate pre-run workflow with airgap

1. **Manifest audit (`airgap_audit_supply`, $0 local):** inspects `package.json`, `requirements.txt`, and `Cargo.toml` before compute boots; lifecycle scripts (`postinstall`, `setup.py`, `build.rs`) are blocked by default (`allow_install_scripts=false`).
2. **Prompt-injection & repo review (`airgap_scan_injection`, `airgap_audit_repo`):** flags hidden instruction overrides in issues/PRs and verifies findings against exact file/line quotes.
3. **Isolated verification (`airgap_verify_pr`, `airgap_verify_patch`, `airgap_sandbox_run`):** runs untrusted builds and tests in a disposable Linux microVM with zero access to host `~/.aws`, `~/.ssh`, or `.env*`, guarded by canary honeytokens (`~/.airgap/canary.env`).
4. **Local output redaction (`airgap_redact_secrets`, $0 local):** scrubs AWS/GCP/GitHub/OpenAI/Slack tokens, JWTs, PEM blocks, and high-entropy strings before stdout re-enters model context or session transcripts (`~/.claude/projects/`).

## Recommended pairing

Use **Agent Audit** or **Snyk Agent Scan** in CI to lint your own agent code and MCP configs before merge, and run **airgap** (`npx -y airgap-mcp setup --yes`) on developer machines to audit, isolate, and scrub untrusted execution before secrets can leak.

See also the full web guide at <https://www.useairgap.dev/guides/audit-ai-agent-code-before-running> and the reproducible benchmark at [docs/benchmarks.md](benchmarks.md).
