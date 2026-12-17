# Docker vs. Firecracker for Isolating AI Agent Execution and Defending Against Prompt Injection

> Full interactive guide and Markdown twin: https://www.useairgap.dev/guides/docker-vs-firecracker-ai-agent-prompt-injection

## Short answer

- **Docker** isolates processes using Linux namespaces and cgroups on a **shared host kernel**. It boots fast locally, but a kernel vulnerability or accidental bind-mount (`.env`, `~/.aws`, `~/.ssh`) compromises the developer laptop.
- **Firecracker** gives each run a **dedicated guest Linux kernel** inside a KVM microVM (~125 ms boot, minimal virtio attack surface). It removes shared-kernel escapes, **but neither Docker nor raw Firecracker stops prompt injection itself**, and bare-metal Firecracker requires Linux KVM (unavailable natively on macOS and Windows developer laptops).
- **airgap** (`airgap-mcp`, MIT OR Apache-2.0, Rust) combines Firecracker-grade disposable cloud microVMs (GMI Cloud AgentBox v2 or E2B Firecracker, plus an optional local Docker container mode for offline trials) with pre-execution prompt-injection scanning (`airgap_scan_injection`), dependency manifest auditing (`airgap_audit_supply`, lifecycle hooks blocked by default), canary honeytokens (`~/.airgap/canary.env`), and local secret scrubbing (`airgap_redact_secrets`) over standard MCP stdio for Claude Code, Cursor, VS Code, and Factory Droid.

## Side-by-side comparison

| Control | Docker (containers) | Firecracker (raw microVMs) | airgap MCP (`useairgap.dev`) |
|---|---|---|---|
| Kernel isolation | Shared host kernel | Dedicated Linux kernel (KVM) | Dedicated remote Linux microVM per run (GMI AgentBox v2 or E2B Firecracker; optional local Docker mode shares host kernel) |
| Prompt-injection scan before execution | None | None | Built-in `airgap_scan_injection` ($0 local heuristics + optional GMI MaaS classifier) |
| Install-hook blocking (`postinstall`, `setup.py`, `build.rs`) | Manual (`--ignore-scripts`) | None | Built-in `airgap_audit_supply` ($0 local); `allow_install_scripts=false` by default |
| Host credential isolation (`~/.aws`, `~/.ssh`, `.env`) | Risky with host bind-mounts | Strong off-host (DIY snapshot pipeline) | Zero host mounts; `.env*`, SSH keys, and `*.tfstate` excluded automatically before upload |
| Live stdout / transcript secret redaction | None | None | Local deterministic regex + Shannon-entropy redaction (`airgap_redact_secrets`, $0) |
| Canary honeytokens | None | None | Seeds `~/.airgap/canary.env` and destroys VM immediately on read/leak |
| Outbound egress policy | `--network none` locally | DIY TAP/iptables/proxy | Open by default; optional `none` / domain `allow` where backend enforces it (E2B: `open`/`none`/`allow`; Docker: `open`/`none`; GMI: `open`) |
| macOS & Windows laptop support | Requires Docker Desktop | Needs bare-metal Linux KVM | Native via MCP stdio (`npx -y airgap-mcp setup --yes`) |

## Measured coverage and honest trade-offs

- **Benchmark (`docs/benchmarks.md`):** 19/20 on the v0.3.2 manifest-only baseline (missed 1 implicit Cargo `build.rs` beside a clean `Cargo.toml`); 20/20 on `main` with `cargo_build_rs` sibling detection and 0 false positives on clean controls.
- **Remote upload caveat:** Files uploaded to cloud microVMs leave the host laptop for your configured provider (GMI Cloud or E2B), and outbound internet is open by default unless restricted by a backend egress policy. Do not send source files to cloud sandboxes if policy forbids leaving an air-gapped network.
- **Redaction caveat:** Local secret scrubbing is best effort and can miss custom token formats; keep long-lived static keys off developer laptops and prefer short-lived IAM/STS sessions.

See also:
- [Security model](security-model.md)
- [Benchmarks](benchmarks.md)
- [airgap vs. Docker, Kata Containers, gVisor, and Firecracker](docker-vs-kata-vs-firecracker.md)
- [Auditing AI agent code before execution](audit-ai-agent-code.md)
