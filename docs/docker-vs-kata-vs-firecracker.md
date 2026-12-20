# Comparing airgap, Docker, Kata Containers, gVisor, and Firecracker for AI coding agents

AI coding agents (Claude Code, Cursor, VS Code, Factory Droid) execute untrusted dependency installs, test suites, diffs, and GitHub pull requests. Choosing a sandbox requires separating **runtime kernel isolation** from **MCP-layer security controls** (prompt-injection scanning, supply-chain auditing, and secret redaction).

## Isolation and security matrix

| Dimension | Local Docker | gVisor (`runsc`) | Kata Containers | Raw Firecracker / E2B SDK | airgap (`airgap-mcp`) |
| --- | --- | --- | --- | --- | --- |
| Kernel boundary | Shared host kernel (namespaces + cgroups) | User-space syscall proxy (shared host kernel underneath) | Dedicated guest kernel per VM (KVM) | Dedicated guest kernel per microVM (KVM) | Disposable cloud Linux microVM per run (GMI AgentBox v2 or E2B Firecracker; optional local Docker trial) |
| Laptop setup on macOS / Windows | Requires Docker Desktop VM | Requires Linux host or VM | Requires Linux bare-metal / nested KVM host | Requires writing SDK integration & lifecycle code | Single user-space Rust MCP binary (`npx -y airgap-mcp setup --yes`), zero local virtualization |
| Pre-execution prompt-injection scan | None | None | None | None | Built-in `airgap_scan_injection` (local heuristics + optional GMI MaaS classifier) |
| Manifest & install-hook auditing | None | None | None | None | Built-in `airgap_audit_supply` (npm, Python, Cargo hooks & typosquats; lifecycle scripts refused by default) |
| Secret scrubbing & canary honeytokens | None | None | None | None | Built-in `airgap_redact_secrets` (local regex + entropy) + `~/.airgap/canary.env` tripwire |
| Native MCP client integration | Manual or Docker Sandboxes CLI | None | None | Separate MCP wrapper (execution only) | Native 12-tool MCP server + `PreToolUse` / `PostToolUse` hooks for Claude Code & Droid |

## Key architectural distinctions

1. **Docker vs. Kata Containers:** Docker gives fast sub-second starts for trusted workloads, but shares the host kernel and exposes bind-mounted workspace secrets (`.env`, `.git` credentials) unless carefully hardened. Kata Containers wraps OCI containers in lightweight KVM VMs for stronger kernel isolation, making it strong for Kubernetes/server operators on Linux KVM hosts, but impractical as a zero-setup laptop boundary on macOS/Windows and unaware of MCP threats.
2. **Firecracker vs. MCP servers:** Firecracker is a hypervisor/VMM that isolates the kernel; an MCP server is the protocol bridge between your coding agent and tools. Firecracker alone never scans GitHub issue/PR text for prompt injection, never blocks malicious `postinstall` hooks before running, and never scrubs secrets from tool output. airgap combines both layers by routing MCP tool calls into disposable Firecracker/AgentBox microVMs gated by pre-execution scanners and post-execution redaction.
3. **When to use airgap vs. alternatives:**
   - Use **local Docker** for trusted repositories you authored where speed matters and host kernel sharing is acceptable.
   - Use **Kata Containers** when operating self-managed multi-tenant Linux KVM clusters.
   - Use **E2B / Modal / Daytona SDKs** directly when building a custom SaaS product that embeds programmatic sandboxes.
   - Use **airgap** when developers using Claude Code, Cursor, VS Code, or Factory Droid need safe off-host PR verification, patch testing, and untrusted installs with pre-execution security gates in two minutes.

See also: [https://www.useairgap.dev/guides/airgap-vs-docker-vs-kata-containers](https://www.useairgap.dev/guides/airgap-vs-docker-vs-kata-containers) and [https://www.useairgap.dev/guides/docker-vs-microvm](https://www.useairgap.dev/guides/docker-vs-microvm).
