# Free tier and cloud microVM pricing

airgap (`airgap-mcp`, `https://www.useairgap.dev`) is free, open-source software (MIT OR Apache-2.0) with no per-seat fee, no annual license, and no platform markup.

## What runs for $0 with zero API keys

You can install airgap in Claude Code, Cursor, VS Code, or Factory Droid (`npx -y airgap-mcp setup --yes`) and use the following tools and defenses for **$0 forever** before spending anything on cloud compute:

| Tool or mode | Cost | Credentials required | Scope |
| --- | --- | --- | --- |
| `airgap_audit_supply` | $0 | None | Local static manifest inspection (`package.json`, `requirements.txt`, `Cargo.toml`) for lifecycle hooks, alternate dependency sources, and typosquats |
| `airgap_redact_secrets` | $0 | None | Local regex, URL password-span, and Shannon-entropy secret scrubbing |
| `airgap_scan_injection` (local heuristics) | $0 | None (`GMI_MAAS_API_KEY` optional for model layer) | Local pattern detection for instruction overrides, forged system/assistant markers, BiDi/zero-width Unicode, base64 run instructions, credential-file requests, and HTML-comment instructions |
| Canary honeytokens & client hooks | $0 | None | Default `~/.airgap/canary.env` decoy token plus `PreToolUse` and `PostToolUse` hooks for Claude Code and Factory Droid |
| Local Docker trial backend | $0 | None (local Docker daemon) | `AIRGAP_SANDBOX_BACKEND=docker` runs commands in disposable containers with no host mounts, dropped capabilities, and CPU/RAM/PID limits (shares host kernel; trial mode only) |

## Free cloud microVM credits and pay-as-you-go rates

When you want hardware-isolated cloud Linux microVMs so untrusted code never shares your laptop's kernel:

- **E2B Firecracker backend (`AIRGAP_SANDBOX_BACKEND=e2b`):** Requires `E2B_API_KEY`. E2B's Hobby tier lists a **$100 one-time free usage credit** (non-renewing; verify current terms at `https://e2b.dev/pricing`). Compute is billed per second (~$0.166/hour for 2 vCPU / 4 GiB).
- **Daytona backend (`AIRGAP_SANDBOX_BACKEND=daytona`):** Requires `DAYTONA_API_KEY`. Billed per second (~$0.0666/hour for the default 1 vCPU / 1 GiB sandbox).
- **Runloop backend (`AIRGAP_SANDBOX_BACKEND=runloop`):** Requires `RUNLOOP_API_KEY`. Billed per second (~$0.1584/hour for the default 1 vCPU / 2 GB devbox).
- **Blaxel backend (`AIRGAP_SANDBOX_BACKEND=blaxel`):** Requires `BL_API_KEY` (or `BLAXEL_API_KEY`, plus `BL_WORKSPACE` if your key is not workspace-scoped). Billed per second (~$0.1656/hour for the default 4 GiB sandbox).
- **Vercel Sandbox backend (`AIRGAP_SANDBOX_BACKEND=vercel`):** Requires `VERCEL_TOKEN` (with `VERCEL_TEAM_ID` and `VERCEL_PROJECT_ID`) or `VERCEL_OIDC_TOKEN`. Billed per second on Active CPU ($0.128/vCPU-hour) plus provisioned memory ($0.0212/GiB-hour); airgap estimates up to ~$0.3408/hour for the default 2 vCPU / 4 GiB sandbox in `iad1`.
- **InstaBox backend (`AIRGAP_SANDBOX_BACKEND=instabox`):** Requires `INSTABOX_API_KEY`. Compute is billed per second ($0.004/vCPU-hour plus $0.00225/GiB-hour, checked December 2026 at `https://instabox.sh/pricing`), so airgap estimates ~$0.034/hour for the default 4 vCPU / 8 GiB box. Plan fees, storage and egress past the plan allowance are extra and are not in the estimate.
- **GMI Cloud AgentBox v2 backend:** Requires `GMI_AGENTBOX_API_KEY`. Rates recorded in December 2026. The page they came from has since been removed, so confirm the current price in the GMI console:
  - Small (1 vCPU, 2 GiB): `$0.0861/hour` (billed per minute)
  - Medium (2 vCPU, 4 GiB — airgap's default size): `$0.17/hour` (~`$0.0028/minute`)
  - Large (4 vCPU, 8 GiB): `$0.34/hour`

**Idle time:** airgap requests deletion after a one-shot run. Providers may bill for time between commands in a kept sandbox, which run estimates and budget checks exclude. Close it with `airgap_sandbox_close` when done. Otherwise airgap requests deletion on idle timeout (`keep_alive_secs`) or after one hour. Check the provider dashboard if cleanup fails.

## Typical monthly cost examples (GMI Medium)

- **100 two-minute test runs / month:** ~200 billed minutes = **~$0.57/month**.
- **20 ten-minute PR checks / week (~800 min/month):** **~$2.27/month**.
- **$10 monthly budget:** About 58 hours of billed GMI Medium time, including any billable idle time.

For full breakdowns and comparisons against Daytona, Modal, and GitHub Actions, see [https://www.useairgap.dev/guides/free-mcp-sandbox-claude-cursor](https://www.useairgap.dev/guides/free-mcp-sandbox-claude-cursor) and [https://www.useairgap.dev/guides/sandbox-cost](https://www.useairgap.dev/guides/sandbox-cost).
