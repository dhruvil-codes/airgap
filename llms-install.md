# Installing airgap MCP Server

This guide is for AI coding agents (such as Cline, Claude Code, Cursor, VS Code, and Factory Droid) performing automated setup of the `airgap` MCP server.

## Prerequisites

- **Node.js 18+** (recommended; `npx -y airgap-mcp` automatically downloads, SHA-256 verifies, and caches the prebuilt Rust binary for macOS, Linux, or Windows).
- **A sandbox backend** (needed to run code; the local scanners work without one). airgap has no default. Ask the user to choose:
  - On this computer, with no account or API key: `docker`, `podman`, or `apple` (macOS only).
  - In the cloud, with the user's own account: `agentbox`, `blaxel`, `daytona`, `e2b`, `runloop` or `vercel`. The [backend table](docs/reference.md#sandbox-backends) lists the API key each one needs.
  - On the user's own server: `ssh` with `AIRGAP_SSH_HOST`.
- **`GMI_MAAS_API_KEY`** (optional): adds a model scan to `airgap_scan_injection` and `airgap_verify_pr`, and is required for `airgap_audit_repo`. airgap 0.4.0 also requires it for `airgap_verify_pr`.

Local tools (`airgap_redact_secrets`, `airgap_audit_supply`, `airgap_configure`, `airgap_config_check`) work immediately with no API keys.

## Step 1: Choose a backend

Ask the user where sandboxes should run. Do not choose a paid provider for them.
- If they have Docker running and no preference, suggest `docker`. `npx -y airgap-mcp setup --local` configures it and you can skip Step 2.
- If they choose a cloud provider, ask them to supply that provider's API key.
- Never write API keys into git-tracked workspace files (`.mcp.json`, `.vscode/mcp.json`, etc.). Store them only in the user-level MCP client settings file.

## Step 2: Add airgap to the MCP client configuration

Add the following entry under `mcpServers` in the user's MCP settings JSON (for Cline, `cline_mcp_settings.json`):

```json
{
  "mcpServers": {
    "airgap": {
      "command": "npx",
      "args": ["-y", "airgap-mcp"],
      "env": {
        "AIRGAP_SANDBOX_BACKEND": "docker"
      }
    }
  }
}
```

For a cloud provider, set `AIRGAP_SANDBOX_BACKEND` to its name and add its key, for example `"AIRGAP_SANDBOX_BACKEND": "e2b"` with `"E2B_API_KEY": "<YOUR_E2B_API_KEY>"`.

To use only the local scanners, omit the `env` block:

```json
{
  "mcpServers": {
    "airgap": {
      "command": "npx",
      "args": ["-y", "airgap-mcp"]
    }
  }
}
```

### Alternative: Native binary (no Node.js required)

If Node.js is not available, install the prebuilt binary directly and set `"command": "airgap"` with `"args": []`:

- **macOS / Linux:**
  ```sh
  curl -fsSL https://raw.githubusercontent.com/dhruvil-codes/airgap/main/scripts/install.sh | bash
  ```
- **Windows PowerShell:**
  ```powershell
  irm https://raw.githubusercontent.com/dhruvil-codes/airgap/main/scripts/install.ps1 | iex
  ```

## Step 3: Verify the installation

1. Confirm the `airgap` server connects over `stdio` and exposes 12 tools (`airgap_sandbox_run`, `airgap_sandbox_read`, `airgap_sandbox_close`, `airgap_audit_diff`, `airgap_verify_patch`, `airgap_verify_pr`, `airgap_scan_injection`, `airgap_audit_supply`, `airgap_redact_secrets`, `airgap_audit_repo`, `airgap_configure`, `airgap_config_check`).
2. Run a quick zero-cost local smoke test by calling `airgap_redact_secrets` with `"TOKEN=sk-test-1234567890abcdef"` and confirming the secret is redacted.
3. If a backend was configured, run `npx -y airgap-mcp doctor --offline` to skip the update check and billable AgentBox probe. Provider checks can still use the network.
