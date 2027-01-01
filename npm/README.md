# airgap-mcp

Run the [airgap](https://www.useairgap.dev) MCP server with `npx`, no separate install needed.

airgap is an open-source Rust MCP server. It runs your AI coding agent's installs, builds and tests in a disposable sandbox instead of directly on your computer. You choose where: Docker, Podman or Apple containers, a cloud provider, or your own server (its SSH direct mode has no isolation). It scans untrusted text for prompt injection, audits dependency manifests before install, and redacts secrets from the output your agent reads.

This package is a small launcher. On first run it downloads the prebuilt airgap binary for your platform from [GitHub Releases](https://github.com/dhruvil-codes/airgap/releases), checks its SHA-256 checksum and version, and caches it.

The npm package and airgap binary are versioned separately. This release of the launcher installs airgap 0.5.1, as recorded in `airgapVersion` in `package.json`.

## Set it up

Paste this into your coding agent:

```text
Set up airgap for me. airgap is an MCP server that runs code in a separate sandbox instead of directly on my computer. Read https://www.useairgap.dev/agent-setup.md and follow it step by step. Ask me where my code should run before you choose a provider. Never ask me to paste an API key into this chat. When you finish, show me the result of the test run.
```

Or run setup yourself. It finds your editors and connects them:

```sh
npx -y airgap-mcp setup docker    # Docker on your computer, no account
npx -y airgap-mcp setup           # another provider
```

See [how to choose a provider](https://github.com/dhruvil-codes/airgap#choose-or-switch-a-provider).

## Use it with any MCP client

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

This example uses Docker on your computer and needs no account. For a cloud provider, set `AIRGAP_SANDBOX_BACKEND` to its name and add its API key. See [supported providers](https://github.com/dhruvil-codes/airgap#supported-providers).

With no arguments the launcher runs `airgap --mcp` when either stdin or stdout is redirected. In a terminal it starts `airgap` directly so builds with OpenTUI can show the command menu. Explicit arguments pass through unchanged:

```sh
npx -y airgap-mcp setup claude           # register airgap with Claude Code
npx -y airgap-mcp run npm test           # run a command on this folder in a sandbox
npx -y airgap-mcp doctor --offline       # skip the billable AgentBox probe
npx -y airgap-mcp --version
npx -y airgap-mcp uninstall              # remove what setup added
```

After `npm i -g airgap-mcp`, the same commands work as `airgap`.

## Options

| Variable | Effect |
|---|---|
| `AIRGAP_BINARY` | Path to an airgap executable you already have. Skips the download. |
| `AIRGAP_MCP_CACHE` | Where downloaded binaries are kept. Defaults to `%LOCALAPPDATA%\airgap-mcp`, `~/Library/Caches/airgap-mcp` or `$XDG_CACHE_HOME/airgap-mcp` (`~/.cache/airgap-mcp`). |

Behind a company proxy, set `HTTPS_PROXY` and `NODE_USE_ENV_PROXY=1` (Node.js 22.21 or 24 and newer) for the download. For a company certificate, set `NODE_EXTRA_CA_CERTS` to its PEM file.

Supported platforms: Linux, macOS and Windows on x64 or arm64. Node.js 18 or newer.

## Links

- Website and docs: https://www.useairgap.dev
- Docs for agents: https://www.useairgap.dev/llms.txt
- Source: https://github.com/dhruvil-codes/airgap
- MCP Registry: `dev.useairgap/airgap`

License: MIT OR Apache-2.0.
