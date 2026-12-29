# Set up airgap: instructions for AI agents

You are an AI coding agent and your user asked you to set up airgap. Follow these steps in order.

airgap is an MCP server. It runs commands in a separate sandbox instead of directly on the user's computer. The user chooses where that sandbox runs.

**You are done when** `airgap_config_check` returns `sandbox_ready: true` and a test run prints `hello` with exit code `0`.

## Rules

1. Ask the user where their code should run. Do not choose a provider for them.
2. Never ask for an API key in the chat, and never read, print or write one. The user types it into their own terminal.
3. Never put a key in a project file such as `.mcp.json` or `.vscode/mcp.json`. Git may track it.
4. If a step fails, show the user the error. Do not run their code outside the sandbox instead.

## Step 1: Check the computer and the version

```sh
node --version
npx -y airgap-mcp setup --help
```

- Node.js must be version 18 or newer. If the user has no Node.js, see [Without Node.js](#without-nodejs).
- If the help text lists `--provider`, follow Step 3A. If it does not, the user has version 0.4.0 or older, so follow Step 3B.

## Step 2: Ask where code should run

Ask one question: "Where should airgap run your code?" Offer these choices:

| Choice | Provider name | What the user needs |
| --- | --- | --- |
| Docker on this computer | `docker` | Docker running. Free, no account. |
| Podman on this computer | `podman` | Podman running. Free, no account. |
| Apple container on this Mac | `apple` | Apple's `container` tool. Free, no account. |
| Their own Linux server | `ssh` | Docker on the server and SSH login with a key. |
| Blaxel | `blaxel` | `BL_API_KEY` from https://app.blaxel.ai |
| Daytona | `daytona` | `DAYTONA_API_KEY` from https://app.daytona.io/dashboard/keys |
| E2B | `e2b` | `E2B_API_KEY` from https://e2b.dev/dashboard?tab=keys |
| GMI AgentBox | `agentbox` | `GMI_AGENTBOX_API_KEY`, a compute key from https://console.gmicloud.ai |
| InstaBox (newer than 0.4.0 only) | `instabox` | `INSTABOX_API_KEY` from https://instabox.sh with the `machines:write` and `machines:delete` scopes. Being signed in to the InstaBox CLI is not enough. |
| Runloop | `runloop` | `RUNLOOP_API_KEY` from https://platform.runloop.ai |
| Vercel Sandbox | `vercel` | `VERCEL_TOKEN` from https://vercel.com/account/tokens, plus `VERCEL_TEAM_ID` and `VERCEL_PROJECT_ID` |

If they have no preference and `docker version` shows a running server, suggest Docker. Tell them that containers share the computer's kernel and that a cloud provider is more separate. Cloud providers bill the user's own account.

## Step 3A: Run setup

Setup configures Antigravity, Claude Code, Codex, Cursor, Factory, Gemini CLI, OpenCode and VS Code. If the user is in Cline, Windsurf or another MCP client, skip to [Other MCP clients](#other-mcp-clients) instead, then go to Step 4.

**Docker, Podman or Apple container.** No key is needed, so you can run this yourself after the user agrees. It changes their editor settings:

```sh
npx -y airgap-mcp setup --provider docker --yes
```

If they chose Podman or Apple container, replace `docker` with `podman` or `apple`.

**A cloud provider or their own server.** Give the user this command and ask them to run it in their own terminal, not through you:

```sh
npx -y airgap-mcp setup --provider e2b
```

Replace `e2b` with the name they chose. Setup shows where to create the key, hides it as they paste it, checks that it works and saves it in their editor settings. Wait until they say it finished.

If the key is already set in the environment or was saved by an earlier setup, you can add `--yes` and run the command yourself. Keep `--provider` in the command: then setup stops and changes nothing if something is missing.

Setup finds the installed editors. To choose one, add its flag: `--antigravity`, `--claude`, `--codex`, `--cursor`, `--factory`, `--gemini`, `--opencode` or `--vscode`.

**VS Code only:** setup does not save keys for VS Code, because it has only project settings there. The user must set the key in the environment that starts VS Code.

Now go to Step 4.

## Step 3B: Run setup on version 0.4.0

Setup configures Antigravity, Claude Code, Codex, Cursor, Factory, Gemini CLI, OpenCode and VS Code. If the user is in Cline, Windsurf or another MCP client, skip to [Other MCP clients](#other-mcp-clients) instead, then go to Step 4.

For Docker, run this after the user agrees:

```sh
npx -y airgap-mcp setup --local --yes
```

For any other provider except InstaBox, ask the user to put their own values into these lines and run them in their own terminal.

macOS or Linux:

```sh
export AIRGAP_SANDBOX_BACKEND="e2b"
export E2B_API_KEY="their-key"
npx -y airgap-mcp setup
```

Windows PowerShell:

```powershell
$env:AIRGAP_SANDBOX_BACKEND = "e2b"
$env:E2B_API_KEY = "their-key"
npx -y airgap-mcp setup
```

Use the provider name and key name from the table in Step 2. For `podman` and `apple`, leave out the key line. For `ssh`, set `AIRGAP_SSH_HOST` to `user@host` instead of a key. Version 0.4.0 does not check the key and uses GMI AgentBox if `AIRGAP_SANDBOX_BACKEND` is missing. It also needs `GMI_MAAS_API_KEY` to verify pull requests.

## Step 4: Restart and test

1. Ask the user to restart their editor or agent. New MCP tools usually do not appear until they do. Tell them to come back and say "continue the airgap setup".
2. Call `airgap_config_check`. You want `sandbox_ready: true`. If it is `false`, do what `next_step` says when that field is present. Otherwise run `npx -y airgap-mcp doctor --offline`.
3. Call `airgap_sandbox_run` with `{"command": "echo hello"}`. On a cloud provider this starts a short run on the user's account.
4. Show the user the output, the exit code and the provider that ran it.

On version 0.4.0, `doctor` reads only the terminal's environment, not the settings setup saved. If the two disagree, trust `airgap_config_check`.

Then tell them they can say things like "use airgap to run the tests" or "use airgap to verify this pull request".

## If something goes wrong

| What you see | What to do |
| --- | --- |
| `... needs ..._API_KEY. No files were changed.` | The key is missing. Give the user the command from the error message to run in their own terminal. |
| `could not connect to ...` | The key was refused or the service is not running. Follow the hint in the message. |
| `AIRGAP_SANDBOX_BACKEND must be ...` and the chosen name is not in the list | This version does not include that provider. Choose another one or update airgap. |
| `docker version` fails | Ask the user to start Docker, then run setup again. |
| The airgap tools do not appear | Ask the user to restart their editor fully and approve the airgap server if it asks. Then run `npx -y airgap-mcp doctor --offline`. |
| `no sandbox backend is selected` | No provider was saved for this editor. Repeat Step 3. |

`doctor --offline` skips the update check and the AgentBox test that can cost money. It still contacts the provider to check the key.

## Other MCP clients

Setup does not configure Cline, Windsurf and some other clients. Add this to the client's MCP settings file in the user's home folder, then go to Step 4:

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

For another provider, change `docker` to its name. Ask the user to open the file and add the key themselves, under the name from the table in Step 2.

## Without Node.js

Show the user the command and get their agreement before you run it, because it downloads and runs a script. Then use `airgap` wherever this page says `npx -y airgap-mcp`.

macOS or Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/dhruvil-codes/airgap/main/scripts/install.sh | bash
```

Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/dhruvil-codes/airgap/main/scripts/install.ps1 | iex
```

## More

- What each tool accepts and returns: https://github.com/dhruvil-codes/airgap/blob/main/docs/reference.md
- Every file setup changes: https://github.com/dhruvil-codes/airgap/blob/main/docs/setup.md
- Overview for agents: https://www.useairgap.dev/llms.txt
