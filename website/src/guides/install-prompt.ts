// The agent install runbook, kept as plain text so the guide page, its Markdown twin and the copy
// button all carry the same prompt. No line may start with "#": the copy button drops such lines.
export const AGENT_INSTALL_PROMPT = `Task: install the airgap MCP server on this machine and confirm it works

You are setting up airgap (https://github.com/dhruvil-codes/airgap). airgap is an open-source MCP server that runs installs, builds and tests in disposable Linux microVMs on GMI Cloud instead of on this computer. Work through the steps in order. Stop and ask me whenever a step says so.

Rules
- Never print, echo or log an API key. Never ask me to paste a key into this chat.
- Never write a key into a file inside this repository or any file tracked by git.
- Do not run this project's own install, build or test commands while doing this. Installing airgap is the only download.
- If a step fails, show me the error and stop. Do not work around a failed check.

Step 1: Work out the environment
- Which MCP client you are: Claude Code, Cursor, VS Code, Factory Droid, Windsurf, Cline, or another stdio MCP client.
- The operating system, and whether Node.js 18 or newer is available (run: node --version).
Tell me what you found in one line.

Step 2: Install airgap
- With Node.js 18+: nothing to install. "npx -y airgap-mcp" downloads the release binary for this platform, checks its SHA-256 checksum and caches it. Run "npx -y airgap-mcp --version" and confirm it prints "airgap 0.4.0" or newer.
- Without Node.js: use the standalone installer, which also verifies the checksum. macOS or Linux: curl -fsSL https://raw.githubusercontent.com/dhruvil-codes/airgap/main/scripts/install.sh | bash. Windows PowerShell: irm https://raw.githubusercontent.com/dhruvil-codes/airgap/main/scripts/install.ps1 | iex. These pipe a remote script into a shell, so show me the command and wait for my OK first. Then run "airgap --version".
In the steps below, "airgap" means "npx -y airgap-mcp" if you used Node.js.

Step 3: Register airgap with this client
- Claude Code, Cursor, VS Code or Factory Droid: from the repository root, run "airgap setup --yes" with one flag: --claude, --cursor, --vscode or --droid.
  Claude Code writes .mcp.json, ~/.claude.json and CLAUDE.md, and allows mcp__airgap__* in ~/.claude/settings.json without changing the default permission mode.
  Cursor writes .cursor/mcp.json, ~/.cursor/mcp.json and .cursorrules.
  VS Code writes .vscode/mcp.json, .mcp.json and .github/copilot-instructions.md.
  Factory Droid writes .factory/mcp.json, ~/.factory/mcp.json and AGENTS.md.
- Claude Code can use the plugin instead: "claude plugin marketplace add dhruvil-codes/airgap", then "claude plugin install airgap@useairgap". The plugin asks me for the keys itself. Do not also run setup for Claude Code, or there will be two airgap entries.
- Any other stdio client (Windsurf, Cline and others): add this entry under "mcpServers" in the client's user-level MCP settings file, not a file in this repository: {"airgap": {"command": "npx", "args": ["-y", "airgap-mcp"]}}
Then list every file you changed. The routing blocks in CLAUDE.md, AGENTS.md and .cursorrules hold no keys; ask me whether I want them committed.

Step 4: GMI Cloud keys (ask me)
Ask whether I want sandboxes now. They need two keys from my GMI Cloud account:
- GMI_AGENTBOX_API_KEY (compute): airgap_sandbox_run, airgap_verify_patch, airgap_verify_pr, airgap_audit_repo.
- GMI_MAAS_API_KEY (inference): airgap_verify_pr, airgap_scan_injection, airgap_audit_repo.
Without keys, airgap_audit_diff, airgap_redact_secrets, airgap_audit_supply, airgap_configure and airgap_config_check still work, so it is fine to stop here.
If I want sandboxes, give me the one command to run in my own terminal, filled in for this OS and client. It stores the keys only in user-level client configs:
- macOS or Linux: GMI_AGENTBOX_API_KEY=... GMI_MAAS_API_KEY=... airgap setup --yes --<client>
- Windows PowerShell: $env:GMI_AGENTBOX_API_KEY="..."; $env:GMI_MAAS_API_KEY="..."; airgap setup --yes --<client>
- Clients without setup support: I add an "env" object with both keys to the user-level airgap entry myself.

Step 5: Check it
- Run "airgap doctor --offline". This skips the update check and billable AgentBox execution probe. Provider checks may still use the network. Report every line that is not a pass.
- Ask me to reload the client. Then confirm these 12 tools are listed: airgap_verify_pr, airgap_verify_patch, airgap_sandbox_run, airgap_sandbox_read, airgap_sandbox_close, airgap_scan_injection, airgap_audit_supply, airgap_audit_diff, airgap_redact_secrets, airgap_audit_repo, airgap_configure, airgap_config_check.
- Free smoke test: call airgap_redact_secrets with raw_text "TOKEN=sk-test-1234567890abcdef". The result must contain [REDACTED] and must not contain the token.
- Only if keys are set, and only after my OK, because it bills a few seconds of GMI compute: call airgap_sandbox_run with command "uname -a" and report the exit code.

Step 6: Report
In five lines or fewer: install method and version, client and files changed, which tools work (local only or full), the doctor result, and anything left for me to do (keys, reload, committing routing rules).

From then on, when I ask you to run, build, test or verify code from a repository or pull request I did not write, use the airgap tools instead of this machine's terminal.`;
