<div align="center">

<img src="docs/assets/logo-400.png" alt="airgap logo" width="80" height="80">

# airgap

**A safe place for your coding agent to run code.**

[![MCP Registry](https://img.shields.io/badge/MCP%20Registry-listed-ff5714?logo=modelcontextprotocol&logoColor=white)](https://registry.modelcontextprotocol.io/v0/servers?search=dev.useairgap/airgap)
[![npm](https://img.shields.io/npm/v/airgap-mcp?logo=npm&color=cb3837)](https://www.npmjs.com/package/airgap-mcp)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/dhruvil-codes/airgap)
[![CI](https://img.shields.io/github/actions/workflow/status/dhruvil-codes/airgap/ci.yml?branch=main&label=CI)](https://github.com/dhruvil-codes/airgap/actions/workflows/ci.yml)
[![Rust 1.89+](https://img.shields.io/badge/Rust-1.89%2B-orange?logo=rust)](https://www.rust-lang.org/tools/install)
[![MCP](https://img.shields.io/badge/MCP-2024--11--05%20%2F%202025--11--25-purple)](https://modelcontextprotocol.io/)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)](#quickstart)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![M8ven Verified](https://m8ven.ai/badge/mcp/dhruvil-codes-airgap-18iqsu?v=16768bd47f5aa81878ca6f0ee5389a3e&variant=verified)](https://m8ven.ai/mcp/dhruvil-codes-airgap-18iqsu?s=readme)
[![dhruvil-codes/airgap MCP server](https://glama.ai/mcp/servers/dhruvil-codes/airgap/badges/score.svg)](https://glama.ai/mcp/servers/dhruvil-codes/airgap)
[![airgap MCP on mcprush](https://mcprush.com/badge/dhruvil-codes-airgap-mcp/score.svg)](https://mcprush.com/to/dhruvil-codes-airgap-mcp?ref=badge)
[![Greptile: The War on Bugs](https://www.greptile.com/badge.svg)](https://www.greptile.com/?utm_source=oss_badge&utm_medium=readme&utm_campaign=greptile_for_open_source)

[Quickstart](#quickstart) · [Providers](#supported-providers) · [Free options](#what-you-can-use-for-free) · [Editors](#supported-editors) · [Tools](#tools) · [Security](#security) · [FAQ](#faq) · [Docs](https://www.useairgap.dev/docs)

</div>

## What is airgap?

airgap runs your coding agent's commands in a disposable sandbox instead of on your computer. Use it when your agent needs to install a package, build a project or test someone else's pull request.

1. **You ask.** Tell your agent something like "use airgap to run the tests".
2. **airgap runs it somewhere else.** It copies the files you choose into a fresh container or cloud VM and runs the command there.
3. **You get the result.** airgap returns the exit code, logs and test results, then deletes the sandbox unless you ask to keep it open.

airgap is an MCP server, which is a standard way to give an AI agent new tools. It works with [seven editors and agents](#supported-editors) out of the box, and with any other MCP client. You can also use it from the command line.

**You choose where the code runs.** Use Docker, Podman or Apple containers on your computer, one of seven cloud providers, or your own server.

![Three examples. In Claude Code, a pull request passes all 342 tests. In Codex, airgap blocks a pull request that adds a suspicious install script. In Cursor, one of 118 tests fails and the agent suggests a fix.](docs/assets/demo-verify-pr.gif)

<sub>Three ways a pull request check can go. The pull requests are made up, and the waiting is sped up.</sub>

## Why use it?

- **Keep unknown code away from your files.** An install script that runs on your computer can read your files and keys. In a sandbox, it gets the files you sent.
- **Test from a clean start.** Each new sandbox starts without your local packages and settings, so they can't hide a broken build.
- **See what really happened.** You get the command's own exit code and output, so you don't have to rely on your agent's summary.
- **Catch problems before anything runs.** airgap can check a package file for suspicious install scripts, a pull request for prompt injection and a diff for risky lines.
- **Keep secrets out of the chat.** airgap replaces the keys and tokens it recognizes in command output before your agent reads it.

## Quickstart

You need **Node.js 18 or newer** on macOS, Linux or Windows.

### 1. Try it

```sh
npx -y airgap-mcp selftest
```

This checks airgap's scanners on your computer using built-in samples. Look for `4/4 detections fired`. You don't need an account, API key or Docker.

Prefer a menu? Run `npx -y airgap-mcp` with nothing after it. Use the arrow keys to choose a command and press Enter to run it.

![The airgap terminal menu. The user moves through the commands, picks selftest, and all four built-in checks pass.](docs/assets/demo-terminal-menu.gif)

### 2. Connect your agent

**Let your agent do it.** Paste this into Claude Code, Cursor, Codex or any agent that can open links and run commands:

```text
Set up airgap for me. airgap is an MCP server that runs code in a separate sandbox instead of directly on my computer. Read https://www.useairgap.dev/agent-setup.md and follow it step by step. Ask me where my code should run before you choose a provider. Never ask me to paste an API key into this chat. When you finish, show me the result of the test run.
```

**Or do it yourself.** Start Docker, then run this in your project folder:

```sh
npx -y airgap-mcp setup --local
```

Setup finds your editors and asks before it changes their settings. It also adds [hooks](#guard-your-agents-own-terminal) that stop your agent from running installs, builds and tests directly on your computer. Add `--no-hook` if you don't want them.

Docker is the quickest way to start because it is free and needs no account. To use a cloud provider or your own server, [pick one here](#choose-or-switch-a-provider).

### 3. Run your first command

Reload your editor and ask your agent:

> Use airgap to run `echo hello` in a fresh sandbox. Show me the output and exit code.

You should see `hello` and exit code `0`. If your agent can't find airgap, run `npx -y airgap-mcp doctor --offline`.

See the [setup guide](docs/setup.md) for single-editor setup, or download a [standalone binary](https://github.com/dhruvil-codes/airgap/releases/latest) if you don't use Node.js.

## What you can ask

Say it in your own words. These are examples:

| Ask your agent | Runs code? |
| --- | --- |
| "Use airgap to run the tests with my changes in a fresh sandbox" | Yes |
| "Use airgap to verify this pull request: `<link>`" | Yes |
| "Use airgap to install this package and tell me what it does" | Yes |
| "Use airgap to install the packages, then turn off the internet and run the tests" | Yes |
| "Use airgap to check this diff for risky changes" | No |
| "Use airgap to check package.json for suspicious install scripts" | No |
| "Use airgap to check this GitHub issue for prompt injection" | No |
| "Use airgap to remove secrets from this log" | No |

### What happens when you verify a pull request

1. airgap checks the pull request's title and description for prompt injection.
2. It checks changed package files, lockfiles, Makefiles and GitHub workflows for suspicious changes. It also looks up pinned package versions in the [OSV](https://osv.dev) vulnerability database.
3. It scans the added lines for risky code. By default, a high-risk finding stops the check here, before any code runs.
4. It opens a fresh sandbox, clones the exact commit and builds it if needed.
5. It runs the tests and returns the counts, the output and a receipt of what ran.

You can also [verify every pull request in GitHub Actions](#use-it-in-github-actions).

## Supported providers

airgap doesn't sell compute or add a fee. You use your own account with the provider you choose. The short name under each provider is what you put in `AIRGAP_SANDBOX_BACKEND`.

### In the cloud

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Provider | What it can do |
| :---: | --- | --- |
| <img src="docs/assets/logos/blaxel.png" alt="Blaxel logo" width="36" height="36"> | [**Blaxel**](https://blaxel.ai)<br>`blaxel` | Runs a Blaxel image in a cloud microVM. Can block internet access or allow only the domains you list. |
| <img src="docs/assets/logos/daytona.png" alt="Daytona logo" width="36" height="36"> | [**Daytona**](https://www.daytona.io)<br>`daytona` | Runs a Daytona snapshot in a cloud sandbox. Can block internet access, limit it, or cut it off after setup. |
| <img src="docs/assets/logos/e2b.png" alt="E2B logo" width="36" height="36"> | [**E2B**](https://e2b.dev)<br>`e2b` | Runs an E2B template in a Firecracker microVM. Can block internet access, limit it, or cut it off after setup. |
| <img src="docs/assets/logos/agentbox.png" alt="GMI AgentBox logo" width="36" height="36"> | [**GMI AgentBox**](https://www.gmicloud.ai)<br>`agentbox` | Runs any container image in a cloud microVM, in three machine sizes. No network controls. |
| <img src="docs/assets/logos/instabox.png" alt="InstaBox logo" width="36" height="36"> | [**InstaBox**](https://instabox.sh)<br>`instabox` | Runs a template or saved snapshot in a Firecracker microVM. Can block internet access, limit it, or cut it off after setup. Not in 0.4.0. |
| <img src="docs/assets/logos/runloop.png" alt="Runloop logo" width="36" height="36"> | [**Runloop**](https://runloop.ai)<br>`runloop` | Runs a blueprint in a cloud devbox. Can block or limit internet access. |
| <img src="docs/assets/logos/vercel.png" alt="Vercel Sandbox logo" width="36" height="36"> | [**Vercel Sandbox**](https://vercel.com/docs/sandbox)<br>`vercel` | Runs a Vercel image in a cloud microVM. Can block internet access, limit it, or cut it off after setup. |

### On your computer or server

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Provider | What it can do |
| :---: | --- | --- |
| <img src="docs/assets/logos/apple.png" alt="Apple container logo" width="36" height="36"> | [**Apple container**](https://github.com/apple/container)<br>`apple` | macOS only. Each container gets its own lightweight VM and kernel. No network controls. |
| <img src="docs/assets/logos/docker.png" alt="Docker logo" width="36" height="36"> | [**Docker**](https://docs.docker.com/get-started/get-docker/)<br>`docker` | Runs any image in a local container with no access to your folders. Can block internet access, or cut it off after setup. Shares your computer's kernel. |
| <img src="docs/assets/logos/podman.png" alt="Podman logo" width="36" height="36"> | [**Podman**](https://podman.io)<br>`podman` | Same as Docker, using Podman. Shares your computer's kernel. |
| <img src="docs/assets/logos/ssh.png" alt="Server icon" width="36" height="36"> | **Your own server**<br>`ssh` | Runs Docker on a Linux server you control, over SSH. Also has a direct mode with **no isolation**. |

### Compare them

Every provider can run commands, verify patches and pull requests, and [keep a sandbox open](#keep-a-sandbox-open) for up to an hour. This is where they differ:

| Provider | Isolation | Block internet | Allow only some sites | Cut off internet after setup | Pick any container image |
| --- | --- | :---: | :---: | :---: | :---: |
| Apple container | One small VM per container | No | No | No | Yes |
| Blaxel | Cloud microVM | Yes | Domains only | No | No |
| Daytona | Cloud sandbox | Yes | Yes | Yes | No |
| Docker | Local container | Yes | No | Yes | Yes |
| E2B | Firecracker microVM | Yes | Yes | Yes | No |
| GMI AgentBox | Cloud microVM | No | No | No | Yes |
| InstaBox | Firecracker microVM | Yes | Yes | Yes | No |
| Podman | Local container | Yes | No | Yes | Yes |
| Runloop | Cloud devbox | Yes | Yes | No | No |
| Your own server, Docker mode | Container on that server | Yes | No | Yes | Yes |
| Your own server, direct mode | None | No | No | No | No |
| Vercel Sandbox | Cloud microVM | Yes | Yes | Yes | No |

"No" in the last column means the provider starts from its own template, snapshot or image. You can build one with the tools you need and tell airgap to use it. If a provider can't apply the network rule you ask for, airgap refuses to run instead of ignoring it.

[Full backend reference](docs/reference.md#sandbox-backends) · [Containers or VMs?](docs/docker-vs-kata-vs-firecracker.md)

## What you can use for free

airgap is free and open source. It has no paid plan, no account and no per-seat fee.

### Free with no account or API key

| What | How to use it |
| --- | --- |
| Run code in a local sandbox | Docker, Podman or Apple container |
| Scan your project's agent rules, package files and secrets | `npx -y airgap-mcp scan .` |
| Test the scanners on built-in samples | `npx -y airgap-mcp selftest` |
| Check a package file for suspicious install scripts | Ask your agent (`airgap_audit_supply`) |
| Check a diff for risky code | Ask your agent (`airgap_audit_diff`) |
| Check text for prompt injection with built-in rules | Ask your agent (`airgap_scan_injection`) |
| Remove secrets from text | Ask your agent (`airgap_redact_secrets`) |
| Block risky commands in your agent's own terminal | Installed by `setup` for [four agents](#supported-editors) |

Docker Desktop is free for personal use and small companies. Larger companies need a [paid plan](https://www.docker.com/pricing/).

### Free cloud plans and credits

These come from the providers and can change. They were checked in December 2026, so open the pricing page before you rely on one.

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Provider | What's free | Card needed? |
| :---: | --- | --- | --- |
| <img src="docs/assets/logos/blaxel.png" alt="Blaxel logo" width="28" height="28"> | [Blaxel](https://blaxel.ai/pricing) | Up to $200 in credits and 10 sandboxes at once | Check when you sign up |
| <img src="docs/assets/logos/daytona.png" alt="Daytona logo" width="28" height="28"> | [Daytona](https://www.daytona.io/pricing) | $200 in compute credits and the first 5 GiB of storage | No |
| <img src="docs/assets/logos/e2b.png" alt="E2B logo" width="28" height="28"> | [E2B](https://e2b.dev/pricing) | $100 in one-time credits, with 10 sandboxes at once for up to 1 hour each | No, but some accounts are asked for a $5 verification payment |
| <img src="docs/assets/logos/instabox.png" alt="InstaBox logo" width="28" height="28"> | [InstaBox](https://instabox.sh/pricing) | One 4 vCPU, 8 GiB machine and 100 GiB of outbound data a month | Yes, but the free plan doesn't charge it |
| <img src="docs/assets/logos/runloop.png" alt="Runloop logo" width="28" height="28"> | [Runloop](https://runloop.ai/pricing) | $50 in trial credits | No |
| <img src="docs/assets/logos/vercel.png" alt="Vercel logo" width="28" height="28"> | [Vercel Sandbox](https://vercel.com/docs/sandbox/pricing) | On the Hobby plan each month: 5 hours of active CPU, 420 GB-hours of memory and 5,000 sandboxes. It pauses at the limit instead of charging you. | Check when you sign up |

GMI AgentBox isn't in this table because no free plan could be confirmed. Expect to add a balance first.

To put a limit on paid runs, set `AIRGAP_MONTHLY_BUDGET_USD`. airgap refuses new cloud runs once its own estimate for the month reaches that number. [More on costs](docs/free-tier-and-cost.md)

## Choose or switch a provider

Run this in your own terminal:

```sh
npx -y airgap-mcp setup
```

Setup lists the providers and asks which one you want. If it needs an API key, it shows you where to create one, hides it as you paste it and checks that it works. Then it saves your choice in your editor's settings. Restart your editor when it finishes.

To skip the list, name the provider:

| Provider | Command | What you need first |
| --- | --- | --- |
| Apple container | `npx -y airgap-mcp setup --provider apple` | A Mac with Apple's `container` tool. Run `container system start`. |
| Blaxel | `npx -y airgap-mcp setup --provider blaxel` | A key from the [Blaxel console](https://app.blaxel.ai) |
| Daytona | `npx -y airgap-mcp setup --provider daytona` | A key from the [Daytona dashboard](https://app.daytona.io/dashboard/keys) |
| Docker | `npx -y airgap-mcp setup --provider docker` | Docker running |
| E2B | `npx -y airgap-mcp setup --provider e2b` | A key from the [E2B dashboard](https://e2b.dev/dashboard?tab=keys) |
| GMI AgentBox | `npx -y airgap-mcp setup --provider agentbox` | A compute key from the [GMI console](https://console.gmicloud.ai). A key made only for model calls may not work. |
| InstaBox | `npx -y airgap-mcp setup --provider instabox` | A key from [instabox.sh](https://instabox.sh) with the `machines:write` and `machines:delete` scopes. Signing in to the InstaBox CLI isn't enough. |
| Podman | `npx -y airgap-mcp setup --provider podman` | Podman running. On macOS and Windows, run `podman machine start`. |
| Runloop | `npx -y airgap-mcp setup --provider runloop` | A key from the [Runloop platform](https://platform.runloop.ai) |
| Vercel Sandbox | `npx -y airgap-mcp setup --provider vercel` | A token from your [Vercel account settings](https://vercel.com/account/tokens), and your team and project IDs |
| Your own server | `npx -y airgap-mcp setup --provider ssh` | Docker on the server and SSH login with a key. Use a server that holds nothing else you care about. |

To switch, run the command for the new provider. You can go back later without entering your key again.

> [!IMPORTANT]
> Version 0.4.0, the current npm release, doesn't have the provider list, `--provider` or InstaBox. They come with the next release. Until then, set the provider and key first:
>
> ```sh
> export AIRGAP_SANDBOX_BACKEND="e2b"
> export E2B_API_KEY="your-key"
> npx -y airgap-mcp setup
> ```
>
> In Windows PowerShell:
>
> ```powershell
> $env:AIRGAP_SANDBOX_BACKEND = "e2b"
> $env:E2B_API_KEY = "your-key"
> npx -y airgap-mcp setup
> ```
>
> Use the short name from [Supported providers](#supported-providers) and the key name from the [backend reference](docs/reference.md#sandbox-backends). Version 0.4.0 uses GMI AgentBox if you don't set `AIRGAP_SANDBOX_BACKEND`, and it needs `GMI_MAAS_API_KEY` to verify pull requests.

### Use it in scripts

Add `--yes` and `--provider`, and setup asks nothing. It reads the key from the environment or from an earlier setup. If something is missing or the key doesn't work, it stops and changes no files.

```sh
E2B_API_KEY="your-key" npx -y airgap-mcp setup --provider e2b --yes
```

### Check your setup

Setup saves cloud keys in your editor's settings in your home folder, never in project files. VS Code only has project settings, so there you need to set the key in the environment that starts VS Code.

To see which provider airgap will use, run:

```sh
npx -y airgap-mcp doctor --offline
```

If you don't choose a provider, airgap uses the one provider whose key it finds. If it finds no key, or keys for more than one provider, it runs nothing and asks you to choose.

## Supported editors

`npx -y airgap-mcp setup` finds the ones you have. To set up just one, use its command:

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Editor or agent | Command | Terminal hooks |
| :---: | --- | --- | :---: |
| <img src="docs/assets/logos/antigravity.png" alt="Antigravity logo" width="32" height="32"> | **Antigravity** | `npx -y airgap-mcp setup --antigravity` | No |
| <img src="docs/assets/logos/claude-code.png" alt="Claude Code logo" width="32" height="32"> | **Claude Code** | `npx -y airgap-mcp setup --claude` | Yes |
| <img src="docs/assets/logos/codex.png" alt="Codex CLI logo" width="32" height="32"> | **Codex CLI** | `npx -y airgap-mcp setup --codex` | Yes |
| <img src="docs/assets/logos/cursor.png" alt="Cursor logo" width="32" height="32"> | **Cursor** | `npx -y airgap-mcp setup --cursor` | Yes |
| <img src="docs/assets/logos/factory.png" alt="Factory Droid logo" width="32" height="32"> | **Factory Droid** | `npx -y airgap-mcp setup --factory` | Yes |
| <img src="docs/assets/logos/opencode.png" alt="OpenCode logo" width="32" height="32"> | **OpenCode** | `npx -y airgap-mcp setup --opencode` | No |
| <img src="docs/assets/logos/vscode.png" alt="VS Code logo" width="32" height="32"> | **VS Code** | `npx -y airgap-mcp setup --vscode` | No |

Add `--provider <name>` to any of these to choose the provider at the same time. Any other client that can start an MCP server works with this config:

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

See the [setup guide](docs/setup.md) for every file setup changes. To share one server with a team over HTTP, see the [hosting guide](docs/hosting.md).

## Languages and test runners

airgap can run any Linux command. On providers that let you pick an image, it chooses one from your files:

| Your project has | Image airgap uses |
| --- | --- |
| `Cargo.toml` | Rust 1 |
| `package.json` | Node.js 20 |
| Anything else | Python 3.12 |

For Go, Java, Ruby or another version, tell your agent which image to use, such as `golang:1.24`. On the other providers, the tools come from the template or snapshot you choose.

airgap reads the pass and fail counts from Rust, pytest, Python unittest, Jest, Vitest, AVA and Node's built-in test runner. With any other test runner, you still get the output and exit code.

## Tools

Your agent picks the right one, so you don't need to remember these names.

| Tool | What it does | Uses a sandbox? |
| --- | --- | :---: |
| `airgap_sandbox_run` | Runs a command and returns its output and exit code | Yes |
| `airgap_sandbox_read` | Reads a file, lists a folder or shows the Git diff in a sandbox you kept open | Yes |
| `airgap_sandbox_close` | Deletes a sandbox you kept open | Yes |
| `airgap_verify_pr` | Checks a GitHub pull request, then builds and tests it | Yes |
| `airgap_verify_patch` | Applies a diff to a clean copy of your code and runs the tests | Yes |
| `airgap_audit_repo` | Reviews source code for security problems with an AI model. Needs `GMI_MAAS_API_KEY`. | Yes |
| `airgap_audit_diff` | Scans the added lines in a diff for risky code | No |
| `airgap_audit_supply` | Checks package files, lockfiles, Makefiles and GitHub workflows for install scripts, unusual sources and lookalike package names | No |
| `airgap_scan_injection` | Checks text for prompt injection | No |
| `airgap_redact_secrets` | Removes the keys, tokens and passwords it recognizes from text | No |
| `airgap_configure` | Changes the default model or timeout | No |
| `airgap_config_check` | Shows the selected provider and which keys are set, without showing the keys | No |

Set `GMI_MAAS_API_KEY` if you want the prompt injection checks to use an AI model as well as the built-in rules. [Every input and output](docs/reference.md#tools)

## Useful features

### Control internet access

A sandbox can reach the internet unless you say otherwise. On [providers that support it](#compare-them), ask your agent to:

- block the internet completely
- allow only certain sites, such as npm or GitHub
- allow it while packages install, then turn it off before the tests run

### Keep a sandbox open

airgap normally deletes the sandbox after one command. Ask your agent to keep it open when you want to run several commands without installing everything again. It closes after 1 to 30 idle minutes, depending on what you ask for, and after one hour at most.

### Guard your agent's own terminal

Your agent still has its normal terminal after you install airgap. For Claude Code, Codex CLI, Cursor and Factory Droid, setup adds hooks that:

- stop installs, builds and tests from running directly on your computer
- stop reads of `.env` files, SSH keys and cloud credentials

Hooks catch common commands, not every possible one. To turn them off for a session, set `AIRGAP_HOOK_ALLOW=1` before you start your agent.

### Catch leaks with a fake secret

Setup creates a fake secret on your computer that nothing should ever read. If it shows up in an upload or in a sandbox's output, airgap stops the run and tells you. Skip this with `--no-honeypot`. [How it works](docs/security-model.md)

### Keep a record of what ran

Pull request and patch checks return a receipt with SHA-256 hashes of what went in and what came out. Set `AIRGAP_RECEIPT_KEY` to sign receipts. airgap also keeps a log of your runs on your computer, and `airgap usage` turns it into a monthly cost estimate. [Receipts and logs](docs/reference.md#audit-log-usage-and-budget)

### Set rules for a team

Commit an `.airgap.toml` file to limit which providers can be used, set the default network rule, cap run time or set a monthly budget. [Policy options](docs/reference.md#policy-files)

## Command line

Put `npx -y airgap-mcp` in front of each command. If you installed the [standalone binary](https://github.com/dhruvil-codes/airgap/releases/latest), use `airgap` instead. Run it with no command to open the [terminal menu](#1-try-it).

| Command | What it does |
| --- | --- |
| `selftest` | Tests the scanners on built-in samples |
| `scan .` | Checks a project for unsafe agent rules, risky packages and exposed secrets |
| `setup` | Connects a provider and your editors. Add `--provider <name>` to skip the list. |
| `doctor` | Checks your provider, keys and editors. Add `--offline` to skip the test that can cost money. |
| `exec` | Runs a command in a sandbox |
| `verify-pr` | Verifies a GitHub pull request |
| `replay` | Repeats an earlier run in a fresh sandbox |
| `usage` | Shows this month's runs and estimated cost |
| `honeypot` | Shows or replaces the fake secret |
| `scrub-transcripts` | Removes secrets from saved Claude Code and Factory Droid chats |
| `verify-receipt` | Checks that a receipt wasn't changed |
| `audit-log` | Checks or exports the local log |
| `serve` | Offers the tools over HTTP |

For example, this runs a Node.js project's tests in the sandbox you chose:

```sh
npx -y airgap-mcp exec --dir . -- "npm ci && npm test"
```

To see which files would be sent, without sending them:

```sh
npx -y airgap-mcp exec --dry-run --dir .
```

airgap leaves out `.env` files, private keys, `node_modules` and anything in `.gitignore`.

## Use it in GitHub Actions

This checks every pull request and posts the result as a comment. With no provider key, the code runs in Docker on the GitHub Actions machine.

```yaml
# .github/workflows/airgap.yml
name: airgap
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: dhruvil-codes/airgap@v0.4.0
        with:
          maas-api-key: ${{ secrets.GMI_MAAS_API_KEY }}
```

Version 0.4.0 of the action needs the `maas-api-key` secret. It becomes optional in the next release. [All action options](docs/github-action.md)

## Security

A sandbox lowers the risk. It doesn't remove it. Five things to know:

- **Internet access is on by default.** Many providers let you [turn it off or limit it](#compare-them).
- **Cloud providers receive the files you send.** airgap redacts secrets it detects in output, but it doesn't clean your uploads. If cleanup fails, a sandbox can stay with your provider until it expires, so check their dashboard.
- **Your agent can still use its own terminal.** Setup tells it when to use airgap. [Hooks](#guard-your-agents-own-terminal) block common commands, but not all of them.
- **Docker and Podman share your computer's kernel.** For code you strongly distrust, use a provider that gives each run its own VM.
- **Passing tests don't prove code is safe.** Review the change before you merge it.

Read the [threat model](docs/security-model.md) and [known limitations](docs/validation.md). To report a vulnerability, follow the [security policy](SECURITY.md).

## FAQ

### Is airgap free?

Yes. airgap is open source and never charges you. Docker, Podman and Apple container are free to use with it. Cloud providers bill you directly, and several have [free plans or credits](#what-you-can-use-for-free).

### Do I need an API key or a GMI account?

Not to run code with Docker, Podman or Apple container, and not for the built-in scanners. A cloud provider needs its own key.

You need a GMI key for only two things: using GMI AgentBox, and the AI code review (`airgap_audit_repo`). Version 0.4.0 also needs one to verify pull requests. The next release removes that.

### Which provider should I pick?

| You want | Pick |
| --- | --- |
| The quickest free start | Docker |
| Code kept off your computer | Any [cloud provider](#in-the-cloud) |
| Control over internet access | A provider that [supports it](#compare-them) |
| Your own hardware | [Your own server](#your-own-server-ssh) |

### Can sandboxed code read my files?

It gets a copy of the files you send, not your home folder or your keys. The exception is SSH direct mode, which has no isolation. Your agent's normal terminal is separate from the sandbox, so it can still read your files.

### Does my code leave my computer?

| What you use | What gets sent |
| --- | --- |
| Docker, Podman or Apple container | Nothing, unless the code you run sends it |
| A cloud provider or your own server | The files you choose |
| Pull request checks | Package names and versions go to OSV. You can turn this off. |
| Prompt injection checks with `GMI_MAAS_API_KEY` set | The text being checked goes to GMI |
| AI code review (`airgap_audit_repo`) | Your source code goes to GMI, even if you use Docker |

### Does it work on Windows?

Yes. airgap runs on Windows, macOS and Linux, on x64 and ARM64. The sandbox itself runs Linux.

### Why does it say "no sandbox backend is selected"?

airgap found no provider key, or found more than one, so it didn't guess. [Choose a provider](#choose-or-switch-a-provider), then restart your editor.

### Why isn't my agent using airgap?

Restart your editor, then start your request with "Use airgap to". If that doesn't work, check your setup:

```sh
npx -y airgap-mcp doctor --offline
```

### How do I remove it?

Delete the `airgap` entry from your editor's MCP settings, then delete the airgap hooks from its hook settings. The [setup guide](docs/setup.md#files-and-schemas) lists each file.

## Get help

- Ask a question in [Discussions](https://github.com/dhruvil-codes/airgap/discussions)
- Report a bug in [Issues](https://github.com/dhruvil-codes/airgap/issues)
- Want to contribute? Start with the [contributing guide](CONTRIBUTING.md)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), your choice. Built by [Dhruvil Mistry](https://github.com/dhruvil-codes). airgap is an independent project. It isn't affiliated with the providers and editors listed here, and their names and logos belong to their owners.

## Star history

If airgap is useful to you, a star helps other people find it.

<img alt="GitHub star history chart for airgap" src="https://api.star-history.com/svg?repos=dhruvil-codes/airgap&type=Date" width="100%">

[See the live chart](https://www.star-history.com/#dhruvil-codes/airgap&Date)
