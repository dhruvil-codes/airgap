<div align="center">

<img src="docs/assets/logo-400.png" alt="airgap logo" width="80" height="80">

# airgap

**A safe place for your coding agent to run code.**

[![npm version](https://img.shields.io/npm/v/airgap-mcp?label=npm&color=f26b3a)](https://www.npmjs.com/package/airgap-mcp)
[![CI status](https://img.shields.io/github/actions/workflow/status/dhruvil-codes/airgap/ci.yml?branch=main&label=CI)](https://github.com/dhruvil-codes/airgap/actions/workflows/ci.yml)
[![License: MIT or Apache-2.0](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-555)](#license)

[Quickstart](#quickstart) · [Documentation](https://www.useairgap.dev/docs) · [Security](#security) · [Get help](#get-help)

</div>

## What is airgap?

airgap runs your coding agent's commands in a disposable sandbox instead of on your computer. Use it when your agent needs to install a package, build a project or test someone else's pull request.

1. **You ask.** Tell your agent something like "use airgap to run the tests".
2. **airgap runs it somewhere else.** It copies the files you choose into a fresh container or cloud VM and runs the command there.
3. **You get the result.** airgap returns the exit code, logs and test results, then deletes the sandbox unless you ask to keep it open.

It works with Claude Code, Cursor, VS Code, Factory Droid and other MCP clients. You can also use it from the command line.

![Example: an agent uses airgap to verify a pull request and reports that 214 of 214 tests passed](docs/assets/demo-verify-pr.gif)

<sub>Example output from a pull request check.</sub>

## Why use it?

- **Keep unknown code away from your files.** An install script that runs on your computer can read your files and keys. In a sandbox, it gets the files you sent.
- **Test from a clean start.** Each new sandbox starts without your local packages and settings, so they can't hide a broken build.
- **See what really happened.** You get the command's own exit code and output, so you don't have to rely on your agent's summary.

## Quickstart

You need **Node.js 18 or newer** on macOS, Linux or Windows.

### 1. Try it

```sh
npx -y airgap-mcp selftest
```

This checks airgap's scanners on your computer using built-in samples. Look for `4/4 detections fired`. You don't need an account, API key or Docker.

### 2. Connect your agent

Start Docker, then run this in your project folder:

```sh
npx -y airgap-mcp setup --local
```

Setup finds your editors and asks before it changes their settings.

Want a cloud VM instead of Docker? Pick a [provider](#where-it-runs), set its API key in your environment and run `setup` without `--local`.

### 3. Run your first command

Reload your editor and ask your agent:

> Use airgap to run `echo hello` in a fresh sandbox. Show me the output and exit code.

You should see `hello` and exit code `0`. If your agent can't find airgap, run `npx -y airgap-mcp doctor --offline`.

See the [setup guide](docs/setup.md) for single-editor setup, or download a [standalone binary](https://github.com/dhruvil-codes/airgap/releases/latest) if you don't use Node.js.

## What you can ask

| Ask your agent to use airgap to... | Runs code? |
| --- | --- |
| Run the tests with my changes in a fresh sandbox | Yes |
| Verify this GitHub pull request | Yes |
| Check this diff for risky changes | No |
| Check this package file for suspicious install scripts | No |

Pull request checks also scan the PR text for prompt injection. Set `GMI_MAAS_API_KEY` to add a model scan to the built-in rules.

You can also [verify pull requests in GitHub Actions](docs/github-action.md). See [every tool and command](docs/reference.md).

## Where it runs

| Option | Backends | Good to know |
| --- | --- | --- |
| Your computer | `docker`, `podman`, `apple` | No cloud account. Docker and Podman normally share your computer's kernel. |
| Cloud | `agentbox` (default), `e2b`, `daytona`, `runloop`, `blaxel`, `vercel` | Uses your own provider account and API key. |
| Your own server | `ssh` | Uses Docker on the server. Direct mode has no isolation. |

Set `AIRGAP_SANDBOX_BACKEND` to choose one. `setup --local` chooses Docker for you. InstaBox (`instabox`) is on main but not in 0.4.0, so it needs a [source build](docs/reference.md#build-and-run).

[Compare backends](docs/reference.md#sandbox-backends) · [Costs](docs/free-tier-and-cost.md) · [Containers or VMs?](docs/docker-vs-kata-vs-firecracker.md)

## Security

A sandbox lowers the risk. It doesn't remove it. Four things to know:

- **Internet access is on by default.** Many backends let you [turn it off or limit it](docs/reference.md#sandbox-backends).
- **Cloud providers receive the files you send.** airgap redacts secrets it detects in output, but it doesn't clean your uploads. If cleanup fails, a sandbox can stay with your provider until it expires, so check their dashboard.
- **Your agent can still use its own terminal.** Setup tells it when to use airgap. [Hooks](docs/setup.md) can block specific commands.
- **Passing tests don't prove code is safe.** Review the change before you merge it.

Read the [threat model](docs/security-model.md) and [known limitations](docs/validation.md). To report a vulnerability, follow the [security policy](SECURITY.md).

## Get help

- Ask a question in [Discussions](https://github.com/dhruvil-codes/airgap/discussions)
- Report a bug in [Issues](https://github.com/dhruvil-codes/airgap/issues)
- Want to contribute? Start with the [contributing guide](CONTRIBUTING.md)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), your choice. Built by [Dhruvil Mistry](https://github.com/dhruvil-codes). airgap is an independent project, not an official GMI Cloud product.
