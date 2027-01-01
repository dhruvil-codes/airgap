import { INSTALL, LINKS, MCP_JSON, SETUP_PROMPT, at } from "../content";
import { Cmd, DocPage, DocTable, type DocSection } from "./DocLayout";

const c = (s: string) => <code>{s}</code>;

const SECTIONS: DocSection[] = [
  {
    id: "overview",
    title: "Overview",
    body: (
      <>
        <p>
          airgap is an open-source Rust MCP server. It sends the files and commands your agent passes in a tool call to a
          disposable sandbox on the provider you choose, runs them there, and returns the output with known secrets
          redacted. The provider can be Docker, Podman or Apple containers on your computer, a cloud service, or your own
          server.
        </p>
        <p>
          The name describes the boundary around your machine. Sandboxes have outbound internet by default, and with a
          cloud provider the files you send leave your computer. Docker and Podman containers normally share the host
          kernel, and SSH direct mode has no isolation. Provider isolation, network policy, account permissions and image trust remain part of the
          security boundary.
        </p>
      </>
    ),
  },
  {
    id: "install",
    title: "Install",
    body: (
      <>
        <p>The easiest way is to paste this prompt into your coding agent. It follows the <a href={at("/agent-setup.md")}>setup guide for agents</a>.</p>
        <Cmd wrap>{SETUP_PROMPT}</Cmd>
        <p>To do it yourself, start with npx on any supported OS (Node.js 18+), or use a platform installer. Prebuilt binaries cover x86_64 and ARM64 on Linux, macOS and Windows, and every download is checksum-verified.</p>
        <Cmd>{`# Cross-platform zero-install setup (Node.js 18+)\n${INSTALL[0].command}`}</Cmd>
        <Cmd>{`# macOS / Linux\n${INSTALL[1].command}`}</Cmd>
        <Cmd>{`# Windows (PowerShell)\n${INSTALL[2].command}`}</Cmd>
        <Cmd>{`# From source (not published on crates.io)\n${INSTALL[3].command}`}</Cmd>
        <p>
          The <a href={LINKS.npm}>npm launcher</a> downloads and verifies the matching release, then caches it. With no arguments, {c("npx -y airgap-mcp")} starts {c("airgap --mcp")}. Arguments such as {c("setup --yes")} pass through to airgap.
        </p>
        <p>
          Set {c("AIRGAP_VERSION")} to pin a release, {c("AIRGAP_INSTALL_DIR")} to choose an install directory, or{" "}
          {c("AIRGAP_NO_PATH_UPDATE=1")} to skip PATH changes.
        </p>
      </>
    ),
  },
  {
    id: "setup",
    title: "Register with your agent",
    body: (
      <>
        <p>
          {c("airgap setup")} writes the MCP entry for your client and adds routing rules to {c("AGENTS.md")},{" "}
          {c("CLAUDE.md")} and {c(".cursorrules")}. It never starts a sandbox. Flags can be combined.
        </p>
        <DocTable
          head={["Client", "Command", "Config written"]}
          rows={[
            ["Claude Code", c("airgap setup --claude --yes"), <>{c(".mcp.json")}, {c("~/.claude.json")}, {c("~/.claude/settings.json")} (hooks)</>],
            ["Cursor", c("airgap setup --cursor --yes"), <>{c(".cursor/mcp.json")}, {c("~/.cursor/mcp.json")}</>],
            ["VS Code", c("airgap setup --vscode --yes"), <>{c(".vscode/mcp.json")}, {c(".mcp.json")}, {c(".github/copilot-instructions.md")}</>],
            ["Factory Droid", c("airgap setup --droid --yes"), <>{c(".factory/mcp.json")}, {c("~/.factory/mcp.json")}, {c("~/.factory/hooks.json")}</>],
            ["Rules only", c("airgap setup --rules-only --yes"), <>{c(".cursorrules")}, {c("CLAUDE.md")}, {c("AGENTS.md")}</>],
          ]}
        />
        <p>Any other stdio MCP client, such as Windsurf, can use this entry:</p>
        <Cmd>{MCP_JSON}</Cmd>
        <p>
          Adding an MCP server does not disable an agent's own terminal. If every command must go through airgap, restrict
          your client's tool permissions too.
        </p>
        <p>
          Setup also installs client hooks for Claude Code and Factory Droid. They block host installs, builds and tests
          and reads of the canary file, and they stop tool results that carry a honeytoken. Skip them with{" "}
          {c("--no-hook")}, or set {c("AIRGAP_HOOK_ALLOW=1")} to turn them off for one session.
        </p>
        <p>
          Setup writes a random honeytoken to {c("~/.airgap/honeytokens")} and a decoy {c("~/.airgap/canary.env")} (skip
          with {c("--no-honeypot")}). A token in an upload or command stops the call before anything is sent. A token in
          sandbox output suppresses the output, deletes the sandbox and returns a tripwire error. Manage tokens with{" "}
          {c("airgap honeypot status|rotate|add|init")}.
        </p>
      </>
    ),
  },
  {
    id: "credentials",
    title: "Credentials",
    body: (
      <>
        <p>
          Docker, Podman and Apple containers need no key. Each cloud provider needs its own, listed in the{" "}
          <a href="/api/v1/backends">provider list</a>. Choose the provider with {c("AIRGAP_SANDBOX_BACKEND")}, then run{" "}
          {c("airgap setup")} to save both for your editor. Repository audits ({c("airgap_audit_repo")}) need a GMI MaaS
          key ({c("GMI_MAAS_API_KEY")} or fallback {c("GMI_API_KEY")}); model-based injection scans in{" "}
          {c("airgap_scan_injection")} and {c("airgap_verify_pr")} use it when present and fall back to local rules when
          neither is set. Local scanners need no credentials. This example uses E2B:
        </p>
        <Cmd>{`# macOS / Linux\nexport AIRGAP_SANDBOX_BACKEND="e2b"\nexport E2B_API_KEY="your-key"\nnpx -y airgap-mcp setup`}</Cmd>
        <Cmd>{`# Windows (PowerShell)\n$env:AIRGAP_SANDBOX_BACKEND = "e2b"\n$env:E2B_API_KEY = "your-key"\nnpx -y airgap-mcp setup`}</Cmd>
        <p>
          Keep keys in your user-level settings or editor process environment. Check workspace files before committing.
        </p>
      </>
    ),
  },
  {
    id: "doctor",
    title: "Check your setup",
    body: (
      <>
        <Cmd>{`airgap doctor --offline --verbose`}</Cmd>
        <p>
          With an AgentBox key and the AgentBox backend, plain {c("airgap doctor")} can start a billable sandbox.{" "}
          {c("--offline")} skips the execution probe and update check. Doctor may still contact providers to check
          account access. Use {c("airgap_config_check")} for local status without network calls.
        </p>
      </>
    ),
  },
  {
    id: "exec",
    title: "Run one command from the terminal",
    body: (
      <>
        <p>
          {c("airgap run")} runs one command on the current folder in the configured sandbox, without an MCP client.{" "}
          {c("airgap exec")} does the same but lets you choose what to upload. Both print the redacted output and
          exit with the remote exit code. Ctrl-C deletes the sandbox.
        </p>
        <Cmd>{`airgap run npm test\nairgap exec --git-ref HEAD --image node:20-bookworm --timeout 300 -- npm ci\nairgap exec --file Cargo.toml --file src/lib.rs -- cargo test --quiet`}</Cmd>
        <p>
          Pass files with {c("--file PATH")} (repeatable), {c("--dir DIR")} or {c("--git-ref REF")}. {c("--dir")} honors{" "}
          {c(".gitignore")} and skips {c(".env*")}, keys, credentials, {c(".git/")}, {c("node_modules/")} and{" "}
          {c("target/")}. {c("--git-ref")} uploads the committed tree only. {c("--no-echo-token")} hides a matched
          honeytoken in errors.
        </p>
      </>
    ),
  },
  {
    id: "tools",
    title: "Tools",
    body: (
      <DocTable
        head={["Tool", "Use it when", "Runs on"]}
        rows={[
          [c("airgap_verify_pr"), "A GitHub PR needs verifying in one call", "local, sandbox, optional GMI MaaS"],
          [c("airgap_verify_patch"), "A local diff needs testing against clean base files", "sandbox"],
          [c("airgap_sandbox_run"), "Ad-hoc run, build, test, reproduce or scrape", "sandbox"],
          [c("airgap_sandbox_read"), "Read a file, directory listing or Git diff in a kept sandbox", "sandbox"],
          [c("airgap_sandbox_close"), "Delete a sandbox kept open with keep_alive_secs", "sandbox"],
          [c("airgap_scan_injection"), "Before acting on untrusted issue or PR text", "local, optional GMI MaaS"],
          [c("airgap_audit_diff"), "Check a diff or file map without running code", "local"],
          [c("airgap_audit_supply"), "Before installing from a manifest you did not write", "local, optional OSV or npm"],
          [c("airgap_redact_secrets"), "Before showing logs, diffs or env vars", "local"],
          [c("airgap_audit_repo"), "Defensive security review in six static phases", "sandbox, GMI MaaS"],
          [c("airgap_configure"), "Change the default model or request timeout", "local"],
          [c("airgap_config_check"), "Check the version, backend, which keys are set and honeytoken status", "local"],
        ]}
      />
    ),
  },
  {
    id: "config",
    title: "Configuration",
    body: (
      <>
        <p>
          The process environment wins over {c(".env")} and {c("cloudvet.env")} files in the current directory and four
          parents. Provider base URLs are read only from the process environment.
        </p>
        <DocTable
          head={["Variable", "Default / meaning"]}
          rows={[
            [c("GMI_API_KEY"), "Fallback when a dedicated key is absent"],
            [c("GMI_AGENTBOX_API_KEY"), "Compute-scoped AgentBox key"],
            [c("GMI_MAAS_API_KEY"), "Inference key"],
            [c("GMI_DEFAULT_IDC"), c("us-central-iowa16")],
            [c("GMI_AGENTBOX_INSTANCE_TYPE"), <>{c("gmi.sandbox.medium")} (2 vCPU, 4 GiB)</>],
            [c("GMI_MODEL"), c("deepseek-ai/DeepSeek-V4.1-Flash")],
            [c("AIRGAP_SANDBOX_BACKEND"), "agentbox, e2b, docker, podman, apple, ssh, daytona, runloop, blaxel, vercel or instabox"],
            [c("E2B_API_KEY"), <>Required for the {c("e2b")} backend</>],
            [c("AIRGAP_E2B_TEMPLATE"), <>E2B template, default {c("base")}</>],
          ]}
        />
        <p>
          The {c("docker")} backend runs local containers with no host mounts, dropped capabilities and capped CPU, memory
          and processes. Containers share the host kernel, so {c("airgap serve")} refuses this backend. A workspace{" "}
          {c(".env")} cannot set the backend.
        </p>
      </>
    ),
  },
  {
    id: "limits",
    title: "Limits",
    body: (
      <ul>
        <li>Commands default to 120 s and accept 1 to 1800 s, plus up to 600 s for provisioning.</li>
        <li>At most four sandbox jobs and four inference requests run at the same time.</li>
        <li>
          Default images: {c("rust:1-bookworm")} for a root Cargo.toml, {c("node:20-bookworm")} for a root package.json,
          otherwise {c("python:3.12-bookworm")}.
        </li>
        <li>Templates are cached per image and instance type. The first run for an image builds one; later runs reuse it.</li>
        <li>
          A sandbox is one-shot by default. With {c("keep_alive_secs")} (60 to 1800), {c("airgap_sandbox_run")} keeps the VM
          open and returns a {c("sandbox_id")}; later calls with it reuse the VM in about 1 s instead of about 7 s. Kept VMs
          are deleted when idle, one hour after start, on {c("airgap_sandbox_close")}, or on server shutdown. Two per owner.
        </li>
        <li>
          Exactly one of {c("files")}, {c("dir")} or {c("git_ref")} per call. {c("dir")} and {c("git_ref")} work for local
          stdio callers only, not for remote {c("airgap serve")} tenants. {c("dir")} caps each file at 1 MiB.
        </li>
        <li>
          Output defaults to 20000 characters ({c("max_output_chars")} 1000 to 1000000). Longer output keeps the head, the
          tail and error or test-summary lines, and the result sets {c("output_compacted")}.
        </li>
        <li>VERIFIED needs exit 0, a recognized test summary, at least one passing test and zero failures. Zero-test runs are never verified.</li>
      </ul>
    ),
  },
  {
    id: "badge",
    title: "README badge",
    body: (
      <>
        <p>
          Add a badge to repositories that verify PRs or run untrusted installs inside airgap. The badge loads from{" "}
          {c("useairgap.dev")} and links back to the project home.
        </p>
        <p className="doc-badge-preview">
          <a href="https://www.useairgap.dev">
            <img src="/badge.svg" alt="sandboxed with airgap" width={168} height={22} />
          </a>
        </p>
        <Cmd>{`[![sandboxed with airgap](https://www.useairgap.dev/badge.svg)](https://www.useairgap.dev)`}</Cmd>
        <Cmd>{`<a href="https://www.useairgap.dev"><img src="https://www.useairgap.dev/badge.svg" alt="sandboxed with airgap" width="168" height="22" /></a>`}</Cmd>
      </>
    ),
  },
  {
    id: "reference",
    title: "Further reading",
    body: (
      <ul className="doc-links">
        {[
          ["Full tool and configuration reference", LINKS.reference],
          ["Editor setup and diagnostics", LINKS.setup],
          ["Security model", LINKS.securityModel],
          ["Hosting with airgap serve", LINKS.hosting],
          ["Validation record", LINKS.validation],
        ].map(([t, h]) => (
          <li key={h}>
            <a href={h} target="_blank" rel="noopener noreferrer">
              {t} ↗
            </a>
          </li>
        ))}
      </ul>
    ),
  },
];

export function DocsPage() {
  return (
    <DocPage
      badge="Docs"
      title="Install, register, run."
      lead="Everything you need to put airgap between your agent and your machine: install, client setup, credentials, the 12 tools and their defaults."
      sections={SECTIONS}
    />
  );
}
