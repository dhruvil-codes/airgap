// Plain data (no JSX) so the Vite config, agent knowledge and prerenderer can import it.
export type GuideGroup = "walkthroughs" | "compare" | "security";

export type GuideMeta = {
  slug: string;
  group: GuideGroup;
  title: string;
  card: string;
  summary: string;
  // Date the guide's content last changed (YYYY-MM-DD). Used for the sitemap <lastmod> and the guide's
  // TechArticle dateModified. Bump it only when the guide's text really changes.
  updated: string;
};

export const GUIDE_GROUPS: { id: GuideGroup; title: string; lead: string }[] = [
  { id: "walkthroughs", title: "Walkthroughs", lead: "The jobs airgap does every day. Ask in plain words; the routing rules pick the tool." },
  { id: "compare", title: "Comparisons", lead: "How airgap compares with the other ways to run an agent's code, including where the others are the better pick." },
  { id: "security", title: "Security deep dives", lead: "Why the boundary is built the way it is, and how to harden a team around it." },
];

// Order matters: a guide's figure number is its position in this list, so add new guides at the end.
export const GUIDE_META: GuideMeta[] = [
  {
    slug: "agent-install",
    group: "walkthroughs",
    title: "Install airgap with your agent",
    card: "Paste one prompt. Your agent installs, registers and checks airgap.",
    summary: "A copy-paste prompt for Claude Code, Cursor, VS Code, Factory Droid or Windsurf that installs airgap, registers it, keeps GMI keys out of chat and git, and checks every tool.",
    updated: "2026-12-05",
  },
  {
    slug: "verify-pr",
    group: "walkthroughs",
    title: "Test a pull request you don't trust, off your machine",
    card: "Scan, clone at the pinned SHA and run the tests in one call.",
    summary: "Test an untrusted or AI-generated GitHub pull request without running it on your laptop: one airgap_verify_pr call scans the PR text, audits manifests, and clones, builds and tests it in a disposable microVM.",
    updated: "2026-12-07",
  },
  {
    slug: "verify-patch",
    group: "walkthroughs",
    title: "Test a local patch",
    card: "Send clean base files and a diff. Your working tree stays put.",
    summary: "Test an uncommitted patch with airgap_verify_patch: the diff is applied to clean base files inside a microVM and the tests run there.",
    updated: "2026-11-25",
  },
  {
    slug: "run",
    group: "walkthroughs",
    title: "Run tests or a one-off command",
    card: "The image is picked from your files. The VM is deleted after.",
    summary: "Run tests, builds or one-off commands in a fresh Linux microVM with airgap_sandbox_run. Node, Python and Rust images are picked from your files.",
    updated: "2026-11-25",
  },
  {
    slug: "issue-text",
    group: "walkthroughs",
    title: "Act on untrusted issue text",
    card: "Scan issue bodies and comments before the agent acts on them.",
    summary: "Scan GitHub issue text for hidden prompt-injection instructions with airgap_scan_injection before your coding agent acts on it.",
    updated: "2026-11-25",
  },
  {
    slug: "manifest",
    group: "walkthroughs",
    title: "Audit a dependency manifest",
    card: "Catch install hooks and risky packages before anything installs.",
    summary: "Audit package.json, Cargo.toml or requirements.txt for install hooks, git URLs and risky packages with airgap_audit_supply, locally and with no keys.",
    updated: "2026-11-25",
  },
  {
    slug: "scrub",
    group: "walkthroughs",
    title: "Scrub logs before sharing",
    card: "Replace keys, tokens and private blocks with [REDACTED].",
    summary: "Redact API keys, bearer tokens and private key blocks from logs, diffs and environment dumps with airgap_redact_secrets before you share them.",
    updated: "2026-11-25",
  },
  {
    slug: "audit",
    group: "security",
    title: "Run a security review",
    card: "A defensive, static review of a repository in six phases.",
    summary: "Run a defensive, static six-phase security review of a repository with airgap_audit_repo, using a microVM and GMI MaaS.",
    updated: "2026-11-25",
  },
  {
    slug: "docker-vs-microvm",
    group: "compare",
    title: "Docker vs. gVisor vs. Kata Containers vs. Firecracker for AI agent code",
    card: "Which isolation boundary fits code an agent wrote, and what each one costs you.",
    summary: "Docker, gVisor, Kata Containers, Firecracker and airgap compared for sandboxing untrusted AI agent code: kernel boundary, prompt-injection scanning, secret scrubbing, setup and when each is enough.",
    updated: "2026-12-09",
  },
  {
    slug: "prompt-injection-rce",
    group: "security",
    title: "Stopping prompt injection RCE",
    card: "Break the lethal trifecta before untrusted text can run.",
    summary: "How prompt injection turns into remote code execution on a developer machine, and how airgap breaks the lethal trifecta before execution starts.",
    updated: "2026-11-25",
  },
  {
    slug: "supply-chain-hardening",
    group: "security",
    title: "Check a package.json for malicious install scripts before npm install",
    card: "postinstall, setup.py and build.rs hooks are refused by default.",
    summary: "How to check package.json, setup.py and Cargo.toml for malicious install hooks before your agent runs npm install: airgap audits manifests locally and refuses lifecycle scripts by default.",
    updated: "2026-12-07",
  },
  {
    slug: "secret-scrubbing",
    group: "security",
    title: "Zero credential leakage",
    card: "Known key formats plus entropy checks, run on your machine.",
    summary: "Keep credentials out of your agent's context window: airgap redacts known key formats and high-entropy tokens locally before output is returned.",
    updated: "2026-11-25",
  },
  {
    slug: "team-playbook",
    group: "security",
    title: "Zero-trust AI agent execution, pre-run auditing, and secret scrubbing for small teams",
    card: "Zero-trust policies, pre-execution code auditing and secret scrubbing across a team.",
    summary: "How small engineering teams secure AI agent code execution across Claude Code, Cursor, VS Code and Factory Droid with zero-trust policies, pre-execution injection and manifest audits, disposable microVMs, and automatic secret scrubbing.",
    updated: "2026-12-09",
  },
  {
    slug: "test-untrusted-repo-safely",
    group: "walkthroughs",
    title: "How do I let Claude Code test a repo or PR I don't trust without risking my laptop?",
    card: "Four ways to run untrusted installs and tests, and what each one protects.",
    summary: "Four ways to let a coding agent install, build and test code you don't trust, from a local container to a disposable cloud microVM, with what each one protects and what it doesn't.",
    updated: "2026-12-07",
  },
  {
    slug: "airgap-vs-e2b",
    group: "compare",
    title: "airgap vs E2B: which one should a coding agent use?",
    card: "A sandbox SDK to build on, or an MCP server for the agent you already use.",
    summary: "E2B is a sandbox platform with SDKs for building agent products. airgap is a free MCP server that sends Claude Code or Cursor's installs, builds and tests to a disposable microVM, and it can use E2B as its backend.",
    updated: "2026-12-07",
  },
  {
    slug: "stop-claude-leaking-aws-credentials",
    group: "security",
    title: "How to stop malicious code from stealing AWS credentials during Claude Code or Cursor builds",
    card: "Keep ~/.aws, ~/.ssh and .env off the execution host with microVMs and canary honeytokens.",
    summary: "How to stop prompt-injected scripts or npm install hooks from reading AWS keys and .env secrets when running Claude Code or Cursor builds: remote microVMs, snapshot exclusions, canary honeytokens and secret scrubbing.",
    updated: "2026-12-07",
  },
  {
    slug: "free-mcp-sandbox-claude-cursor",
    group: "walkthroughs",
    title: "Free-tier MCP sandbox for Claude Code and Cursor before paying for cloud microVMs",
    card: "Local scanners and Docker mode cost $0; E2B Hobby gives $100 in free microVM credits.",
    summary: "How to use airgap for free with Claude Code and Cursor before paying for cloud compute: $0 local injection heuristics, manifest audits, secret redaction, local Docker mode, and E2B's $100 Hobby credit.",
    updated: "2026-12-07",
  },
  {
    slug: "sandbox-cost",
    group: "walkthroughs",
    title: "What does running coding-agent tests in a cloud microVM actually cost?",
    card: "Real per-minute GMI AgentBox and per-second E2B numbers — under a cent for a 2-minute PR run.",
    summary: "Exact compute prices for running coding-agent installs and tests in cloud microVMs with airgap: $0 software, GMI AgentBox v2 from $0.0861/hr ($0.17/hr default Medium), and E2B's $100 free credit.",
    updated: "2026-12-07",
  },
  {
    slug: "firecracker-vs-mcp-servers",
    group: "compare",
    title: "Firecracker vs. MCP servers for running Claude Code and Cursor safely in isolation",
    card: "Hypervisor isolation vs. an MCP security layer — and why you need both against prompt injection.",
    summary: "How AWS Firecracker microVMs compare to MCP servers like airgap for isolating Claude Code and Cursor execution, defending against prompt injection, and scrubbing secrets without managing KVM infrastructure.",
    updated: "2026-12-09",
  },
  {
    slug: "cursor-claude-mcp-injection-scanner",
    group: "walkthroughs",
    title: "Best MCP server for Cursor and Claude Code to scan for prompt injection before execution",
    card: "Scan text and manifests before install, run in cloud microVMs, and scrub secrets on return.",
    summary: "How airgap works as an open-source MCP server for Cursor and Claude Code to scan external text and PRs for prompt injection, audit manifests before execution, isolate builds in disposable microVMs, and scrub secrets.",
    updated: "2026-12-09",
  },
];

export const guidePath = (slug: string) => `/guides/${slug}`;
