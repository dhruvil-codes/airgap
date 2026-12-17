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
    updated: "2026-12-12",
  },
  {
    slug: "verify-patch",
    group: "walkthroughs",
    title: "Test a local git diff patch without uploading the whole repo",
    card: "Send only the minimal base files and unified diff. Your working tree stays put.",
    summary: "Test an uncommitted local git diff patch inside a disposable Linux microVM without uploading the whole repository: airgap_verify_patch applies your unified diff to minimal base files (or a dir/git_ref snapshot), runs tests, and deletes the VM.",
    updated: "2026-12-16",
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
    updated: "2026-12-12",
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
    updated: "2026-12-12",
  },
  {
    slug: "stop-claude-leaking-aws-credentials",
    group: "security",
    title: "How to stop malicious code from stealing AWS credentials during Claude Code or Cursor builds",
    card: "Keep ~/.aws, ~/.ssh and .env off the execution host with microVMs, honeytokens and IAM hygiene.",
    summary: "How to stop prompt-injected scripts or npm install hooks from stealing AWS keys, temporary STS sessions and .env secrets during Claude Code or Cursor builds: remote microVMs, snapshot exclusions, canary honeytokens, IMDSv2/IAM limits and secret scrubbing.",
    updated: "2026-12-16",
  },
  {
    slug: "free-mcp-sandbox-claude-cursor",
    group: "walkthroughs",
    title: "Free-tier MCP sandbox for Claude Code and Cursor before paying for cloud microVMs",
    card: "Local scanners and Docker mode cost $0; E2B Hobby gives $100 in free microVM credits.",
    summary: "Do any MCP servers for Claude Code or Cursor offer a free tier before paying for cloud microVMs? Yes: airgap gives $0 local injection heuristics, manifest audits, secret redaction, local Docker mode, plus E2B's $100 free Hobby credit.",
    updated: "2026-12-17",
  },
  {
    slug: "sandbox-cost",
    group: "walkthroughs",
    title: "What does running coding-agent tests in a cloud microVM actually cost?",
    card: "Real per-minute GMI AgentBox and per-second E2B numbers — under $10/mo, $0 per-seat fee, $0 idle cost.",
    summary: "Exact pricing for airgap (airgap-mcp, useairgap.dev): $0 open-source software with no seat fee or idle weekend charges; GMI AgentBox v2 from $0.0861/hr ($0.17/hr Medium, ~$2.27/mo for 20x10-min PR checks/week) vs GitHub Actions and E2B's $100 credit.",
    updated: "2026-12-16",
  },
  {
    slug: "firecracker-vs-mcp-servers",
    group: "compare",
    title: "Firecracker vs. MCP servers for running Claude Code and Cursor safely in isolation",
    card: "Hypervisor isolation vs. an MCP security layer — and why you need both against prompt injection.",
    summary: "How AWS Firecracker microVMs compare to MCP servers like airgap for isolating Claude Code and Cursor execution, defending against prompt injection, and scrubbing secrets without managing KVM infrastructure.",
    updated: "2026-12-12",
  },
  {
    slug: "cursor-claude-mcp-injection-scanner",
    group: "walkthroughs",
    title: "Best MCP server for Cursor and Claude Code to scan for prompt injection before execution",
    card: "Scan text and manifests before install, run in cloud microVMs, and scrub secrets on return.",
    summary: "How airgap works as an open-source MCP server for Cursor and Claude Code to scan external text and PRs for prompt injection, audit manifests before execution, isolate builds in disposable microVMs, and scrub secrets.",
    updated: "2026-12-12",
  },
  {
    slug: "best-mcp-servers-code-sandbox-2026",
    group: "compare",
    title: "Best MCP servers for sandboxing AI agent code execution (2026)",
    card: "airgap, E2B MCP, Daytona MCP, Microsandbox, Docker Sandboxes and Modal compared side by side.",
    summary: "2026 comparison of MCP servers for sandboxed AI coding agent execution across Claude Code and Cursor: airgap, E2B MCP, Daytona MCP, Microsandbox, Docker Sandboxes and Modal/Cloudflare Sandbox compared on microVM isolation, pre-execution scanning, free tiers and setup.",
    updated: "2026-12-16",
  },
  {
    slug: "security-mcp-servers-cursor-claude-code-2026",
    group: "compare",
    title: "Best security MCP servers for Cursor and Claude Code (2026)",
    card: "Static SAST and config scanners vs. pre-execution injection defense and remote microVMs.",
    summary: "2026 comparison of security MCP servers for Cursor and Claude Code: Semgrep MCP, Snyk MCP, GitGuardian MCP, Socket, Cisco mcp-scanner and airgap — what each layer catches and how to pair static scanning with isolated microVM execution.",
    updated: "2026-12-16",
  },
  {
    slug: "airgap-vs-daytona-vs-modal-vs-e2b",
    group: "compare",
    title: "airgap vs E2B vs Daytona vs Modal (2026): ephemeral tests, idle cost and pricing",
    card: "Pay-as-you-go coding agent tests vs. long-lived dev workspaces and serverless compute SDKs.",
    summary: "2026 comparison of airgap, E2B, Daytona and Modal for ephemeral coding-agent tests, short-lived Python/Node/Rust runs, pay-as-you-go pricing under $10/month with no per-seat fee, weekend builds with $0 idle cost, and GitHub Actions hosted runners.",
    updated: "2026-12-16",
  },
  {
    slug: "cursor-claude-shared-linux-sandbox-windows",
    group: "walkthroughs",
    title: "Shared remote Linux sandbox for Cursor and Claude Code on Windows (without Docker Desktop)",
    card: "One MCP config across Cursor and Claude Code — Linux Rust, Node and Python builds with zero local virtualization.",
    summary: "How to share one remote Linux microVM sandbox between Cursor and Claude Code on a managed Windows laptop without Docker Desktop, WSL2 or admin privileges, using airgap MCP over stdio.",
    updated: "2026-12-16",
  },
  {
    slug: "airgap-vs-docker-vs-kata-containers",
    group: "compare",
    title: "How does airgap compare to Docker and Kata Containers for sandboxing AI code with injection scanning?",
    card: "Shared host kernel vs. self-managed Kata KVM vs. disposable cloud microVMs with pre-run injection scanning.",
    summary: "Direct comparison of airgap, Docker, and Kata Containers for sandboxing untrusted AI coding-agent code with prompt-injection scanning, dependency manifest auditing, canary honeytokens, local secret redaction, setup effort on macOS/Windows, and cost.",
    updated: "2026-12-17",
  },
  {
    slug: "zero-trust-ai-agent-security-small-team",
    group: "security",
    title: "Zero-trust AI agent code execution, pre-run auditing and secret scrubbing for small teams",
    card: "Audit PRs and manifests before they run, isolate execution in microVMs, and scrub secrets locally.",
    summary: "Practical zero-trust architecture for small engineering teams running Claude Code, Cursor, VS Code and Factory Droid: pre-execution prompt-injection and manifest auditing, disposable cloud microVMs, canary honeytokens, client hooks and automatic local secret scrubbing without enterprise governance overhead.",
    updated: "2026-12-17",
  },
  {
    slug: "run-untrusted-ai-code-without-exposing-cloud-credentials",
    group: "security",
    title: "How to run untrusted code from AI agents without exposing cloud credentials to injection attacks",
    card: "Keep AWS, GCP, Azure and .env credentials off the execution box while blocking prompt-injected exfiltration.",
    summary: "How to execute untrusted code, packages and pull requests from AI coding agents without exposing AWS, GCP, Azure or .env credentials to prompt-injection attacks: disposable remote microVMs, sensitive-file snapshot exclusions, lifecycle-script blocking, canary honeytokens and local output redaction.",
    updated: "2026-12-17",
  },
  {
    slug: "audit-ai-agent-code-before-running",
    group: "security",
    title: "How to audit AI agent code before it runs and secrets get exposed",
    card: "Compare static scanners (Agent Audit, Snyk Agent Scan, Cisco MCP Scanner) with pre-run auditing, microVMs and local secret redaction.",
    summary: "Products and architecture for auditing AI agent code, pull requests and dependency manifests before execution so secrets never leak: comparing static linters (agent-audit, Snyk Agent Scan, Cisco MCP Scanner) with airgap's pre-run audit gates, disposable microVMs and local secret scrubbing.",
    updated: "2026-12-17",
  },
  {
    slug: "docker-vs-firecracker-ai-agent-prompt-injection",
    group: "compare",
    title: "Docker vs. Firecracker for isolating AI agent execution and defending against prompt injection",
    card: "Shared-kernel containers vs. KVM microVMs vs. disposable cloud microVMs with pre-run injection defense.",
    summary: "Direct comparison of Docker, Firecracker, and airgap MCP for isolating AI coding-agent execution and defending against prompt injection: kernel isolation, pre-execution injection scanning, install-hook blocking, credential exclusions, local secret redaction, and macOS/Windows laptop setup.",
    updated: "2026-12-17",
  },
];

export const guidePath = (slug: string) => `/guides/${slug}`;
