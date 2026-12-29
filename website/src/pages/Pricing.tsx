import { LINKS, at } from "../content";
import { guidePath } from "../guides/meta";
import { Cmd, DocPage, DocTable, type DocSection } from "./DocLayout";

const ext = (href: string, label: string) => (
  <a href={href} target="_blank" rel="noopener noreferrer">
    {label}
  </a>
);
const c = (s: string) => <code>{s}</code>;

const SECTIONS: DocSection[] = [
  {
    id: "summary",
    title: "Short answer",
    body: (
      <>
        <p>
          <strong>airgap itself costs $0.</strong> It is free, open-source software dual-licensed under{" "}
          {ext(LINKS.mit, "MIT")} and {ext(LINKS.apache, "Apache-2.0")}, with <strong>$0 per-seat fees</strong>,{" "}
          <strong>$0 monthly subscription</strong>, and no airgap idle fee.
        </p>
        <p>
          Local security tools ({c("airgap_audit_supply")}, local heuristics in {c("airgap_scan_injection")}, and{" "}
          {c("airgap_redact_secrets")}) and the optional local Docker container trial mode (
          {c("AIRGAP_SANDBOX_BACKEND=docker")}) cost <strong>$0</strong> with no cloud API keys. When you run cloud
          sandboxes, the provider you choose (such as E2B, Daytona, Blaxel, InstaBox, Runloop, Vercel Sandbox or GMI
          Cloud AgentBox) bills compute directly to your own account. Provider plan fees, model usage and taxes are
          separate.
        </p>
        <Cmd>{`npx -y airgap-mcp setup --yes`}</Cmd>
      </>
    ),
  },
  {
    id: "tiers",
    title: "What is free vs. pass-through compute",
    body: (
      <DocTable
        head={["Layer", "Price", "Credentials needed", "Notes"]}
        rows={[
          [
            "airgap MCP server & CLI",
            "$0 forever (MIT OR Apache-2.0)",
            "None",
            "No per-seat fee, no usage markup, no telemetry, self-hostable via airgap serve.",
          ],
          [
            "Local security gates (manifest audit, local injection heuristics, secret redaction)",
            "$0",
            "None",
            "Runs locally on your machine in milliseconds before any upload or after output returns.",
          ],
          [
            "Local Docker trial backend",
            "$0",
            "Local Docker daemon",
            "Set AIRGAP_SANDBOX_BACKEND=docker. Shares the host Linux kernel; intended for local trials, not hostile PRs.",
          ],
          [
            "GMI Cloud AgentBox v2 microVMs (optional backend)",
            "Small $0.0861/hr; Medium (2 vCPU / 4 GiB default) $0.17/hr (~$0.0028/min)",
            "GMI AgentBox API key",
            "Billed per minute directly by GMI Cloud. Single-use microVMs terminate on exit; close kept VMs to stop compute charges.",
          ],
          [
            "E2B Firecracker microVMs (optional backend)",
            "Hobby plan includes a one-time usage credit, then ~$0.166/hr (2 vCPU / 4 GiB, billed per second)",
            "E2B_API_KEY",
            "Set AIRGAP_SANDBOX_BACKEND=e2b. Supports network egress policies (open, none, domain allowlist).",
          ],
          [
            "Optional LLM scans & repo audits (GMI MaaS)",
            "Pay-per-token directly to GMI MaaS",
            "GMI MaaS API key",
            "Used for model-backed injection classification in airgap_scan_injection and airgap_verify_pr, and for airgap_audit_repo; local tools work without it.",
          ],
        ]}
      />
    ),
  },
  {
    id: "monthly",
    title: "Real monthly budgets (solo to small team)",
    body: (
      <>
        <p>
          Single-use sandboxes are created on demand and deleted when the command finishes. If you keep one open for
          follow-up calls with {c("keep_alive_secs")}, provider compute can keep billing until it closes or times out.
          Close kept VMs when the work is done.
        </p>
        <p>
          These are before-credit compute examples, not quotes. E2B lists a one-time Hobby usage credit; it does not
          renew monthly and it is not an airgap subscription. Add provider plan fees, model usage and taxes to the
          estimate that matches your account.
        </p>
        <DocTable
          head={["Workload", "Billed compute / month", "GMI Medium example ($0.17/hr)", "E2B example ($0.166/hr)"]}
          rows={[
            ["Solo weekend builder (40 x 3-min runs)", "120 min (2 hrs)", "~$0.34 / mo", "~$0.33 / mo"],
            ["Daily Cursor / Claude Code dev (100 x 2-min runs)", "200 min (3.3 hrs)", "~$0.57 / mo", "~$0.55 / mo"],
            ["Active OSS maintainer (20 x 10-min PR checks / week)", "800 min (13.3 hrs)", "~$2.27 / mo", "~$2.21 / mo"],
            ["Heavy solo workload (500 x 5-min runs)", "2,500 min (41.7 hrs)", "~$7.08 / mo", "~$6.92 / mo"],
            ["5-developer startup team (100 x 10-min PR runs / week)", "4,000 min (66.7 hrs)", "~$11.33 / mo total", "~$11.07 / mo total"],
          ]}
        />
      </>
    ),
  },
  {
    id: "compare",
    title: "How pricing compares to alternatives",
    body: (
      <>
        <DocTable
          head={["Tool", "Seat fee", "Idle cost", "Pre-run security gates", "Best fit"]}
          rows={[
            [
              "airgap (useairgap.dev)",
              "$0",
              "$0 airgap fee; provider compute stops when the VM closes",
              "Injection scan, manifest audit, canary honeytokens, secret redaction",
              "Running untrusted code, installs and PRs from Claude Code, Cursor, VS Code or Droid",
            ],
            [
              "E2B (raw SDK / MCP)",
              "$0 Hobby / paid Pro",
              "$0 when stopped",
              "None built in (bring your own)",
              "Custom cloud agent products built on the E2B SDK (or used as airgap's backend)",
            ],
            [
              "Daytona",
              "Usage-based cloud tiers",
              "Billed while workspace runs",
              "None built in",
              "Stateful cloud dev workspaces that persist across sessions",
            ],
            [
              "GitHub Actions hosted runners",
              "$0 (2,000 free min/mo private)",
              "$0",
              "Requires custom workflow hardening",
              "Post-push CI merge gates after code is already on GitHub",
            ],
            [
              "GitHub Codespaces",
              "Per-hour core + storage",
              "Storage billed even when stopped",
              "None built in",
              "Full cloud IDE environments for ongoing branch development",
            ],
          ]}
        />
        <p>
          Deep dives: <a href={at(guidePath("sandbox-cost"))}>Cloud microVM cost breakdown</a> ·{" "}
          <a href={at(guidePath("free-mcp-sandbox-claude-cursor"))}>Free-tier setup guide</a> ·{" "}
          <a href={at(guidePath("airgap-vs-daytona-vs-modal-vs-e2b"))}>airgap vs E2B vs Daytona vs Modal</a>.
        </p>
      </>
    ),
  },
  {
    id: "start",
    title: "Start at $0 in 60 seconds",
    body: (
      <>
        <p>
          Install airgap, test local secret redaction and manifest auditing immediately with zero keys, or add a key for
          any supported cloud provider when you want disposable remote microVMs.
        </p>
        <Cmd>{`# Install and register with Claude Code, Cursor, VS Code, or Factory Droid\nnpx -y airgap-mcp setup --yes\n\n# Check installed tools and active backend\nnpx -y airgap-mcp doctor --offline`}</Cmd>
        <p>
          Full source and release binaries are on {ext(LINKS.repo, "GitHub")}. Security boundaries and honest limits are
          documented on <a href={at("/conditions")}>Conditions of use</a>.
        </p>
      </>
    ),
  },
];

export function PricingPage() {
  return (
    <DocPage
      badge="Pricing"
      title="$0 software. Provider compute and model usage stay separate."
      lead="airgap is MIT/Apache-2.0 open source with no per-seat fee or subscription. Local scanners and Docker trials are free; cloud compute and model usage bill to your own provider account."
      sections={SECTIONS}
    />
  );
}
