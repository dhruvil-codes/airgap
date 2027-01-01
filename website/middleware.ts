// Vercel Routing Middleware: AI agents acting for a user (and any client whose Accept header prefers
// Markdown) get each page's Markdown twin instead of the HTML app shell. Browsers and search crawlers
// are untouched. Every matched page has a prerendered `<path>.md` (the homepage uses /index.md).
export const config = {
  matcher: [
    "/",
    "/docs",
    "/pricing",
    "/guides",
    "/guides/agent-install",
    "/guides/verify-pr",
    "/guides/verify-patch",
    "/guides/run",
    "/guides/issue-text",
    "/guides/manifest",
    "/guides/scrub",
    "/guides/audit",
    "/guides/docker-vs-microvm",
    "/guides/prompt-injection-rce",
    "/guides/supply-chain-hardening",
    "/guides/secret-scrubbing",
    "/guides/team-playbook",
    "/guides/test-untrusted-repo-safely",
    "/guides/airgap-vs-e2b",
    "/guides/stop-claude-leaking-aws-credentials",
    "/guides/free-mcp-sandbox-claude-cursor",
    "/guides/sandbox-cost",
    "/guides/firecracker-vs-mcp-servers",
    "/guides/cursor-claude-mcp-injection-scanner",
    "/guides/best-mcp-servers-code-sandbox-2026",
    "/guides/security-mcp-servers-cursor-claude-code-2026",
    "/guides/airgap-vs-daytona-vs-modal-vs-e2b",
    "/guides/cursor-claude-shared-linux-sandbox-windows",
    "/guides/airgap-vs-docker-vs-kata-containers",
    "/guides/zero-trust-ai-agent-security-small-team",
    "/guides/run-untrusted-ai-code-without-exposing-cloud-credentials",
    "/guides/audit-ai-agent-code-before-running",
    "/guides/docker-vs-firecracker-ai-agent-prompt-injection",
    "/guides/alternatives-to-e2b-daytona-claude-code-sandbox",
    "/guides/run-claude-code-dangerously-skip-permissions-safely",
    "/guides/test-ai-generated-pull-requests-safely-open-source",
    "/guides/stop-npm-postinstall-supply-chain-attacks-coding-agents",
    "/guides/isolate-client-secrets-freelance-agencies-coding-agents",
    "/guides/can-coding-agents-read-env-files",
    "/guides/npm-test-ignore-scripts",
    "/guides/git-worktrees-share-ports",
    "/guides/claude-code-sandbox",
    "/guides/free-cloud-sandboxes-ai-agents",
    "/guides/what-install-scripts-change",
    "/about",
    "/contact",
    "/privacy",
    "/terms",
    "/conditions",
  ],
};

const AGENT_USER_AGENTS = /\b(ChatGPT-User|Claude-User|Perplexity-User|MistralAI-User|DuckAssistBot|Google-Agent|Gemini-User|meta-externalfetcher)\b/i;

function quality(accept: string, types: string[]) {
  let best = 0;
  let order = Infinity;
  accept.split(",").forEach((part, i) => {
    const [type, ...params] = part.trim().toLowerCase().split(";");
    if (!types.includes(type.trim())) return;
    const q = params.map((p) => p.trim()).find((p) => p.startsWith("q="));
    const value = q ? Number(q.slice(2)) || 0 : 1;
    if (value > best) [best, order] = [value, i];
  });
  return { q: best, order };
}

export function prefersMarkdown(request: Request) {
  if (AGENT_USER_AGENTS.test(request.headers.get("user-agent") ?? "")) return true;
  const accept = request.headers.get("accept") ?? "";
  const md = quality(accept, ["text/markdown", "text/x-markdown"]);
  const html = quality(accept, ["text/html", "application/xhtml+xml"]);
  return md.q > 0 && (md.q > html.q || (md.q === html.q && md.order < html.order));
}

export function markdownPath(pathname: string) {
  const path = pathname.replace(/\/+$/, "") || "/";
  return path === "/" ? "/index.md" : `${path}.md`;
}

export default function middleware(request: Request) {
  if (request.method !== "GET" && request.method !== "HEAD") return;
  if (!prefersMarkdown(request)) return;
  const url = new URL(request.url);
  return new Response(null, { headers: { "x-middleware-rewrite": new URL(markdownPath(url.pathname), url).toString() } });
}
