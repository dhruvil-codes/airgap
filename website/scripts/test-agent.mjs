// Checks the agent-facing surface against the built site: run after `npm run build`.
// Calls the real Vercel function handler and middleware in-process, with static files served from dist/.
import assert from "node:assert/strict";
import { readFile, stat } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { handle } from "../api/router.ts";
import middleware, { markdownPath } from "../middleware.ts";

const site = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const dist = join(site, "dist");
const O = "https://www.useairgap.dev";
const readDist = (p) => readFile(join(dist, decodeURIComponent(p)), "utf8");
const exists = (p) => stat(p).then(() => true, () => false);

// Same-origin fetches from the function (data files, MCP resources/read) are served from dist/.
globalThis.fetch = async (input) => {
  const url = new URL(String(input instanceof Request ? input.url : input), O);
  if (url.origin !== O) throw new Error(`unexpected fetch ${url}`);
  try {
    return new Response(await readDist(url.pathname), { status: 200 });
  } catch {
    return new Response("not found", { status: 404 });
  }
};

let passed = 0;
const failures = [];
async function test(name, fn) {
  try {
    await fn();
    passed++;
  } catch (err) {
    failures.push(`${name}: ${err.message}`);
  }
}
const call = (path, init = {}) => handle(new Request(new URL(path, O), init));
const rpc = (route, body, headers = {}) => call(`/api/router?route=${route}`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers }, body: JSON.stringify(body) });
const isJsonError = async (res, status) => {
  assert.equal(res.status, status);
  assert.match(res.headers.get("content-type"), /application\/json/);
  const body = await res.json();
  assert.equal(typeof body.error?.code, "string");
  assert.equal(typeof body.error?.message, "string");
};

// ---------- REST ----------
await test("every guide links to the setup steps", async () => {
  const k = JSON.parse(await readDist("/agent/knowledge.json"));
  const guides = k.pages.filter(p => p.path.startsWith("/guides/"));
  assert.ok(guides.length > 0);
  for (const guide of guides) {
    const html = await readDist(`${guide.path}/index.html`);
    assert.match(html, /<aside class="gd-cta"[^>]*>[^]*?href="\/#setup"[^]*?<\/aside>/, guide.path);
  }
});
await test("backend comparison covers local, hosted and SSH modes", async () => {
  const path = "/api/v1/backends";
  const index = await (await call("/api/v1")).json();
  assert.ok(index.endpoints.some(e => e.path === path && e.method === "GET"));
  assert.ok(JSON.parse(await readDist("/openapi.json")).paths[path].get);
  const { backends, defaultBackend } = await (await call(`/api/router?route=${path}`)).json();
  assert.equal(defaultBackend, "none");
  const byId = Object.fromEntries(backends.map(b => [b.id, b]));
  assert.deepEqual(Object.keys(byId).sort(), ["agentbox", "apple", "blaxel", "daytona", "docker", "e2b", "instabox", "podman", "runloop", "ssh", "vercel"]);
  assert.deepEqual(byId.agentbox.network, ["open"]);
  assert.deepEqual(byId.docker.network, ["open", "none"]);
  assert.match(byId.docker.isolation, /shared kernel/i);
  assert.deepEqual(byId.e2b.network, ["open", "none", "allow"]);
  assert.equal(byId.ssh.direct.isolation, "none");
  assert.deepEqual(byId.ssh.direct.network, ["open"]);
  assert.equal(byId.runloop.lockAfterSetup, false);
  assert.equal(byId.vercel.lockAfterSetup, true);
  assert.ok(backends.every(b => b.credentials && b.isolation));
  const { summary } = await (await call("/ask?query=which+backends+support+network+none")).json();
  assert.match(summary.text, /SSH direct/);
  assert.match(summary.text, /\/api\/v1\/backends/);
  await isJsonError(await call(path, { method: "POST" }), 405);
});
await test("GET /api/v1 lists endpoints", async () => {
  const res = await call("/api/router?route=/api/v1");
  assert.equal(res.status, 200);
  assert.ok((await res.json()).endpoints.length >= 6);
});
await test("GET /api/v1/health", async () => assert.equal((await (await call("/api/router?route=/api/v1/health")).json()).status, "ok"));
await test("GET /api/v1/tools returns all 12 tools with schemas", async () => {
  const { tools } = await (await call("/api/router?route=/api/v1/tools")).json();
  assert.equal(tools.length, 12);
  assert.deepEqual(tools.find(t => t.name === "airgap_sandbox_read").inputSchema.required, ["sandbox_id"]);
  assert.ok(tools.find(t => t.name === "airgap_audit_diff").inputSchema.properties.diff);
  for (const t of tools) assert.equal(t.inputSchema.type, "object");
});
await test("GET /api/v1/tools/{name}", async () => assert.equal((await (await call("/api/router?route=/api/v1/tools/airgap_verify_pr")).json()).name, "airgap_verify_pr"));
await test("unknown tool is a JSON 404", async () => isJsonError(await call("/api/router?route=/api/v1/tools/nope"), 404));
await test("unknown API path is a JSON 404", async () => isJsonError(await call("/api/router?route=/api/does-not-exist"), 404));
await test("writes to the API are a JSON 405", async () => isJsonError(await call("/api/router?route=/api/v1/tools", { method: "POST", body: "{}" }), 405));
await test("search without q is a JSON 400", async () => isJsonError(await call("/api/router?route=/api/v1/search"), 400));
await test("search finds PR verification docs", async () => {
  const { results } = await (await call("/api/router?route=/api/v1/search&q=verify%20a%20github%20pull%20request")).json();
  assert.ok(results.length > 0);
  assert.ok(results.slice(0, 3).some((r) => /verify_pr|pull request|PR/i.test(r.section + r.text)), JSON.stringify(results.slice(0, 3).map((r) => r.section)));
  for (const r of results) assert.equal(new URL(r.url).origin, O);
});
await test("install and setup lookups", async () => {
  const win = await (await call("/api/router?route=/api/v1/install&platform=windows")).json();
  assert.match(win.install[0].command, /install\.ps1/);
  const npm = await (await call("/api/router?route=/api/v1/install&platform=npm")).json();
  assert.equal(npm.install[0].command, "npx -y airgap-mcp");
  assert.match(npm.next[0], /^npx -y airgap-mcp setup/);
  assert.equal(npm.next[1], "npx -y airgap-mcp doctor --offline");
  await isJsonError(await call("/api/router?route=/api/v1/install&platform=amiga"), 404);
  const cursor = await (await call("/api/router?route=/api/v1/setup&client=cursor")).json();
  assert.equal(cursor.setup[0].command, "airgap setup --cursor --yes");
  const other = await (await call("/api/router?route=/api/v1/setup&client=other")).json();
  assert.equal(other.setup[0].config.mcpServers.airgap.command, "npx");
  assert.deepEqual(other.setup[0].config.mcpServers.airgap.args, ["-y", "airgap-mcp"]);
});
await test("CORS preflight", async () => {
  const res = await call("/api/router?route=/mcp", { method: "OPTIONS" });
  assert.equal(res.status, 204);
  assert.equal(res.headers.get("access-control-allow-origin"), "*");
});

// ---------- NLWeb /ask ----------
await test("site-qualified product questions distinguish sandbox commands from PR verification", async () => {
  for (const query of ["what is the airgap MCP server (useairgap.dev)", "What is airgap-mcp at www.useairgap.dev?"]) {
    const { summary } = await (await call(`/ask?query=${encodeURIComponent(query)}`)).json();
    assert.match(summary.text.split("\n")[0], /airgap_verify_pr.*airgap_sandbox_run.*without/i);
  }
});
await test("software costs and provider billing lead pricing and E2B answers", async () => {
  for (const query of ["how much does the airgap MCP server cost", "airgap MCP server vs E2B", "Is airgap free?"]) {
    const { summary } = await (await call(`/ask?query=${encodeURIComponent(query)}`)).json();
    const opening = summary.text.split("\n")[0];
    assert.match(opening, /free/i, query);
    assert.match(opening, /E2B.*bill|bill.*E2B/i, query);
  }
});
await test("product questions distinguish the MCP server from execution and PR checks", async () => {
  const body = await (await call("/ask?query=What+is+the+airgap+MCP+server%3F")).json();
  const opening = body.summary.text.split("\n")[0];
  assert.match(opening, /Model Context Protocol/);
  assert.match(opening, /airgap_verify_pr/);
  assert.match(opening, /airgap_sandbox_run/);
});
await test("comparisons return evidence before client setup instructions", async () => {
  for (const [query, slug, fact] of [
    ["Firecracker vs MCP servers for Claude Code", "firecracker-vs-mcp-servers", /guest kernel/i],
    ["airgap MCP server vs E2B", "airgap-vs-e2b", /E2B_API_KEY|AIRGAP_SANDBOX_BACKEND=e2b/],
    ["Docker vs Firecracker for AI agents and prompt injection", "docker-vs-firecracker-ai-agent-prompt-injection", /neither/i],
  ]) {
    const body = await (await call(`/ask?query=${encodeURIComponent(query)}`)).json();
    assert.equal(body.results[0].url.split("#")[0], `${O}/guides/${slug}`);
    assert.match(body.summary.text.slice(0, 360), fact, query);
  }
  const setup = await (await call("/ask?query=How+do+I+configure+VS+Code%3F")).json();
  assert.match(setup.summary.text, /airgap setup --vscode/);
});
await test("a client or tool name does not override a specific question", async () => {
  for (const query of [
    "How can Claude Code builds protect AWS credentials?",
    "Can Cursor check prompt injection before execution?",
    "Do Claude MCP servers have a free tier?",
    "What tools help small teams with secret scrubbing?",
  ]) {
    const { summary } = await (await call(`/ask?query=${encodeURIComponent(query)}`)).json();
    assert.match(summary.text, /^From the airgap docs:/, query);
    assert.match(summary.text.slice(0, 500), /https:\/\/www\.useairgap\.dev\/(guides|docs|pricing)/, query);
  }
  const client = await (await call("/ask?query=Cursor")).json();
  assert.match(client.summary.text, /airgap setup --cursor/);
});
await test("laptop-boundary study artifacts and citations are present in J1, J4 and J6 guides", async () => {
  assert.ok(await exists(join(dist, "/examples/laptop-boundary.json")));
  assert.ok(await exists(join(dist, "/examples/laptop-boundary.mjs")));
  const data = JSON.parse(await readDist("/examples/laptop-boundary.json"));
  assert.equal(data.fixtures.real_credentials_used, false);
  assert.ok(data.rows.some((r) => r.id === "remote-one-file" && r.saw_public_marker === true && r.saw_host_marker === false));
  assert.ok(data.rows.some((r) => r.id === "remote-positive-control" && r.saw_public_marker === true && r.saw_host_marker === true));
  assert.ok(data.rows.some((r) => r.status === "untested"));
  for (const slug of [
    "firecracker-vs-mcp-servers",
    "zero-trust-ai-agent-security-small-team",
    "run-untrusted-ai-code-without-exposing-cloud-credentials",
  ]) {
    for (const suffix of [".md", "/index.html"]) {
      const page = await readDist(`/guides/${slug}${suffix}`);
      assert.ok(page.includes("/examples/laptop-boundary.json"), `${slug}${suffix}`);
    }
  }
});
await test("Docker vs Kata comparison separates PR checks from standalone runs and local Docker", async () => {
  for (const suffix of [".md", "/index.html"]) {
    const page = await readDist(`/guides/airgap-vs-docker-vs-kata-containers${suffix}`);
    assert.match(page, /airgap_verify_pr/);
    assert.match(page, /airgap_sandbox_run/);
    assert.match(page, /GMI MaaS/i);
    assert.match(page, /What checks the input/i);
    assert.match(page, /Where does the process run/i);
    assert.doesNotMatch(page, /four sequential gates/i);
    assert.doesNotMatch(page, /~50.?200 ms|~500 ms.?1\.5 s|~60.?120 MiB/i);
  }
  const { results, summary } = await (await call("/ask?query=airgap+vs+Docker+vs+Kata+Containers")).json();
  assert.equal(results[0].url.split("#")[0], `${O}/guides/airgap-vs-docker-vs-kata-containers`);
  assert.match(summary.text, /airgap_verify_pr/);
});
await test("team and cloud credential guides cite reproducible evidence in both formats", async () => {
  for (const [slug, evidence] of [
    ["zero-trust-ai-agent-security-small-team", "/examples/manifest-check.jsonl"],
    ["run-untrusted-ai-code-without-exposing-cloud-credentials", "/workspace-study/results.json"],
  ]) {
    assert.ok(await exists(join(dist, evidence)), evidence);
    for (const suffix of [".md", "/index.html"]) {
      const page = await readDist(`/guides/${slug}${suffix}`);
      assert.ok(page.includes(evidence), `${slug}${suffix}`);
      assert.match(page, /airgap_verify_pr/);
      assert.match(page, /airgap_sandbox_run/);
    }
  }
});
await test("GET /ask returns NLWeb JSON with schema.org results", async () => {
  const res = await call("/api/router?route=/ask&query=what%20does%20airgap%20send%20to%20the%20cloud&streaming=false");
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(typeof body.query_id, "string");
  assert.ok(body.results.length > 0);
  for (const r of body.results) {
    assert.ok(r.url && r.name && r.site);
    assert.equal(r.schema_object["@type"], "TechArticle");
  }
});
await test("POST /ask", async () => {
  const res = await rpc("/ask", { query: "how do I install airgap on windows" }, { accept: "application/json" });
  const body = await res.json();
  assert.ok(body.results.length > 0);
  assert.match(body.summary.text, /install\.ps1/);
});
await test("GET /ask?streaming=true streams SSE", async () => {
  const res = await call("/api/router?route=/ask&query=secret%20redaction&streaming=true");
  assert.match(res.headers.get("content-type"), /text\/event-stream/);
  const body = await res.text();
  assert.match(body, /^event: start\ndata: /);
  assert.match(body, /event: result\ndata: /);
  assert.match(body, /event: complete\ndata: .*\n\n$/);
});
await test("POST /ask with Accept: text/event-stream streams", async () => {
  const res = await call("/api/router?route=/ask", { method: "POST", headers: { accept: "text/event-stream", "content-type": "application/json" }, body: JSON.stringify({ query: "sandbox limits" }) });
  assert.match(res.headers.get("content-type"), /text\/event-stream/);
});
await test("/ask without a query is a JSON 400", async () => isJsonError(await call("/api/router?route=/ask"), 400));

// ---------- MCP ----------
await test("MCP initialize negotiates a version", async () => {
  const res = await rpc("/mcp", { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } });
  const { result } = await res.json();
  assert.equal(result.protocolVersion, "2025-06-18");
  assert.equal(result.serverInfo.name, "airgap-docs");
  assert.ok(result.capabilities.tools);
  const unknown = await (await rpc("/mcp", { jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "1999-01-01" } })).json();
  assert.equal(unknown.result.protocolVersion, "2025-11-25");
});
await test("MCP notification gets 202 with no body", async () => {
  const res = await rpc("/mcp", { jsonrpc: "2.0", method: "notifications/initialized" });
  assert.equal(res.status, 202);
  assert.equal(await res.text(), "");
});
await test("MCP tools/list and every tool call", async () => {
  const { result } = await (await rpc("/mcp", { jsonrpc: "2.0", id: 3, method: "tools/list" })).json();
  const names = result.tools.map((t) => t.name);
  assert.deepEqual(names, ["ask", "search_docs", "list_airgap_tools", "get_install_instructions", "get_client_setup"]);
  for (const t of result.tools) assert.equal(t.annotations.readOnlyHint, true);
  const calls = {
    ask: { query: "which tool tests a local patch" },
    search_docs: { query: "receipts", limit: 3 },
    list_airgap_tools: {},
    get_install_instructions: { platform: "macos" },
    get_client_setup: { client: "claude-code" },
  };
  for (const [name, args] of Object.entries(calls)) {
    const out = await (await rpc("/mcp", { jsonrpc: "2.0", id: name, method: "tools/call", params: { name, arguments: args } })).json();
    assert.equal(out.result.isError, false, `${name}: ${JSON.stringify(out)}`);
    assert.ok(out.result.content[0].text.length > 20, name);
  }
  const ask = await (await rpc("/mcp", { jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "ask", arguments: { query: "which tool tests a local patch" } } })).json();
  assert.match(ask.result.content[0].text, /airgap_verify_patch/);
});
await test("MCP errors", async () => {
  const bad = await (await rpc("/mcp", { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "rm_rf" } })).json();
  assert.equal(bad.error.code, -32602);
  const missing = await (await rpc("/mcp", { jsonrpc: "2.0", id: 5, method: "nope" })).json();
  assert.equal(missing.error.code, -32601);
  const parse = await call("/api/router?route=/mcp", { method: "POST", headers: { "content-type": "application/json" }, body: "{" });
  assert.equal((await parse.json()).error.code, -32700);
  const get = await call("/api/router?route=/mcp");
  assert.equal(get.status, 405);
});
await test("MCP batch and resources", async () => {
  const out = await (await rpc("/mcp", [{ jsonrpc: "2.0", id: 1, method: "ping" }, { jsonrpc: "2.0", method: "notifications/initialized" }, { jsonrpc: "2.0", id: 2, method: "resources/list" }])).json();
  assert.equal(out.length, 2);
  const uri = out[1].result.resources[0].uri;
  const read = await (await rpc("/mcp", { jsonrpc: "2.0", id: 3, method: "resources/read", params: { uri } })).json();
  assert.match(read.result.contents[0].text, /^# airgap/);
  const outside = await (await rpc("/mcp", { jsonrpc: "2.0", id: 4, method: "resources/read", params: { uri: "https://evil.example/x.md" } })).json();
  assert.equal(outside.error.code, -32002);
});

// ---------- A2A ----------
await test("A2A SendMessage (v1.0)", async () => {
  const out = await (await rpc("/a2a", { jsonrpc: "2.0", id: 1, method: "SendMessage", params: { message: { messageId: "m1", role: "ROLE_USER", parts: [{ text: "how do I set up airgap for cursor?" }] } } })).json();
  assert.equal(out.result.message.role, "ROLE_AGENT");
  assert.match(out.result.message.parts[0].text, /airgap setup --cursor/);
});
await test("A2A message/send (v0.3)", async () => {
  const out = await (await rpc("/a2a", { jsonrpc: "2.0", id: 2, method: "message/send", params: { message: { kind: "message", messageId: "m2", role: "user", parts: [{ kind: "text", text: "does airgap send my files to the cloud" }] } } })).json();
  assert.equal(out.result.kind, "message");
  assert.equal(out.result.parts[0].kind, "text");
});
await test("A2A unsupported methods", async () => {
  assert.equal((await (await rpc("/a2a", { jsonrpc: "2.0", id: 3, method: "tasks/get", params: { id: "x" } })).json()).error.code, -32001);
  assert.equal((await (await rpc("/a2a", { jsonrpc: "2.0", id: 4, method: "message/stream", params: {} })).json()).error.code, -32004);
});

// ---------- 404s ----------
await test("unknown page as Markdown for agents", async () => {
  const res = await call("/api/router?route=/__not_found/nope", { headers: { accept: "text/markdown" } });
  assert.equal(res.status, 404);
  assert.match(res.headers.get("content-type"), /text\/markdown/);
  assert.match(await res.text(), /^---\ntitle: Page not found/);
  await isJsonError(await call("/api/router?route=/__not_found/nope", { headers: { accept: "application/json" } }), 404);
});

// ---------- middleware ----------
const mw = (path, headers) => middleware(new Request(new URL(path, O), { headers }));
await test("middleware serves Markdown to user agents and Markdown Accept", async () => {
  assert.equal(mw("/", { "user-agent": "Mozilla/5.0 (compatible; Claude-User/1.0)" })?.headers.get("x-middleware-rewrite"), `${O}/index.md`);
  assert.equal(mw("/docs", { "user-agent": "Mozilla/5.0 ChatGPT-User/1.0" })?.headers.get("x-middleware-rewrite"), `${O}/docs.md`);
  assert.equal(mw("/guides/", { "user-agent": "Perplexity-User/1.0" })?.headers.get("x-middleware-rewrite"), `${O}/guides.md`);
  assert.equal(mw("/terms", { accept: "text/markdown, text/html;q=0.8" })?.headers.get("x-middleware-rewrite"), `${O}/terms.md`);
  assert.equal(mw("/", { accept: "text/html,application/xhtml+xml,*/*;q=0.8", "user-agent": "Mozilla/5.0 Chrome/140" }), undefined);
  assert.equal(mw("/", { "user-agent": "Googlebot/2.1", accept: "text/html" }), undefined);
  assert.equal(mw("/", { accept: "text/html, text/markdown;q=0.5" }), undefined);
});
await test("middleware serves Markdown for every page", async () => {
  const { config } = await import("../middleware.ts");
  for (const page of JSON.parse(await readDist("/agent/knowledge.json")).pages) assert.ok(config.matcher.includes(page.path), page.path);
});
await test("every middleware path has a Markdown twin", async () => {
  const { config } = await import("../middleware.ts");
  for (const p of config.matcher) assert.ok(await exists(join(dist, markdownPath(p))), markdownPath(p));
});

// ---------- static files ----------
// Drops everything from each "<script" to the next "</script" plus its closing ">".
function withoutScripts(html) {
  const lower = html.toLowerCase();
  let out = "";
  let i = 0;
  for (;;) {
    const start = lower.indexOf("<script", i);
    if (start === -1) return out + html.slice(i);
    out += html.slice(i, start) + " ";
    const close = lower.indexOf("</script", start);
    if (close === -1) return out;
    const end = lower.indexOf(">", close);
    if (end === -1) return out;
    i = end + 1;
  }
}
const knowledge = JSON.parse(await readDist("/agent/knowledge.json"));
await test("reproducible guides expose the experiment and observations to people and agents", async () => {
  const llms = await readDist("/llms.txt");
  const index = await readDist("/guides/index.html");
  for (const [slug, fixture] of [
    ["npm-test-ignore-scripts", "npm-scripts"],
    ["git-worktrees-share-ports", "worktree-ports"],
    ["claude-code-sandbox", "claude-sandbox"],
    ["what-install-scripts-change", "install-scripts"],
    ["stop-npm-postinstall-supply-chain-attacks-coding-agents", "npm-12-scripts"],
  ]) {
    const path = `/guides/${slug}`;
    const page = knowledge.pages.find(p => p.path === path);
    assert.ok(page, path);
    assert.ok(llms.includes(page.markdownUrl) && index.includes(path), slug);
    const results = JSON.parse(await readDist(`/examples/${fixture}.json`));
    assert.ok(results.trials.length >= 1);
    assert.ok((await readDist(`/examples/${fixture}.mjs`)).length);
    for (const format of ["/index.html", ".md"]) {
      const body = await readDist(path + format);
      for (const ext of ["mjs", "json"]) assert.ok(body.includes(`/examples/${fixture}.${ext}`), slug + format);
      assert.ok(body.includes(results.node), `Node version in ${slug}${format}`);
    }
  }
});
await test("homepage metadata distinguishes PR checks from standalone commands", async () => {
  const html = await readDist("/index.html");
  const schema = JSON.parse(html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/)[1]);
  const app = schema["@graph"].find(entry => entry["@type"] === "SoftwareApplication");
  assert.match(app.description, /airgap_verify_pr.*airgap_sandbox_run.*without/i);
  assert.match(app.offers.description, /software.*provider/i);
  for (const key of ["description", "og:description", "twitter:description"]) {
    const description = html.split(`"${key}" content="`)[1].split('"')[0];
    assert.match(description, /PR verification.*standalone/i);
  }
});
await test("pricing snippets distinguish provider costs from an airgap subscription", async () => {
  for (const slug of ["sandbox-cost", "free-mcp-sandbox-claude-cursor", "airgap-vs-daytona-vs-modal-vs-e2b"]) {
    const snippet = (await readDist(`/guides/${slug}.md`)).slice(0, 650);
    assert.doesNotMatch(snippet, /under \$10|\$100 (?:free |Hobby )?credit/i);
    assert.match(snippet, /provider/i);
  }
});
await test("pages are prerendered with real content and per-page heads", async () => {
  for (const page of knowledge.pages) {
    const html = await readDist(page.path === "/" ? "/index.html" : `${page.path}/index.html`);
    const root = html.split('<div id="root">')[1].split("</body>")[0];
    // Only measures visible text length; stray angle brackets are dropped rather than sanitized.
    const text = withoutScripts(root).replace(/<[^>]*>/g, " ").replace(/[<>]/g, " ").replace(/\s+/g, " ");
    assert.ok(text.length > 1500, `${page.path}: only ${text.length} chars of text`);
    assert.ok(html.includes(`<title>${page.title.replace(/&/g, "&amp;")}</title>`), `${page.path}: title`);
    assert.ok(html.includes(`<link rel="canonical" href="${page.url}"`), `${page.path}: canonical`);
    assert.ok(root.includes('href="/docs"'), `${page.path}: links to /docs`);
    for (const m of html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)) JSON.parse(m[1]);
  }
  const nf = await readDist("/404.html");
  assert.match(nf, /noindex/);
  assert.match(nf, /Page not found/);
});
await test("homepage JSON-LD has sameAs and keywords", async () => {
  const html = await readDist("/index.html");
  const ld = JSON.parse(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/.exec(html)[1]);
  const app = ld["@graph"].find((n) => n["@type"] === "SoftwareApplication");
  for (const url of ["https://github.com/dhruvil-codes/airgap", "https://mcpservers.org/servers/dhruvil-codes/airgap"]) {
    assert.ok(app.sameAs.some((entry) => entry === url), url);
  }
  assert.match(html, /<meta name="keywords"/);
  assert.match(html, /rel="ard"/);
});
await test("discovery documents", async () => {
  const card = JSON.parse(await readDist("/.well-known/agent-card.json"));
  for (const k of ["name", "description", "version", "supportedInterfaces", "capabilities", "defaultInputModes", "defaultOutputModes", "skills"]) assert.ok(card[k] !== undefined, `agent-card.${k}`);
  for (const s of card.skills) assert.ok(s.id && s.name && s.description && s.tags.length, "skill fields");
  const mcp = JSON.parse(await readDist("/.well-known/mcp.json"));
  assert.ok(mcp.name && mcp.description.length <= 100 && mcp.version);
  assert.equal(mcp.remotes[0].url, `${O}/mcp`);
  const manifest = JSON.parse(await readDist("/.well-known/mcp-manifest.json"));
  assert.ok(manifest.mcp_version && manifest.endpoints[0].url);
  JSON.parse(await readDist("/.well-known/mcp/server-card.json"));
  const ard = JSON.parse(await readDist("/.well-known/ard.json"));
  for (const e of ard.entries) {
    assert.match(e.identifier, /^urn:air:useairgap\.dev:/);
    assert.ok(e.url && e.type && e.displayName);
    const u = new URL(e.url);
    if (u.origin === O) assert.ok(await exists(join(dist, u.pathname)), e.url);
  }
  assert.deepEqual(JSON.parse(await readDist("/.well-known/ai-catalog.json")), ard);
});
await test("OpenAPI spec: every operation has an operationId and is served by the handler", async () => {
  const spec = JSON.parse(await readDist("/openapi.json"));
  assert.equal(spec.openapi, "3.1.0");
  const ids = new Set();
  for (const [path, item] of Object.entries(spec.paths)) {
    for (const [method, op] of Object.entries(item)) {
      assert.ok(op.operationId, `${method} ${path}`);
      assert.ok(!ids.has(op.operationId), `duplicate ${op.operationId}`);
      ids.add(op.operationId);
      const concrete = path.replace("{name}", "airgap_sandbox_run");
      const qs = { "/api/v1/search": "&q=sandbox", "/ask": "&query=sandbox&streaming=false" }[path] ?? "";
      const init = method === "post" ? { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ query: "sandbox" }) } : {};
      const res = await call(`/api/router?route=${concrete}${qs}`, init);
      assert.equal(res.status, 200, `${method.toUpperCase()} ${concrete}`);
    }
  }
});
await test("sitemap URLs all exist in dist", async () => {
  const xml = await readDist("/sitemap.xml");
  const locs = [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => new URL(m[1]).pathname);
  assert.ok(locs.length >= 20);
  for (const p of locs) assert.ok((await exists(join(dist, p))) || (await exists(join(dist, p, "index.html"))), p);
});
await test("Markdown twins have frontmatter and balanced code fences", async () => {
  for (const page of knowledge.pages) {
    const md = await readDist(page.markdown);
    assert.match(md, /^---\ntitle: .+\ndescription: .+/m, page.markdown);
    assert.equal((md.match(/^```/gm) ?? []).length % 2, 0, `${page.markdown}: unbalanced fences`);
  }
});
await test("the setup prompt is shown everywhere and leads to a guide an agent can follow", async () => {
  const guide = await readDist("/agent-setup.md");
  assert.equal(guide, await readFile(join(site, "..", "llms-install.md"), "utf8"));
  const { backends } = knowledge;
  for (const { id } of backends) assert.ok(guide.includes(`| \`${id}\` |`), id);
  assert.match(guide, /airgap_config_check/);
  assert.match(guide, /Never ask for an API key in the chat/);
  // The website copy has no neighbors to resolve a relative link against.
  assert.doesNotMatch(guide, /\]\((?!https:|#)/);
  const prompt = /```text\n(Set up airgap for me\..+)\n```/.exec(await readDist("/index.md"))?.[1];
  assert.ok(prompt?.includes(`${O}/agent-setup.md`));
  for (const file of ["README.md", "npm/README.md"]) assert.ok((await readFile(join(site, "..", file), "utf8")).includes(prompt), file);
  for (const page of ["/index.html", "/docs/index.html", "/guides/agent-install/index.html"]) assert.ok((await readDist(page)).includes(prompt), page);
  assert.ok((await readDist("/llms.txt")).includes(`${O}/agent-setup.md`));
});
await test("llms.txt is well-formed and every link resolves", async () => {
  const llms = await readDist("/llms.txt");
  assert.match(llms, /^# airgap\n\n> /);
  assert.match(llms, /## When to use airgap/);
  assert.ok(llms.split(/[\s()`]+/).some((word) => word === "https://mcpservers.org/servers/dhruvil-codes/airgap"));
  for (const [, href] of llms.matchAll(/\]\((https:\/\/www\.useairgap\.dev[^)]*)\)/g)) {
    const p = new URL(href).pathname;
    const dynamic = /^\/(api\/v1(?:\/.*)?|ask|mcp)$/.test(p);
    if (dynamic) {
      const res = await call(`/api/router?route=${p}${p === "/ask" ? "&query=airgap&streaming=false" : ""}`, p === "/mcp" ? { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }) } : {});
      assert.equal(res.status, 200, href);
    } else assert.ok((await exists(join(dist, p))) || (await exists(join(dist, p, "index.html"))), href);
  }
});
await test("webmcp.js registers working tools from knowledge.json", async () => {
  const html = await readDist("/index.html");
  assert.match(html, /<script src="\/webmcp\.js" defer><\/script>/);
  const src = await readDist("/webmcp.js");
  assert.match(src, /navigator\.modelContext\.registerTool\(/);
  const { runInNewContext } = await import("node:vm");
  const registered = [];
  let assigned = "";
  const done = new Promise((resolve) => {
    const navigator = { modelContext: { registerTool: (t) => { registered.push(t); if (registered.length === 5) resolve(); } } };
    runInNewContext(src, { navigator, fetch: globalThis.fetch, window: { location: { assign: (u) => (assigned = u) } }, console, Object, JSON, Math, Number, String, encodeURIComponent });
  });
  // Relative fetches resolve against the site origin, as they do in the browser.
  await Promise.race([done, new Promise((_, reject) => setTimeout(() => reject(new Error(`registered ${registered.length}/5`)), 3000))]);
  const by = Object.fromEntries(registered.map((t) => [t.name, t]));
  const text = async (name, args) => (await by[name].execute(args)).content[0].text;
  assert.match(await text("airgap_get_install_command", { platform: by.airgap_get_install_command.inputSchema.properties.platform.enum[0] }), /airgap setup/);
  assert.match(await text("airgap_get_install_command", { platform: "npm" }), /npx -y airgap-mcp setup --yes && npx -y airgap-mcp doctor --offline/);
  assert.match(await text("airgap_get_client_setup", { client: "cursor" }), /airgap setup --cursor/);
  assert.equal(JSON.parse(await text("airgap_list_mcp_tools", {})).tools.length, 12);
  assert.ok(JSON.parse(await text("airgap_search_docs", { query: "verify pull request" })).results.length > 0);
  await by.airgap_open_page.execute({ page: "/docs", section: "tools" });
  assert.equal(assigned, "/docs#tools");
  assert.equal((await by.airgap_get_client_setup.execute({ client: "nope" })).isError, true);
});
await test("vercel.json sources have no nested groups (path-to-regexp rejects them)", async () => {
  const vercel = JSON.parse(await readFile(join(site, "vercel.json"), "utf8"));
  for (const r of [...vercel.headers, ...vercel.rewrites]) {
    let depth = 0;
    for (const ch of r.source.replace(/\\./g, "")) {
      if (ch === "(") assert.ok(++depth === 1, r.source);
      else if (ch === ")") depth--;
    }
  }
});
await test("vercel.json rewrites only target the router, regional PostHog capture or real files", async () => {
  const vercel = JSON.parse(await readFile(join(site, "vercel.json"), "utf8"));
  for (const r of vercel.rewrites) {
    if (r.destination.startsWith("/api/router?route=")) continue;
    if (r.source === "/events/us" || r.source === "/events/eu") {
      assert.equal(r.destination, `https://${r.source.slice(-2)}.i.posthog.com/i/v0/e/`);
      continue;
    }
    const page = r.source.match(/^(?:\/[a-z-]+)*\/:page\(([^)]+)\)$/);
    if (page) {
      for (const name of page[1].split("|")) assert.ok(await exists(join(dist, r.destination.replace(":page", name))), `${r.destination} (${name})`);
      continue;
    }
    assert.ok(await exists(join(dist, r.destination)), r.destination);
  }
});

console.log(`${passed} passed, ${failures.length} failed`);
if (failures.length) {
  for (const f of failures) console.log(`FAIL ${f}`);
  process.exit(1);
}
