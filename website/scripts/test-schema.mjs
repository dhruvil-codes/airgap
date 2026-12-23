import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";

const knowledge = JSON.parse(readFileSync(new URL("../dist/agent/knowledge.json", import.meta.url)));
const cwd = mkdtempSync(join(tmpdir(), "airgap-schema-"));
const child = spawn(resolve(process.argv[2]), ["--mcp"], {
  cwd, timeout: 30000, stdio: ["pipe", "pipe", "inherit"],
  env: { HOME: cwd, USERPROFILE: cwd, PATH: process.env.PATH, SystemRoot: process.env.SystemRoot },
});
const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
async function request(id, method, params) {
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
  if (id === undefined) return;
  const reply = JSON.parse((await lines.next()).value);
  assert.equal(reply.id, id);
  assert.ok(reply.result && !reply.result.isError, method);
  return reply.result;
}

// The site documents non-null inputs. Rust also accepts null for optional fields.
function types(schema, root) {
  if (schema.$ref) return types(root.$defs[schema.$ref.split("/").at(-1)], root);
  const variants = schema.oneOf ?? schema.anyOf;
  if (variants) return variants.flatMap(s => types(s, root));
  if (schema.enum) return schema.enum.map(v => typeof v);
  if (schema.const !== undefined) return [typeof schema.const];
  return [schema.type].flat().filter(t => t !== "null");
}
function contract(tools) {
  return Object.fromEntries(tools.map(({ name, inputSchema: schema }) => [name, {
    required: [...(schema.required ?? [])].sort(),
    properties: Object.fromEntries(Object.entries(schema.properties ?? {}).map(([key, prop]) =>
      [key, [...new Set(types(prop, schema))].sort()])),
  }]));
}

try {
  const { serverInfo } = await request(1, "initialize", {
    protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "website-check", version: "1" },
  });
  assert.equal(serverInfo.version, knowledge.site.version);
  await request(undefined, "notifications/initialized", {});
  const { tools } = await request(2, "tools/list", {});
  assert.deepEqual(contract(knowledge.tools), contract(tools));
  const { structuredContent: config } = await request(3, "tools/call", { name: "airgap_config_check", arguments: {} });
  assert.deepEqual(knowledge.backends.map(b => b.id).sort(), config.supported_backends.sort());
  assert.equal(knowledge.defaultBackend, config.active_backend);
  console.log(`Matched ${tools.length} tool inputs and ${knowledge.backends.length} backends to airgap ${serverInfo.version}`);
} finally {
  child.stdin.end();
  child.kill();
  rmSync(cwd, { recursive: true, force: true });
}
