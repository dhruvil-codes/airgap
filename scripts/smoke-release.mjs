import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { createInterface } from "node:readline";
import launcher from "../npm/lib/launcher.js";

const archive = resolve(process.argv[2]);
const { exe } = launcher.target();
const digest = createHash("sha256").update(readFileSync(archive)).digest("hex");
assert.equal(launcher.parseChecksum(readFileSync(`${archive}.sha256`, "utf8"), basename(archive)), digest);
const tar = launcher.tarCommand();
const members = execFileSync(tar, ["-tf", archive], { encoding: "utf8" }).trim().split(/\r?\n/);
assert.deepEqual(members.sort(), [exe, "LICENSE-APACHE", "LICENSE-MIT"].sort());

async function checkStdio(binary, options) {
  const child = spawn(binary, ["--mcp"], { ...options, stdio: ["pipe", "pipe", "inherit"] });
  const exited = once(child, "exit");
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const send = (id, method, params) =>
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
  async function request(id, method, params) {
    send(id, method, params);
    const reply = JSON.parse((await lines.next()).value);
    assert.equal(reply.id, id);
    assert.ok(reply.result && !reply.result.isError, method);
    return reply.result;
  }
  try {
    const { serverInfo } = await request(1, "initialize", {
      protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "release-smoke", version: "1" },
    });
    assert.equal(serverInfo.name, "airgap");
    assert.equal(serverInfo.version, launcher.VERSION);
    send(undefined, "notifications/initialized", {});
    const { tools } = await request(2, "tools/list", {});
    assert.equal(new Set(tools.map(tool => tool.name)).size, 12);
    const result = await request(3, "tools/call", {
      name: "airgap_redact_secrets", arguments: { raw_text: "API_KEY=example-secret" },
    });
    assert.equal(result.structuredContent.sanitized_text, "API_KEY=[REDACTED]");
    child.stdin.end();
    assert.equal((await exited)[0], 0);
  } finally {
    if (child.exitCode === null) child.kill();
  }
}

const cwd = mkdtempSync(join(tmpdir(), "airgap-release-"));
try {
  execFileSync(tar, ["-xf", archive, "-C", cwd]);
  const binary = join(cwd, exe);
  const env = { HOME: cwd, USERPROFILE: cwd, APPDATA: cwd, LOCALAPPDATA: cwd, CI: "true" };
  for (const key of ["PATH", "SystemRoot", "TEMP", "TMP"]) {
    if (process.env[key]) env[key] = process.env[key];
  }
  const options = { cwd, env, timeout: 30000 };
  const run = (...args) => execFileSync(binary, args, { ...options, encoding: "utf8" });
  assert.equal(run("--version").trim(), `airgap ${launcher.VERSION}`);
  run("selftest");
  run("setup", "--yes");
  await checkStdio(binary, options);
  console.log(`${basename(archive)}: checksum, contents, version, selftest, setup and MCP smoke passed`);
} finally {
  rmSync(cwd, { recursive: true, force: true });
}
