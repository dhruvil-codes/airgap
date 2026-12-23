import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

const git = (...args) => execFileSync("git", args, { encoding: "utf8" }).trim();
const repo = git("rev-parse", "--show-toplevel");
const dir = mkdtempSync(join(tmpdir(), "worktree-ports-"));
const bare = join(dir, "repo.git");
const servers = [];
function worktree(label) {
  const path = join(dir, label);
  git("-C", bare, "worktree", "add", "-q", "--detach", "--no-checkout", path, "HEAD");
  const marker = join(path, "revision.txt");
  writeFileSync(marker, label);
  const server = createServer((req, res) => res.end(readFileSync(marker)));
  servers.push(server);
  return server;
}
async function listen(server, port = 0) {
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  return server.address().port;
}
async function check(expected, port) {
  const response = await fetch(`http://127.0.0.1:${port}/health`);
  const received = await response.text();
  return { expected, port, status: response.status, received,
    statusOnly: response.status === 200, guarded: response.status === 200 && received === expected };
}

try {
  git("clone", "-q", "--bare", "--no-local", "--depth=1", "--no-tags", repo, bare);
  const a = worktree("A");
  const b = worktree("B");
  const portA = await listen(a);
  let conflict;
  try {
    await listen(b, portA);
  } catch (error) {
    conflict = error.code;
  }
  assert.equal(conflict, "EADDRINUSE");
  const wrong = await check("B", portA);
  const portB = await listen(b);
  assert.notEqual(portA, portB);
  const trials = [wrong, await check("A", portA), await check("B", portB)];
  assert.deepEqual(trials.map(t => t.statusOnly), [true, true, true]);
  assert.deepEqual(trials.map(t => t.received), ["A", "A", "B"]);
  assert.deepEqual(trials.map(t => t.guarded), [false, true, true]);
  console.log(JSON.stringify({ os: process.platform, node: process.version, git: git("--version"), conflict, trials }));
} finally {
  for (const server of servers) server.close();
  rmSync(dir, { recursive: true });
}
