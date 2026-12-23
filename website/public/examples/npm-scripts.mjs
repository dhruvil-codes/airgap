import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const cwd = mkdtempSync(join(tmpdir(), "npm-scripts-"));
const write = (name, value) => writeFileSync(join(cwd, name), value);
const read = name => readFileSync(join(cwd, name), "utf8");
function npm(args, expected = 0) {
  const result = spawnSync("npm", args, {
    cwd, encoding: "utf8",
    env: { PATH: process.env.PATH, HOME: cwd, npm_config_offline: "true",
      npm_config_audit: "false", npm_config_fund: "false", npm_config_globalconfig: join(cwd, "empty") },
  });
  if (result.error) throw result.error;
  assert.equal(result.status, expected, result.stderr || result.stdout);
  return result;
}

try {
  const hooks = ["postinstall", "pretest", "test", "posttest"];
  const scripts = Object.fromEntries(hooks.map(name => [name, "node marker.cjs"]));
  write("package.json", JSON.stringify({ name: "sample", version: "1.0.0", scripts }));
  write("marker.cjs", `
    const fs = require("node:fs");
    const event = process.env.npm_lifecycle_event;
    fs.appendFileSync("events", event + "\\n");
    if (event === "pretest") fs.copyFileSync("source", "build");
    if (event === "test") {
      const value = fs.readFileSync("build", "utf8");
      fs.writeFileSync("tested", value);
      if (value !== "A") process.exitCode = 1;
    }
  `);
  const version = npm(["--version"]).stdout.trim();
  npm(["install", "--package-lock-only", "--ignore-scripts"]);
  const trials = [];
  for (const [source, mode] of [["A", "default"], ["B", "default"], ["B", "ci only"],
    ["B", "both commands"], ["B", "project config"]]) {
    write("source", source);
    write("build", "A");
    write("events", "");
    write("tested", "");
    write(".npmrc", mode === "project config" ? "ignore-scripts=true\n" : "");
    const both = mode === "both commands";
    const ci = npm(both || mode === "ci only" ? ["ci", "--ignore-scripts"] : ["ci"]);
    const skipHooks = both || mode === "project config";
    const test = npm(both ? ["test", "--ignore-scripts"] : ["test"], source === "B" && !skipHooks ? 1 : 0);
    const events = read("events").trim().split("\n");
    const tested = read("tested");
    assert.equal(tested, skipHooks ? "A" : source);
    assert.deepEqual(events, skipHooks ? ["test"] : hooks.slice(mode === "ci only" ? 1 : 0, test.status ? 3 : 4));
    trials.push({ source, mode, ciExit: ci.status, events, tested, testExit: test.status });
  }
  console.log(JSON.stringify({ os: process.platform, node: process.version, npm: version, trials }));
} finally {
  rmSync(cwd, { recursive: true });
}
