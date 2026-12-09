import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  VERSION_TARGETS,
  bumpVersions,
  checkVersions,
  readCargoVersion,
  validateVersion,
} from "./bump-version.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function copyVersionFilesToTemp() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "airgap-bump-test-"));
  for (const target of VERSION_TARGETS) {
    const src = path.join(REPO_ROOT, target.file);
    const dst = path.join(tmpDir, target.file);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(src, dst);
  }
  return tmpDir;
}

test("repository version files are all in sync with Cargo.toml", () => {
  const cargoVersion = readCargoVersion(REPO_ROOT);
  const result = checkVersions(REPO_ROOT, cargoVersion);
  assert.equal(result.ok, true, JSON.stringify(result.mismatches, null, 2));
});

test("bumpVersions updates every tracked file and passes checkVersions", () => {
  const tmpDir = copyVersionFilesToTemp();
  try {
    const res = bumpVersions(tmpDir, "9.8.7");
    assert.equal(res.updated.length, VERSION_TARGETS.length);
    const check = checkVersions(tmpDir);
    assert.equal(check.expected, "9.8.7");
    assert.equal(check.ok, true, JSON.stringify(check.mismatches, null, 2));

    // Second bump to the same version is a no-op
    const repeat = bumpVersions(tmpDir, "9.8.7");
    assert.equal(repeat.updated.length, 0);
    assert.equal(repeat.unchanged.length, VERSION_TARGETS.length);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("dry-run leaves files untouched", () => {
  const tmpDir = copyVersionFilesToTemp();
  try {
    const before = readCargoVersion(tmpDir);
    const res = bumpVersions(tmpDir, "9.8.7", { dryRun: true });
    assert.equal(res.updated.length, VERSION_TARGETS.length);
    assert.equal(readCargoVersion(tmpDir), before);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("checkVersions detects a single drifted file", () => {
  const tmpDir = copyVersionFilesToTemp();
  try {
    const serverPath = path.join(tmpDir, "server.json");
    const serverText = fs.readFileSync(serverPath, "utf8");
    fs.writeFileSync(serverPath, serverText.replace(/"version": "[^"]+"/, '"version": "0.0.1"'));
    const check = checkVersions(tmpDir);
    assert.equal(check.ok, false);
    assert.ok(check.mismatches.some((m) => m.file === "server.json" && m.found === "0.0.1"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("validateVersion rejects non-semver strings", () => {
  assert.throws(() => validateVersion("v0.4.0"));
  assert.throws(() => validateVersion("0.4"));
  assert.throws(() => validateVersion("latest"));
  assert.doesNotThrow(() => validateVersion("0.4.0"));
  assert.doesNotThrow(() => validateVersion("0.4.0-rc.1"));
});
