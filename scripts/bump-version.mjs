#!/usr/bin/env node
// Synchronize or verify the airgap release version across all manifests, lockfiles, tests, docs, and website files.
// Usage:
//   node scripts/bump-version.mjs --check
//   node scripts/bump-version.mjs <X.Y.Z> [--dry-run]

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const VER_PAT = "\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.-]+)?";

export const VERSION_TARGETS = [
  {
    file: "Cargo.toml",
    rules: [
      {
        label: "[package] version",
        pattern: new RegExp(`(\\[package\\][\\s\\S]*?\\nversion\\s*=\\s*")(${VER_PAT})(")`),
      },
    ],
  },
  {
    file: "Cargo.lock",
    rules: [
      {
        label: 'airgap [[package]] version',
        pattern: new RegExp(`(\\[\\[package\\]\\]\\r?\\nname\\s*=\\s*"airgap"\\r?\\nversion\\s*=\\s*")(${VER_PAT})(")`),
      },
    ],
  },
  {
    file: "npm/package.json",
    rules: [
      {
        label: "version",
        pattern: new RegExp(`("version"\\s*:\\s*")(${VER_PAT})(")`),
      },
      {
        label: "airgapVersion",
        pattern: new RegExp(`("airgapVersion"\\s*:\\s*")(${VER_PAT})(")`),
      },
    ],
  },
  {
    file: "npm/README.md",
    rules: [
      {
        label: "launcher airgap version",
        pattern: new RegExp(`(installs airgap )(${VER_PAT})(, as recorded in)`),
      },
    ],
  },
  {
    file: "npm/test/launcher.test.js",
    rules: [
      {
        label: "VERSION assertion",
        pattern: new RegExp(`(assert\\.equal\\(VERSION,\\s*")(${VER_PAT})("\\);)`),
      },
    ],
  },
  {
    file: "server.json",
    rules: [
      {
        label: "top-level version",
        pattern: new RegExp(`("version"\\s*:\\s*")(${VER_PAT})(")`),
      },
      {
        label: "packages[0].version",
        pattern: new RegExp(`("identifier"\\s*:\\s*"airgap-mcp",[\\s\\S]*?"version"\\s*:\\s*")(${VER_PAT})(")`),
      },
    ],
  },
  {
    file: "plugin.json",
    rules: [
      {
        label: "version",
        pattern: new RegExp(`("version"\\s*:\\s*")(${VER_PAT})(")`),
      },
    ],
  },
  {
    file: ".claude-plugin/plugin.json",
    rules: [
      {
        label: "version",
        pattern: new RegExp(`("version"\\s*:\\s*")(${VER_PAT})(")`),
      },
    ],
  },
  {
    file: "website/package.json",
    rules: [
      {
        label: "version",
        pattern: new RegExp(`("version"\\s*:\\s*")(${VER_PAT})(")`),
      },
    ],
  },
  {
    file: "website/package-lock.json",
    rules: [
      {
        label: "top-level version",
        pattern: new RegExp(`("name"\\s*:\\s*"airgap-website",\\r?\\n\\s*"version"\\s*:\\s*")(${VER_PAT})(")`),
      },
      {
        label: 'packages[""].version',
        pattern: new RegExp(`("packages"\\s*:\\s*\\{\\r?\\n\\s*""\\s*:\\s*\\{[\\s\\S]*?"version"\\s*:\\s*")(${VER_PAT})(")`),
      },
    ],
  },
  {
    file: "website/index.html",
    rules: [
      {
        label: "softwareVersion",
        pattern: new RegExp(`("softwareVersion"\\s*:\\s*")(${VER_PAT})(")`),
      },
    ],
  },
  {
    file: "website/src/content.ts",
    rules: [
      {
        label: "VERSION constant",
        pattern: new RegExp(`(export const VERSION\\s*=\\s*")(${VER_PAT})(";)`),
      },
      {
        label: "changelog nav description",
        pattern: new RegExp(`(Everything that shipped in v)(${VER_PAT})(")`),
      },
    ],
  },
  {
    file: "website/src/agent/knowledge.ts",
    rules: [
      {
        label: "knowledge.version",
        pattern: new RegExp(`(\\bversion:\\s*")(${VER_PAT})(",)`),
      },
    ],
  },
  {
    file: "website/src/guides/install-prompt.ts",
    rules: [
      {
        label: "install prompt --version check",
        pattern: new RegExp(`("airgap )(${VER_PAT})(" or newer)`),
      },
    ],
  },
  {
    file: "website/src/guides/bodies.tsx",
    rules: [
      {
        label: "guide body minimum version",
        pattern: new RegExp(`(installs airgap )(${VER_PAT})( or newer)`),
      },
    ],
  },
  {
    file: "website/public/index.md",
    rules: [
      {
        label: "frontmatter version",
        pattern: new RegExp(`(\\r?\\nversion:\\s*)(${VER_PAT})(\\r?\\n)`),
      },
    ],
  },
  {
    file: "website/public/llms.txt",
    rules: [
      {
        label: "summary version",
        pattern: new RegExp(`(\\(v)(${VER_PAT})(, MIT OR Apache-2\\.0\\))`),
      },
      {
        label: "agent-install version",
        pattern: new RegExp(`(installs airgap )(${VER_PAT})(\\+)`),
      },
    ],
  },
  {
    file: "docs/hosting.md",
    rules: [
      {
        label: "/healthz example version",
        pattern: new RegExp(`("service":"airgap","version":")(${VER_PAT})(")`),
      },
    ],
  },
];

export function validateVersion(version) {
  if (typeof version !== "string" || !SEMVER_RE.test(version)) {
    throw new Error(`Invalid semver version "${version}". Expected X.Y.Z (optional -prerelease).`);
  }
}

export function readCargoVersion(rootDir) {
  const cargoPath = path.join(rootDir, "Cargo.toml");
  const text = fs.readFileSync(cargoPath, "utf8");
  const match = text.match(VERSION_TARGETS[0].rules[0].pattern);
  if (!match) {
    throw new Error(`Could not find [package] version in ${cargoPath}`);
  }
  return match[2];
}

export function checkVersions(rootDir, expectedVersion = null) {
  const expected = expectedVersion ?? readCargoVersion(rootDir);
  validateVersion(expected);
  const mismatches = [];

  for (const target of VERSION_TARGETS) {
    const absPath = path.join(rootDir, target.file);
    let text;
    try {
      text = fs.readFileSync(absPath, "utf8");
    } catch (err) {
      if (err && err.code === "ENOENT") {
        mismatches.push({ file: target.file, label: "file", expected, found: "<missing>" });
        continue;
      }
      throw err;
    }
    for (const rule of target.rules) {
      const match = text.match(rule.pattern);
      if (!match) {
        mismatches.push({ file: target.file, label: rule.label, expected, found: "<pattern not found>" });
      } else if (match[2] !== expected) {
        mismatches.push({ file: target.file, label: rule.label, expected, found: match[2] });
      }
    }
  }

  return { expected, ok: mismatches.length === 0, mismatches };
}

export function bumpVersions(rootDir, nextVersion, { dryRun = false } = {}) {
  validateVersion(nextVersion);
  const updated = [];
  const unchanged = [];
  const errors = [];

  for (const target of VERSION_TARGETS) {
    const absPath = path.join(rootDir, target.file);
    let original;
    try {
      original = fs.readFileSync(absPath, "utf8");
    } catch (err) {
      if (err && err.code === "ENOENT") {
        errors.push(`${target.file}: file not found`);
        continue;
      }
      throw err;
    }
    let current = original;
    let fileOk = true;

    for (const rule of target.rules) {
      const match = current.match(rule.pattern);
      if (!match) {
        errors.push(`${target.file} (${rule.label}): pattern not found`);
        fileOk = false;
        continue;
      }
      current = current.replace(rule.pattern, `$1${nextVersion}$3`);
    }

    if (!fileOk) continue;

    if (current !== original) {
      if (!dryRun) {
        fs.writeFileSync(absPath, current, "utf8");
      }
      updated.push(target.file);
    } else {
      unchanged.push(target.file);
    }
  }

  if (errors.length > 0) {
    throw new Error(`Version bump failed:\n  - ${errors.join("\n  - ")}`);
  }

  return { version: nextVersion, updated, unchanged };
}

function main() {
  const args = process.argv.slice(2);
  let check = false;
  let dryRun = false;
  let rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  let expectedTag = null;
  let positional = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--check") {
      check = true;
    } else if (arg === "--dry-run") {
      dryRun = true;
    } else if (arg === "--root") {
      rootDir = path.resolve(args[++i] ?? "");
    } else if (arg === "--expected-tag") {
      expectedTag = args[++i] ?? "";
    } else if (arg === "-h" || arg === "--help") {
      console.log(
        "Usage:\n" +
          "  node scripts/bump-version.mjs --check [--expected-tag vX.Y.Z]\n" +
          "  node scripts/bump-version.mjs <X.Y.Z> [--dry-run]"
      );
      process.exit(0);
    } else if (arg.startsWith("-")) {
      console.error(`Unknown flag: ${arg}`);
      process.exit(2);
    } else {
      positional.push(arg);
    }
  }

  if (check) {
    const cargoVersion = readCargoVersion(rootDir);
    if (expectedTag && expectedTag !== `v${cargoVersion}`) {
      console.error(`Tag mismatch: expected tag "${expectedTag}" does not match Cargo.toml version "v${cargoVersion}".`);
      process.exit(1);
    }
    const result = checkVersions(rootDir, cargoVersion);
    if (!result.ok) {
      console.error(`Version drift detected (Cargo.toml is ${result.expected}):`);
      for (const m of result.mismatches) {
        console.error(`  - ${m.file} [${m.label}]: found "${m.found}", expected "${m.expected}"`);
      }
      process.exit(1);
    }
    console.log(`All ${VERSION_TARGETS.length} version files match ${result.expected}.`);
    return;
  }

  if (positional.length !== 1) {
    console.error("Expected either --check or a single semver version argument (e.g. 0.4.0).");
    process.exit(2);
  }

  const nextVersion = positional[0];
  const result = bumpVersions(rootDir, nextVersion, { dryRun });
  const verb = dryRun ? "Would update" : "Updated";
  console.log(`${verb} ${result.updated.length} file(s) to ${result.version}:`);
  for (const file of result.updated) {
    console.log(`  - ${file}`);
  }
  if (result.unchanged.length > 0) {
    console.log(`Already at ${result.version}: ${result.unchanged.length} file(s).`);
  }
  if (!dryRun) {
    const verify = checkVersions(rootDir, nextVersion);
    if (!verify.ok) {
      console.error("Post-bump verification failed:", verify.mismatches);
      process.exit(1);
    }
    console.log(
      "\nManual release-notes reminder:\n" +
        `  - Move [Unreleased] entries to [${nextVersion}] in CHANGELOG.md\n` +
        `  - Update the "What's new in ${nextVersion}" prose in website/public/index.md and website/public/llms.txt`
    );
  }
}

const isDirect = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirect) {
  try {
    main();
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
}
