use crate::gmi::agentbox::{
    package_store_setup, pnpm_cache_hydration, shell_quote, CLEAN_PNPM_STORE,
};

use super::{
    targets::{is_js_test_file, resolve_test_targets, TestTargets},
    PrTarget,
};

/// Which commit a verification script checks out. Both are pinned to an exact SHA.
#[derive(Clone, Copy, Debug)]
pub enum Checkout<'a> {
    /// The PR head, fetched through `pull/N/head`.
    PrHead(&'a str),
    /// The PR's base commit, fetched by SHA.
    Base(&'a str),
}

impl Checkout<'_> {
    fn sha(&self) -> &str {
        match self {
            Checkout::PrHead(sha) | Checkout::Base(sha) => sha,
        }
    }

    fn fetch_ref(&self, target: &PrTarget) -> String {
        match self {
            Checkout::PrHead(_) => format!("pull/{}/head:pr-verify", target.number),
            // A raw SHA source needs a full destination refname.
            Checkout::Base(sha) => format!("{sha}:refs/heads/pr-verify"),
        }
    }

    fn mismatch(&self) -> &'static str {
        match self {
            Checkout::PrHead(_) => "PR HEAD changed after security audit",
            Checkout::Base(_) => "fetched base commit does not match the PR base SHA",
        }
    }
}

// Node 25+ no longer ships Corepack. Bootstrap outside the checkout, ignoring its npm config.
const ENSURE_MANAGER: &str = r#"if ! command -v "$PM" >/dev/null 2>&1; then
      if ! command -v corepack >/dev/null 2>&1; then
        (cd /root/tmp && npm install --global --prefix /root/tmp --ignore-scripts --no-audit --no-fund corepack@0.37.0)
      fi
      corepack enable "$PM"
    fi"#;

// `pip install .` invokes the repository's build backend even with --only-binary.
// Read static requirements instead unless install scripts are explicitly allowed.
const PY_SELECT_DEPS: &str = r#"import re, sys
import tomllib
with open("pyproject.toml", "rb") as f:
    data = tomllib.load(f)
wanted = ("test", "tests", "testing", "dev")
def norm(name):
    return re.sub(r"[-_.]+", "-", str(name)).lower()
groups = data.get("dependency-groups")
groups = groups if isinstance(groups, dict) else {}
by_name = {norm(k): k for k in groups}
reqs, seen = [], set()
def require(item):
    if not re.match(r"[A-Za-z0-9]", item) or re.search(r"[\r\n@/\\$]|\s-", item):
        sys.exit("AIRGAP_ERROR: expected an index package in pyproject.toml")
    reqs.append(item)
def add(name):
    key = by_name.get(norm(name))
    if key is None or key in seen:
        return
    seen.add(key)
    for item in groups.get(key) or []:
        if isinstance(item, str):
            require(item)
        elif isinstance(item, dict) and "include-group" in item:
            add(item["include-group"])
for name in wanted:
    add(name)
project = data.get("project", {})
for item in project.get("dependencies", []):
    require(item)
for group, items in project.get("optional-dependencies", {}).items():
    if norm(group) in wanted:
        for item in items:
            require(item)
with open("/root/tmp/airgap-py-groups.txt", "w") as f:
    f.write("".join(r + "\n" for r in reqs))
if "project" in data or "build-system" in data:
    print(".")
"#;

const PYTHON_PATH: &str = r#"if [ -f pyproject.toml ] && [ ! -f package.json ] && [ ! -f Cargo.toml ]; then
  export PYTHONPATH="$PWD/src:$PWD${PYTHONPATH:+:$PYTHONPATH}"
fi"#;

fn python_install_block(allow_install_scripts: bool) -> String {
    let pip = if allow_install_scripts {
        "python3 -I -m pip install --disable-pip-version-check --no-input"
    } else {
        "python3 -I -m pip install --disable-pip-version-check --no-input --only-binary=:all:"
    };
    format!(
        r#"elif [ ! -f Cargo.toml ] && [ -f pyproject.toml ] && command -v python3 >/dev/null 2>&1; then
  export PIP_ROOT_USER_ACTION=ignore
  PY_TARGET="$(python3 -I - <<'AIRGAP_PY'
{PY_SELECT_DEPS}AIRGAP_PY
)"
  if [ -s /root/tmp/airgap-py-groups.txt ]; then
    if ! {pip} -r /root/tmp/airgap-py-groups.txt >>/root/tmp/airgap-install.log 2>&1; then
      tail -n 60 /root/tmp/airgap-install.log >&2
      exit 1
    fi
  fi
  if {allow_install_scripts} && [ -n "$PY_TARGET" ]; then
    if ! {pip} -e "$PY_TARGET" >>/root/tmp/airgap-install.log 2>&1 && ! {pip} "$PY_TARGET" >>/root/tmp/airgap-install.log 2>&1; then
      tail -n 60 /root/tmp/airgap-install.log >&2
      exit 1
    fi
  fi
  if ! python3 -I -c 'import importlib.util; exit(importlib.util.find_spec("pytest") is None)'; then
    {pip} pytest
  fi
"#
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_pr_script(
    target: &PrTarget,
    head_sha: &str,
    changed_files: &[String],
    test_command: Option<&str>,
    build_command: Option<&str>,
    build_first: Option<bool>,
    allow_install_scripts: bool,
    cache_base_url: Option<&str>,
) -> String {
    build_checkout_script(
        target,
        Checkout::PrHead(head_sha),
        changed_files,
        test_command,
        build_command,
        build_first,
        allow_install_scripts,
        cache_base_url,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_checkout_script(
    target: &PrTarget,
    checkout: Checkout<'_>,
    changed_files: &[String],
    test_command: Option<&str>,
    build_command: Option<&str>,
    build_first: Option<bool>,
    allow_install_scripts: bool,
    cache_base_url: Option<&str>,
) -> String {
    let clone_url = shell_quote(&target.clone_url());
    let fetch_ref = shell_quote(&checkout.fetch_ref(target));
    let expected_sha = shell_quote(checkout.sha());
    let mismatch = checkout.mismatch();
    let py_install = python_install_block(allow_install_scripts);
    let ignore_scripts_flag = if allow_install_scripts {
        ""
    } else {
        " --ignore-scripts"
    };
    let pnpm_hardening_flags = if allow_install_scripts {
        ""
    } else {
        " --ignore-scripts --ignore-pnpmfile"
    };
    let yarn_scripts_env = if allow_install_scripts {
        ""
    } else {
        "export YARN_ENABLE_SCRIPTS=false\n    "
    };

    let needs_build_for_tests = changed_files
        .iter()
        .any(|p| is_js_test_file(p) && (p.contains("integration") || p.contains("cli")));

    let auto_build_trigger = match build_first {
        Some(true) => "always",
        Some(false) => "never",
        None => match test_command {
            Some(cmd)
                if cmd.contains("dist/")
                    || cmd.contains("./dist")
                    || cmd.contains("build/")
                    || cmd.contains("node -e") =>
            {
                "if_script_exists"
            }
            None if needs_build_for_tests => "if_script_exists",
            _ => "never",
        },
    };

    let store_setup = package_store_setup();
    let cache_hydrate = pnpm_cache_hydration(cache_base_url);
    let clean_store = CLEAN_PNPM_STORE;

    let build_step = if let Some(cmd) = build_command {
        format!(
            r#"if ! sh -c {} >/root/tmp/airgap-build.log 2>&1; then
  tail -n 60 /root/tmp/airgap-build.log >&2
  exit 1
fi"#,
            shell_quote(cmd)
        )
    } else if auto_build_trigger != "never" {
        r#"if [ -f package.json ] && node -e 'const p=require("./package.json"); process.exit(p.scripts && p.scripts.build ? 0 : 1)'; then
  if ! "$PM" run build >/root/tmp/airgap-build.log 2>&1; then
    tail -n 60 /root/tmp/airgap-build.log >&2
    exit 1
  fi
fi"#
        .to_owned()
    } else {
        String::new()
    };

    let run_step = if let Some(cmd) = test_command {
        format!("exec sh -c {}", shell_quote(cmd))
    } else {
        let targets = resolve_test_targets(changed_files);
        let full_suite_note = match targets.full_suite_reason.as_deref() {
            Some(reason) => format!(
                "echo {} >&2\n",
                shell_quote(&format!("AIRGAP_INFO: running full test suite: {reason}"))
            ),
            None => String::new(),
        };
        let coverage_check = sibling_coverage_check(&targets);
        let js_block = js_targeted_block(&targets);
        let py_block = py_targeted_block(&targets);
        let cargo_block = cargo_targeted_block(&targets);
        format!(
            r#"{full_suite_note}{coverage_check}if [ -f package.json ]; then
{js_block}  TEST_SCRIPT="$(node -e 'const p=require("./package.json"); const s=p.scripts||{{}}; for (const k of ["test","test:unit","test:vitest","test:jest","test:ava","test:ci","test:all"]) {{ if (s[k]) {{ console.log(k); process.exit(0); }} }}')"
  if [ -n "$TEST_SCRIPT" ]; then
    exec "$PM" run "$TEST_SCRIPT"
  fi
  echo "AIRGAP_ERROR: package.json has no recognized test script; pass test_command explicitly" >&2
  exit 2
elif [ -f Cargo.toml ]; then
{cargo_block}  exec cargo test
elif [ -f pyproject.toml ] || [ -f pytest.ini ] || [ -d tests ]; then
{py_block}  exec pytest
else
  echo "AIRGAP_ERROR: no recognized test suite; pass test_command explicitly" >&2
  exit 2
fi"#
        )
    };
    format!(
        r#"#!/bin/sh
set -eu

export TMPDIR=/root/tmp
export CI=true
export NO_UPDATE_NOTIFIER=1
export COREPACK_ENABLE_DOWNLOAD_PROMPT=0
export PNPM_HOME=/root/.local/share/pnpm
export PATH="$PNPM_HOME:/root/tmp/bin:$PATH"
export NODE_OPTIONS="${{NODE_OPTIONS:---max-old-space-size=3072}}"

{store_setup}

mkdir -p /workspace /root/tmp
cd /workspace

git init -q
git config core.hooksPath /dev/null
git config core.fsmonitor false
git config submodule.recurse false
git config protocol.file.allow never
git remote add origin {clone_url}
git fetch -q --depth 1 --no-tags --filter=blob:none origin {fetch_ref}

EXPECTED_SHA={expected_sha}
ACTUAL_SHA="$(git rev-parse pr-verify)"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "AIRGAP_ERROR: {mismatch} ($ACTUAL_SHA != $EXPECTED_SHA)" >&2
  exit 86
fi
git checkout -q --detach "$ACTUAL_SHA"

{cache_hydrate}

PM="npm"
if [ -f package.json ]; then
  if [ -f pnpm-lock.yaml ]; then
    PM="pnpm"
    {ENSURE_MANAGER}
    if ! pnpm install --frozen-lockfile --prefer-offline{pnpm_hardening_flags} --store-dir "$PNPM_STORE_DIR" --child-concurrency=4 >/root/tmp/airgap-install.log 2>&1; then
      if [ "$AIRGAP_PNPM_CACHED" = 1 ]; then
        echo "AIRGAP_INFO: install from cached pnpm store failed; retrying with a clean store" >&2
        rm -rf node_modules
        export PNPM_STORE_DIR={clean_store}
        if ! pnpm install --frozen-lockfile --prefer-offline{pnpm_hardening_flags} --store-dir "$PNPM_STORE_DIR" --child-concurrency=4 >/root/tmp/airgap-install.log 2>&1; then
          tail -n 60 /root/tmp/airgap-install.log >&2
          exit 1
        fi
      else
        tail -n 60 /root/tmp/airgap-install.log >&2
        exit 1
      fi
    fi
  elif [ -f yarn.lock ]; then
    PM="yarn"
    {ENSURE_MANAGER}
    {yarn_scripts_env}if ! yarn install --frozen-lockfile --prefer-offline{ignore_scripts_flag} >/root/tmp/airgap-install.log 2>&1; then
      tail -n 60 /root/tmp/airgap-install.log >&2
      exit 1
    fi
  elif [ -f package-lock.json ]; then
    PM="npm"
    if ! npm ci --prefer-offline --no-audit --no-fund{ignore_scripts_flag} >/root/tmp/airgap-install.log 2>&1; then
      tail -n 60 /root/tmp/airgap-install.log >&2
      exit 1
    fi
  else
    if ! npm install --prefer-offline --no-audit --no-fund{ignore_scripts_flag} >/root/tmp/airgap-install.log 2>&1; then
      tail -n 60 /root/tmp/airgap-install.log >&2
      exit 1
    fi
  fi
{py_install}fi

{PYTHON_PATH}
{build_step}
{run_step}
"#
    )
}

/// Splits PR verification into Phase 1 (git clone, SHA check, dependency install, optional cargo
/// fetch and build — runs with `network`) and Phase 2 (test execution — runs after the sandbox's
/// outbound network is locked to `"none"`).
#[allow(clippy::too_many_arguments)]
pub fn build_pr_two_phase_scripts(
    target: &PrTarget,
    checkout: Checkout<'_>,
    changed_files: &[String],
    test_command: Option<&str>,
    build_command: Option<&str>,
    build_first: Option<bool>,
    allow_install_scripts: bool,
    cache_base_url: Option<&str>,
) -> (String, String) {
    let clone_url = shell_quote(&target.clone_url());
    let fetch_ref = shell_quote(&checkout.fetch_ref(target));
    let expected_sha = shell_quote(checkout.sha());
    let mismatch = checkout.mismatch();
    let py_install = python_install_block(allow_install_scripts);
    let ignore_scripts_flag = if allow_install_scripts {
        ""
    } else {
        " --ignore-scripts"
    };
    let pnpm_hardening_flags = if allow_install_scripts {
        ""
    } else {
        " --ignore-scripts --ignore-pnpmfile"
    };
    let yarn_scripts_env = if allow_install_scripts {
        ""
    } else {
        "export YARN_ENABLE_SCRIPTS=false\n    "
    };

    let needs_build_for_tests = changed_files
        .iter()
        .any(|p| is_js_test_file(p) && (p.contains("integration") || p.contains("cli")));

    let auto_build_trigger = match build_first {
        Some(true) => "always",
        Some(false) => "never",
        None => match test_command {
            Some(cmd)
                if cmd.contains("dist/")
                    || cmd.contains("./dist")
                    || cmd.contains("build/")
                    || cmd.contains("node -e") =>
            {
                "if_script_exists"
            }
            None if needs_build_for_tests => "if_script_exists",
            _ => "never",
        },
    };

    let store_setup = package_store_setup();
    let cache_hydrate = pnpm_cache_hydration(cache_base_url);
    let clean_store = CLEAN_PNPM_STORE;

    let build_step = if let Some(cmd) = build_command {
        format!(
            r#"if ! sh -c {} >/root/tmp/airgap-build.log 2>&1; then
  tail -n 60 /root/tmp/airgap-build.log >&2
  exit 1
fi"#,
            shell_quote(cmd)
        )
    } else if auto_build_trigger != "never" {
        r#"if [ -f package.json ] && node -e 'const p=require("./package.json"); process.exit(p.scripts && p.scripts.build ? 0 : 1)'; then
  if ! "$PM" run build >/root/tmp/airgap-build.log 2>&1; then
    tail -n 60 /root/tmp/airgap-build.log >&2
    exit 1
  fi
fi"#
        .to_owned()
    } else {
        String::new()
    };

    let setup_script = format!(
        r#"#!/bin/sh
set -eu

export TMPDIR=/root/tmp
export CI=true
export NO_UPDATE_NOTIFIER=1
export COREPACK_ENABLE_DOWNLOAD_PROMPT=0
export PNPM_HOME=/root/.local/share/pnpm
export PATH="$PNPM_HOME:/root/tmp/bin:$PATH"
export NODE_OPTIONS="${{NODE_OPTIONS:---max-old-space-size=3072}}"

{store_setup}

mkdir -p /workspace /root/tmp
cd /workspace

git init -q
git config core.hooksPath /dev/null
git config core.fsmonitor false
git config submodule.recurse false
git config protocol.file.allow never
git remote add origin {clone_url}
git fetch -q --depth 1 --no-tags --filter=blob:none origin {fetch_ref}

EXPECTED_SHA={expected_sha}
ACTUAL_SHA="$(git rev-parse pr-verify)"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "AIRGAP_ERROR: {mismatch} ($ACTUAL_SHA != $EXPECTED_SHA)" >&2
  exit 86
fi
git checkout -q --detach "$ACTUAL_SHA"

{cache_hydrate}

PM="npm"
if [ -f package.json ]; then
  if [ -f pnpm-lock.yaml ]; then
    PM="pnpm"
    {ENSURE_MANAGER}
    if ! pnpm install --frozen-lockfile --prefer-offline{pnpm_hardening_flags} --store-dir "$PNPM_STORE_DIR" --child-concurrency=4 >/root/tmp/airgap-install.log 2>&1; then
      if [ "$AIRGAP_PNPM_CACHED" = 1 ]; then
        echo "AIRGAP_INFO: install from cached pnpm store failed; retrying with a clean store" >&2
        rm -rf node_modules
        export PNPM_STORE_DIR={clean_store}
        if ! pnpm install --frozen-lockfile --prefer-offline{pnpm_hardening_flags} --store-dir "$PNPM_STORE_DIR" --child-concurrency=4 >/root/tmp/airgap-install.log 2>&1; then
          tail -n 60 /root/tmp/airgap-install.log >&2
          exit 1
        fi
      else
        tail -n 60 /root/tmp/airgap-install.log >&2
        exit 1
      fi
    fi
  elif [ -f yarn.lock ]; then
    PM="yarn"
    {ENSURE_MANAGER}
    {yarn_scripts_env}if ! yarn install --frozen-lockfile --prefer-offline{ignore_scripts_flag} >/root/tmp/airgap-install.log 2>&1; then
      tail -n 60 /root/tmp/airgap-install.log >&2
      exit 1
    fi
  elif [ -f package-lock.json ]; then
    PM="npm"
    if ! npm ci --prefer-offline --no-audit --no-fund{ignore_scripts_flag} >/root/tmp/airgap-install.log 2>&1; then
      tail -n 60 /root/tmp/airgap-install.log >&2
      exit 1
    fi
  else
    if ! npm install --prefer-offline --no-audit --no-fund{ignore_scripts_flag} >/root/tmp/airgap-install.log 2>&1; then
      tail -n 60 /root/tmp/airgap-install.log >&2
      exit 1
    fi
  fi
elif [ -f Cargo.toml ]; then
  if ! cargo fetch >/root/tmp/airgap-install.log 2>&1; then
    tail -n 60 /root/tmp/airgap-install.log >&2
    exit 1
  fi
{py_install}fi

{PYTHON_PATH}
{build_step}
"#
    );

    let run_step = if let Some(cmd) = test_command {
        format!("exec sh -c {}", shell_quote(cmd))
    } else {
        let targets = resolve_test_targets(changed_files);
        let full_suite_note = match targets.full_suite_reason.as_deref() {
            Some(reason) => format!(
                "echo {} >&2\n",
                shell_quote(&format!("AIRGAP_INFO: running full test suite: {reason}"))
            ),
            None => String::new(),
        };
        let coverage_check = sibling_coverage_check(&targets);
        let js_block = js_targeted_block(&targets);
        let py_block = py_targeted_block(&targets);
        let cargo_block = cargo_targeted_block(&targets);
        format!(
            r#"{full_suite_note}{coverage_check}if [ -f package.json ]; then
{js_block}  TEST_SCRIPT="$(node -e 'const p=require("./package.json"); const s=p.scripts||{{}}; for (const k of ["test","test:unit","test:vitest","test:jest","test:ava","test:ci","test:all"]) {{ if (s[k]) {{ console.log(k); process.exit(0); }} }}')"
  if [ -n "$TEST_SCRIPT" ]; then
    exec "$PM" run "$TEST_SCRIPT"
  fi
  echo "AIRGAP_ERROR: package.json has no recognized test script; pass test_command explicitly" >&2
  exit 2
elif [ -f Cargo.toml ]; then
{cargo_block}  exec cargo test --offline
elif [ -f pyproject.toml ] || [ -f pytest.ini ] || [ -d tests ]; then
{py_block}  exec pytest
else
  echo "AIRGAP_ERROR: no recognized test suite; pass test_command explicitly" >&2
  exit 2
fi"#
        )
    };

    let test_script = format!(
        r#"#!/bin/sh
set -eu

export TMPDIR=/root/tmp
export CI=true
export NO_UPDATE_NOTIFIER=1
export COREPACK_ENABLE_DOWNLOAD_PROMPT=0
export PNPM_HOME=/root/.local/share/pnpm
export PATH="$PNPM_HOME:/root/tmp/bin:$PATH"
export NODE_OPTIONS="${{NODE_OPTIONS:---max-old-space-size=3072}}"

{store_setup}

cd /workspace

PM="npm"
if [ -f package.json ]; then
  if [ -f pnpm-lock.yaml ]; then
    PM="pnpm"
  elif [ -f yarn.lock ]; then
    PM="yarn"
  fi
fi

{PYTHON_PATH}
{run_step}
"#
    );

    (setup_script, test_script)
}

/// Emits `set -- ...` lines that collect paths that exist in the checkout into `"$@"`.
fn positional_file_list(paths: &[&String], indent: &str) -> String {
    let mut out = format!("{indent}set --\n");
    for path in paths {
        let q = shell_quote(path);
        out.push_str(&format!(
            "{indent}if [ -f {q} ]; then set -- \"$@\" {q}; fi\n"
        ));
    }
    out
}

/// Sets `TARGET_FULL=1` when any changed source has none of its sibling tests in the checkout,
/// so untested source changes never pass on a targeted run.
fn sibling_coverage_check(targets: &TestTargets) -> String {
    let mut out = String::from("TARGET_FULL=0\n");
    for pairing in targets.js_sources.iter().chain(targets.py_sources.iter()) {
        let missing = pairing
            .candidates
            .iter()
            .map(|c| format!("[ ! -f {} ]", shell_quote(c)))
            .collect::<Vec<_>>()
            .join(" && ");
        let note = shell_quote(&format!(
            "AIRGAP_INFO: running full test suite: no sibling test found for {}",
            pairing.source
        ));
        out.push_str(&format!(
            "if {missing}; then echo {note} >&2; TARGET_FULL=1; fi\n"
        ));
    }
    out
}

fn js_targeted_block(targets: &TestTargets) -> String {
    let paths: Vec<&String> = targets
        .js_tests
        .iter()
        .chain(targets.js_sibling_candidates())
        .collect();
    if paths.is_empty() {
        return String::new();
    }
    let list = positional_file_list(&paths, "    ");
    // Jest and `node --test` take no `--` separator, so paths get a `./` prefix to keep them from
    // ever being parsed as flags.
    format!(
        r#"  if [ "$TARGET_FULL" = 0 ]; then
{list}    if [ "$#" -gt 0 ]; then
      RUNNER="$(node -e 'const p=require("./package.json"); const s=p.scripts||{{}}; const d=Object.assign({{}},p.devDependencies||{{}},p.dependencies||{{}}); const vals=Object.values(s).join(" "); if(d.ava||/\bava\b/.test(vals)) console.log("ava"); else if(d.vitest||/\bvitest\b/.test(vals)) console.log("vitest"); else if(d.jest||/\bjest\b/.test(vals)) console.log("jest"); else if(/\bnode\s+--test\b/.test(vals)) console.log("node");')"
      case "$RUNNER" in
        ava|vitest|jest|node) echo "AIRGAP_INFO: targeted $RUNNER run over $# file(s)" >&2 ;;
      esac
      if [ "$RUNNER" = "ava" ]; then
        exec "$PM" exec ava -- "$@"
      elif [ "$RUNNER" = "vitest" ]; then
        exec "$PM" exec vitest run -- "$@"
      elif [ "$RUNNER" = "jest" ]; then
        for f in "$@"; do shift; set -- "$@" "./$f"; done
        exec "$PM" exec jest --runTestsByPath "$@"
      elif [ "$RUNNER" = "node" ]; then
        for f in "$@"; do shift; set -- "$@" "./$f"; done
        exec node --test "$@"
      fi
    fi
  fi
"#
    )
}

fn py_targeted_block(targets: &TestTargets) -> String {
    let paths: Vec<&String> = targets
        .py_tests
        .iter()
        .chain(targets.py_sibling_candidates())
        .collect();
    if paths.is_empty() {
        return String::new();
    }
    let list = positional_file_list(&paths, "    ");
    format!(
        r#"  if [ "$TARGET_FULL" = 0 ]; then
{list}    if [ "$#" -gt 0 ]; then
      echo "AIRGAP_INFO: targeted pytest run over $# file(s)" >&2
      exec pytest -- "$@"
    fi
  fi
"#
    )
}

fn cargo_targeted_block(targets: &TestTargets) -> String {
    if targets.cargo_integration_tests.is_empty() {
        return String::new();
    }
    let mut out = String::from("  if [ \"$TARGET_FULL\" = 0 ]; then\n    set --\n");
    for name in &targets.cargo_integration_tests {
        out.push_str(&format!(
            "    if [ -f {file} ]; then set -- \"$@\" --test {name}; fi\n",
            file = shell_quote(&format!("tests/{name}.rs")),
            name = shell_quote(name)
        ));
    }
    out.push_str(
        r#"    if [ "$#" -gt 0 ]; then
      echo "AIRGAP_INFO: targeted cargo integration test run" >&2
      exec cargo test "$@"
    fi
  fi
"#,
    );
    out
}
