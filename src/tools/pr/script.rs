use crate::gmi::agentbox::{
    package_store_setup, pnpm_cache_hydration, shell_quote, CLEAN_PNPM_STORE,
};

use super::{
    targets::{is_js_test_file, resolve_test_targets, TestTargets},
    PrTarget,
};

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
    let clone_url = shell_quote(&target.clone_url());
    let fetch_ref = shell_quote(&format!("pull/{}/head:pr-verify", target.number));
    let expected_sha = shell_quote(head_sha);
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
export PATH="$PNPM_HOME:$PATH"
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
  echo "AIRGAP_ERROR: PR HEAD changed after security audit ($ACTUAL_SHA != $EXPECTED_SHA)" >&2
  exit 86
fi
git checkout -q --detach "$ACTUAL_SHA"

{cache_hydrate}

PM="npm"
if [ -f package.json ]; then
  if [ -f pnpm-lock.yaml ]; then
    PM="pnpm"
    if ! command -v pnpm >/dev/null 2>&1; then
      corepack enable >/dev/null 2>&1 || true
    fi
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
    if ! command -v yarn >/dev/null 2>&1; then
      corepack enable >/dev/null 2>&1 || true
    fi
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
fi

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
    head_sha: &str,
    changed_files: &[String],
    test_command: Option<&str>,
    build_command: Option<&str>,
    build_first: Option<bool>,
    allow_install_scripts: bool,
    cache_base_url: Option<&str>,
) -> (String, String) {
    let clone_url = shell_quote(&target.clone_url());
    let fetch_ref = shell_quote(&format!("pull/{}/head:pr-verify", target.number));
    let expected_sha = shell_quote(head_sha);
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
export PATH="$PNPM_HOME:$PATH"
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
  echo "AIRGAP_ERROR: PR HEAD changed after security audit ($ACTUAL_SHA != $EXPECTED_SHA)" >&2
  exit 86
fi
git checkout -q --detach "$ACTUAL_SHA"

{cache_hydrate}

PM="npm"
if [ -f package.json ]; then
  if [ -f pnpm-lock.yaml ]; then
    PM="pnpm"
    if ! command -v pnpm >/dev/null 2>&1; then
      corepack enable >/dev/null 2>&1 || true
    fi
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
    if ! command -v yarn >/dev/null 2>&1; then
      corepack enable >/dev/null 2>&1 || true
    fi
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
fi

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
export PATH="$PNPM_HOME:$PATH"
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
