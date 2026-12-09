use super::MAX_PR_FILES;

const MAX_TARGETED_TESTS: usize = 20;
const MAX_PAIRED_SOURCES: usize = 20;
const JS_TS_EXTS: [&str; 2] = ["ts", "tsx"];
const JS_EXTS: [&str; 4] = ["js", "jsx", "mjs", "cjs"];

/// A changed source file and the sibling test paths that would cover it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePairing {
    pub source: String,
    pub candidates: Vec<String>,
}

/// Tests selected from a PR's changed files. When `full_suite_reason` is set, every list is empty
/// and the repository's full test script runs instead.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TestTargets {
    pub full_suite_reason: Option<String>,
    /// Changed JS/TS test files.
    pub js_tests: Vec<String>,
    /// Changed JS/TS sources (and snapshot files) with their sibling `*.spec.*` / `*.test.*` paths.
    pub js_sources: Vec<SourcePairing>,
    /// Changed pytest files.
    pub py_tests: Vec<String>,
    /// Changed Python sources with their `test_<name>.py` / `<name>_test.py` paths.
    pub py_sources: Vec<SourcePairing>,
    /// Integration test target names from changed root `tests/<name>.rs` files.
    pub cargo_integration_tests: Vec<String>,
    /// A Rust file outside root `tests/` changed, so `cargo test` must run in full.
    pub rust_sources_changed: bool,
}

impl TestTargets {
    pub fn is_full_suite(&self) -> bool {
        self.full_suite_reason.is_some()
    }

    /// Sibling paths to run if they exist, excluding tests the PR already changed.
    pub fn js_sibling_candidates(&self) -> Vec<&String> {
        sibling_candidates(&self.js_sources, &self.js_tests)
    }

    pub fn py_sibling_candidates(&self) -> Vec<&String> {
        sibling_candidates(&self.py_sources, &self.py_tests)
    }

    fn full_suite(reason: String) -> Self {
        Self {
            full_suite_reason: Some(reason),
            ..Self::default()
        }
    }
}

pub(super) fn sibling_candidates<'a>(
    sources: &'a [SourcePairing],
    direct: &[String],
) -> Vec<&'a String> {
    let mut out: Vec<&String> = Vec::new();
    for candidate in sources.iter().flat_map(|s| s.candidates.iter()) {
        if !direct.contains(candidate) && !out.contains(&candidate) {
            out.push(candidate);
        }
    }
    out
}

/// Maps changed files to targeted tests. Changed test files run directly and every changed source
/// must have a sibling test; the sandbox script runs the full suite if any source's siblings are
/// missing. Shared config, lockfile, test-support, or unrecognized file changes force the full suite
/// up front, and any Rust change outside root `tests/` forces a full `cargo test`.
pub fn resolve_test_targets(changed_files: &[String]) -> TestTargets {
    if changed_files.len() >= MAX_PR_FILES {
        return TestTargets::full_suite(format!(
            "PR touches {MAX_PR_FILES}+ files; changed file list may be incomplete"
        ));
    }

    let mut targets = TestTargets::default();
    for path in changed_files {
        if !is_safe_target_path(path) {
            continue;
        }
        if is_suite_config_file(path) {
            return TestTargets::full_suite(format!(
                "{path} changes shared build/test configuration"
            ));
        }
        let (dir, file_name) = match path.rsplit_once('/') {
            Some((dir, name)) => (Some(dir), name),
            None => (None, path.as_str()),
        };

        if let Some(test_file) = snapshot_owner(dir, file_name) {
            targets.js_sources.push(SourcePairing {
                source: path.clone(),
                candidates: vec![test_file],
            });
        } else if is_js_test_file(path) {
            push_unique(&mut targets.js_tests, path);
        } else if is_py_test_file(file_name) {
            push_unique(&mut targets.py_tests, path);
        } else if let Some(name) = cargo_integration_test_name(path) {
            push_unique(&mut targets.cargo_integration_tests, &name);
        } else if in_test_directory(path) {
            if js_ext(file_name).is_some() && !is_test_support_path(path) {
                push_unique(&mut targets.js_tests, path);
            } else {
                // Helpers, fixtures, snapshots, conftest-style modules, or nested Rust test modules
                // can affect any test, so targeting would under-test.
                return TestTargets::full_suite(format!("{path} is shared test support code"));
            }
        } else if let Some((stem, ext)) = js_source_stem(file_name) {
            let family: &[&str] = if JS_TS_EXTS.contains(&ext) {
                &JS_TS_EXTS
            } else {
                &JS_EXTS
            };
            let mut candidates = Vec::new();
            for kind in ["spec", "test"] {
                for candidate_ext in family {
                    candidates.push(join_path(dir, &format!("{stem}.{kind}.{candidate_ext}")));
                }
            }
            targets.js_sources.push(SourcePairing {
                source: path.clone(),
                candidates,
            });
        } else if let Some(stem) = file_name
            .strip_suffix(".py")
            .filter(|s| !s.is_empty() && *s != "__init__")
        {
            let mut candidates = vec![
                join_path(dir, &format!("test_{stem}.py")),
                join_path(dir, &format!("{stem}_test.py")),
            ];
            push_unique(&mut candidates, &format!("tests/test_{stem}.py"));
            targets.py_sources.push(SourcePairing {
                source: path.clone(),
                candidates,
            });
        } else if file_name.ends_with(".rs") {
            targets.rust_sources_changed = true;
        } else if !is_non_code_file(path) {
            return TestTargets::full_suite(format!("{path} has no sibling test pairing rule"));
        }
    }

    let direct =
        targets.js_tests.len() + targets.py_tests.len() + targets.cargo_integration_tests.len();
    if direct > MAX_TARGETED_TESTS {
        return TestTargets::full_suite(format!(
            "PR changes {direct} test files (targeting limit {MAX_TARGETED_TESTS})"
        ));
    }
    let paired_sources = targets.js_sources.len() + targets.py_sources.len();
    if paired_sources > MAX_PAIRED_SOURCES {
        return TestTargets::full_suite(format!(
            "PR changes {paired_sources} source files (pairing limit {MAX_PAIRED_SOURCES})"
        ));
    }
    if targets.rust_sources_changed {
        targets.cargo_integration_tests.clear();
    }
    targets
}

/// Docs and static assets that no test suite executes.
fn is_non_code_file(path: &str) -> bool {
    if path.starts_with("docs/")
        || (path.starts_with(".github/") && !path.ends_with(".yml") && !path.ends_with(".yaml"))
    {
        return true;
    }
    let file_name = path.rsplit('/').next().unwrap_or(path);
    if matches!(
        file_name,
        "LICENSE"
            | "LICENCE"
            | "NOTICE"
            | "AUTHORS"
            | "CODEOWNERS"
            | ".gitignore"
            | ".gitattributes"
            | ".editorconfig"
    ) || file_name.starts_with("LICENSE.")
    {
        return true;
    }
    let ext = file_name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase());
    matches!(
        ext.as_deref(),
        Some(
            "md" | "mdx"
                | "markdown"
                | "rst"
                | "adoc"
                | "txt"
                | "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "svg"
                | "webp"
                | "ico"
        )
    )
}
fn push_unique(list: &mut Vec<String>, value: &str) {
    if !list.iter().any(|v| v == value) {
        list.push(value.to_owned());
    }
}

fn join_path(dir: Option<&str>, name: &str) -> String {
    match dir {
        Some(dir) => format!("{dir}/{name}"),
        None => name.to_owned(),
    }
}

/// Maps `dir/__snapshots__/a.spec.ts.snap` to the test that owns it, `dir/a.spec.ts`.
fn snapshot_owner(dir: Option<&str>, file_name: &str) -> Option<String> {
    let test_name = file_name.strip_suffix(".snap")?;
    let parent = match dir? {
        "__snapshots__" => None,
        d => Some(d.strip_suffix("/__snapshots__")?),
    };
    let owner = join_path(parent, test_name);
    is_js_test_file(&owner).then_some(owner)
}

fn is_safe_target_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('-')
        && !path.starts_with('/')
        && !path.contains("..")
        && !path.contains(['\\', ':', '\n', '\r', '\0'])
}

fn is_suite_config_file(path: &str) -> bool {
    if path.starts_with(".github/workflows/") || path.starts_with(".github/actions/") {
        return true;
    }
    if path == ".cargo/config.toml"
        || path == ".cargo/config"
        || path.ends_with("/.cargo/config.toml")
        || path.ends_with("/.cargo/config")
    {
        return true;
    }
    let file_name = path.rsplit('/').next().unwrap_or(path);
    matches!(
        file_name,
        "package.json"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "pnpm-lock.yaml"
            | "pnpm-workspace.yaml"
            | "yarn.lock"
            | "bun.lockb"
            | "bun.lock"
            | ".nvmrc"
            | ".node-version"
            | ".babelrc"
            | ".swcrc"
            | "jsconfig.json"
            | "Cargo.toml"
            | "Cargo.lock"
            | "build.rs"
            | "rust-toolchain"
            | "rust-toolchain.toml"
            | "pyproject.toml"
            | "setup.py"
            | "setup.cfg"
            | "tox.ini"
            | "pytest.ini"
            | "conftest.py"
    ) || (file_name.starts_with("tsconfig") && file_name.ends_with(".json"))
        || (file_name.starts_with("requirements") && file_name.ends_with(".txt"))
        || [
            "vitest.config.",
            "vitest.workspace.",
            "vitest.setup.",
            "jest.config.",
            "jest.setup.",
            "ava.config.",
            "babel.config.",
        ]
        .iter()
        .any(|prefix| file_name.starts_with(prefix))
}

fn js_ext(file_name: &str) -> Option<&'static str> {
    let (_, ext) = file_name.rsplit_once('.')?;
    JS_TS_EXTS
        .iter()
        .chain(JS_EXTS.iter())
        .copied()
        .find(|e| *e == ext)
}

fn js_source_stem(file_name: &str) -> Option<(&str, &'static str)> {
    // Declaration files have no sibling tests; leaving them unpaired forces the full suite.
    if file_name.contains(".d.") {
        return None;
    }
    let ext = js_ext(file_name)?;
    let stem = &file_name[..file_name.len() - ext.len() - 1];
    (!stem.is_empty()).then_some((stem, ext))
}

fn is_py_test_file(file_name: &str) -> bool {
    file_name.ends_with(".py")
        && ((file_name.starts_with("test_") && file_name.len() > "test_.py".len())
            || (file_name.ends_with("_test.py") && file_name.len() > "_test.py".len()))
}

fn cargo_integration_test_name(path: &str) -> Option<String> {
    let name = path.strip_prefix("tests/")?.strip_suffix(".rs")?;
    (!name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
    .then(|| name.to_owned())
}

fn in_test_directory(path: &str) -> bool {
    let mut segments: Vec<&str> = path.split('/').collect();
    segments.pop();
    segments
        .iter()
        .any(|s| matches!(*s, "tests" | "test" | "__tests__"))
}

fn is_test_support_path(path: &str) -> bool {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    file_name.starts_with('_')
        || path.split('/').any(|s| {
            matches!(
                s,
                "helpers"
                    | "helper"
                    | "fixtures"
                    | "__fixtures__"
                    | "__mocks__"
                    | "__snapshots__"
                    | "support"
                    | "utils"
                    | "setup"
            )
        })
}

pub(super) fn is_js_test_file(path: &str) -> bool {
    if !is_safe_target_path(path) {
        return false;
    }
    [
        ".spec.ts",
        ".spec.tsx",
        ".spec.js",
        ".spec.jsx",
        ".spec.mjs",
        ".spec.cjs",
        ".test.ts",
        ".test.tsx",
        ".test.js",
        ".test.jsx",
        ".test.mjs",
        ".test.cjs",
    ]
    .iter()
    .any(|suffix| path.ends_with(suffix))
}
