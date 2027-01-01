use std::{
    fs,
    path::Path,
    process::Command,
    sync::{Mutex, OnceLock},
};

use airgap::{
    gmi::agentbox::Files,
    tools::{
        sandbox::{resolve, resolve_run_snapshot, RunResult},
        snapshot::{Source, MAX_DISCOVERED_FILE_BYTES},
    },
};
use serde_json::json;

static CWD: Mutex<()> = Mutex::new(());

fn write(root: &Path, path: &str, content: impl AsRef<[u8]>) {
    let path = root.join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn in_dir<T>(root: &Path, action: impl FnOnce() -> T) -> T {
    let _guard = CWD.lock().unwrap_or_else(|error| error.into_inner());
    let previous = std::env::current_dir().unwrap();
    std::env::set_current_dir(root).unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(action));
    std::env::set_current_dir(previous).unwrap();
    result.unwrap()
}

/// An empty home with an empty global Git config. Fixture commands run outside the `CWD`
/// lock, while a test holding it rewrites the process-wide HOME and GIT_CONFIG_GLOBAL, so they
/// must not read either from the environment.
fn fixture_home() -> &'static Path {
    static HOME: OnceLock<tempfile::TempDir> = OnceLock::new();
    HOME.get_or_init(|| {
        let home = tempfile::tempdir().unwrap();
        fs::write(home.path().join("gitconfig"), "").unwrap();
        home
    })
    .path()
}

fn git(root: &Path, args: &[&str]) {
    let home = fixture_home();
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", home.join("gitconfig"))
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn commit(root: &Path) {
    git(root, &["add", "."]);
    git(
        root,
        &[
            "-c",
            "user.name=Airgap Test",
            "-c",
            "user.email=airgap@example.invalid",
            "commit",
            "-qm",
            "fixture",
        ],
    );
}

#[test]
fn explicit_files_are_unchanged_and_sources_cannot_be_combined() {
    let files = Files::from([
        ("src/main.rs".into(), "fn main() {}\n".into()),
        ("Cargo.toml".into(), "[package]\n".into()),
    ]);
    let snapshot = resolve(Some(files.clone()), None, None).unwrap();
    assert_eq!(snapshot.files, files);
    assert_eq!(snapshot.file_count, 2);
    assert_eq!(
        snapshot.file_paths,
        ["Cargo.toml".to_owned(), "src/main.rs".to_owned()]
    );
    let empty = resolve(Some(Files::new()), None, None).unwrap();
    assert!(empty.files.is_empty());
    for sources in [
        (None, None, None),
        (Some(files.clone()), Some("."), None),
        (Some(files.clone()), None, Some("HEAD")),
        (None, Some("."), Some("HEAD")),
        (Some(files), Some("."), Some("HEAD")),
    ] {
        let error = resolve(sources.0, sources.1, sources.2).unwrap_err();
        assert!(error.to_string().contains("exactly one"), "{error}");
    }
}

#[test]
fn manifest_caps_paths_and_reports_total_bytes() {
    let files = (0..201)
        .map(|index| (format!("file-{index:03}.txt"), "x".to_owned()))
        .collect::<Files>();
    let manifest = resolve(Some(files), None, None).unwrap().manifest();
    assert_eq!(manifest.snapshot_file_count, 201);
    assert_eq!(manifest.snapshot_file_paths.len(), 200);
    assert!(manifest.snapshot_paths_truncated);
    let expected_bytes = (0..201)
        .map(|index| format!("file-{index:03}.txt").len() + 1)
        .sum::<usize>();
    assert_eq!(manifest.snapshot_total_bytes, expected_bytes);
}

#[test]
fn directory_honors_gitignore_and_always_excludes_sensitive_files() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir_all(root.join(".git/info")).unwrap();
    write(
        root,
        ".gitignore",
        "*.log\n!important.log\n.env\n!.env\nkeys/\n!keys/private.key\n",
    );
    write(root, ".git/info/exclude", "excluded.txt\n");
    write(root, ".git/description", "fixture\n");
    write(root, "Cargo.toml", "[package]\n");
    write(root, "src/main.rs", "fn main() {}\n");
    write(root, "debug.log", "ignored\n");
    write(root, "nested/.gitignore", "nested.log\n");
    write(root, "nested/kept.rs", "pub fn kept() {}\n");
    write(root, "nested/nested.log", "ignored\n");
    write(root, "important.log", "included by negation\n");
    write(root, "excluded.txt", "ignored\n");
    write(root, ".env", "SECRET=value\n");
    write(root, ".env.production", "SECRET=value\n");
    write(root, ".airgap/state", "private\n");
    write(root, "main.tfstate", "{}\n");
    write(root, "main.tfstate.backup", "{}\n");
    write(root, "keys/private.key", "private\n");
    write(root, "keys/id_ed25519.pub", "private\n");
    write(root, "credentials.json", "{}\n");
    write(root, ".ssh/config", "private\n");
    write(root, ".npmrc", "//registry.npmjs.org/:_authToken=x\n");
    write(root, ".pypirc", "[pypi]\n");
    write(root, ".netrc", "machine example.com\n");
    write(root, ".aws/credentials", "[default]\n");
    write(root, ".docker/config.json", "{}\n");
    write(root, "node_modules/pkg/index.js", "module.exports = 1;\n");
    write(root, "target/debug/build.txt", "artifact\n");
    write(
        root,
        "nested/node_modules/pkg/index.js",
        "module.exports = 1;\n",
    );
    write(root, "binary.bin", [0, 159, 146, 150]);
    write(
        root,
        "large.txt",
        "x".repeat(MAX_DISCOVERED_FILE_BYTES as usize + 1),
    );

    in_dir(root, || {
        let snapshot = resolve(None, Some("."), None).unwrap();
        assert_eq!(
            snapshot.file_paths,
            [
                ".gitignore".to_owned(),
                "Cargo.toml".to_owned(),
                "important.log".to_owned(),
                "nested/.gitignore".to_owned(),
                "nested/kept.rs".to_owned(),
                "src/main.rs".to_owned(),
            ]
        );
        assert_eq!(snapshot.file_count, 6, "{:?}", snapshot.file_paths);
        let report = serde_json::to_value(snapshot.manifest()).unwrap();
        assert_eq!(report["skipped_binary_count"], 1);
        assert_eq!(report["skipped_binary_files"], json!(["binary.bin"]));
    });
}

#[test]
fn exec_includes_binary_fixtures_only_on_request() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    git(root, &["init", "-q"]);
    write(root, "testdata/sample.zip", [80, 75, 255, 0]);
    write(root, ".env", [255]);
    commit(root);
    in_dir(root, || {
        for args in [["--dir", "."], ["--git-ref", "HEAD"]] {
            let opts = airgap::exec::parse(&[
                args[0].into(),
                args[1].into(),
                "--include-binary".into(),
                "--".into(),
                "true".into(),
            ])
            .unwrap()
            .unwrap();
            let snapshot = airgap::exec::load_snapshot(&opts).unwrap();
            assert_eq!(snapshot.file_paths, ["testdata/sample.zip"]);
            assert_eq!(
                snapshot.manifest().snapshot_total_bytes,
                "testdata/sample.zip".len() + 4
            );
        }
        for (dir, git_ref) in [(Some("."), None), (None, Some("HEAD"))] {
            let included = resolve_run_snapshot(None, dir, git_ref, None).unwrap();
            assert_eq!(included.file_paths, ["testdata/sample.zip"]);
            assert_eq!(included.skipped_binary_count, 0);
            let skipped = resolve_run_snapshot(None, dir, git_ref, Some(false)).unwrap();
            assert!(skipped.file_paths.is_empty());
            assert_eq!(skipped.skipped_binary_files, ["testdata/sample.zip"]);
            assert!(resolve(None, dir, git_ref).unwrap().file_paths.is_empty());
        }
    });
}

#[test]
fn directory_rejects_traversal_and_linked_roots() {
    for path in [
        "../outside",
        "nested/../../outside",
        "nested\\..\\outside",
        "/absolute",
        "C:\\absolute",
        "bad\0path",
    ] {
        assert!(resolve(None, Some(path), None).is_err(), "{path}");
    }
    let temp = tempfile::tempdir().unwrap();
    write(temp.path(), "real/file.txt", "content\n");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("real", temp.path().join("linked")).unwrap();
        in_dir(temp.path(), || {
            let error = resolve(None, Some("linked"), None).unwrap_err();
            assert!(error.to_string().contains("symlink or junction"));
            let error = resolve(None, Some("linked/nested"), None).unwrap_err();
            assert!(error.to_string().contains("symlink or junction"));
        });
        let sensitive = tempfile::tempdir().unwrap();
        write(
            sensitive.path(),
            ".config/gcloud/application_default_credentials.json",
            "{}\n",
        );
        in_dir(sensitive.path(), || {
            let error = resolve(None, Some(".config/gcloud"), None).unwrap_err();
            assert!(error.to_string().contains("sensitive directory"));
        });
    }
}

#[cfg(unix)]
#[test]
fn directory_global_excludes_are_honored_without_overriding_sensitive_rules() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    write(temp.path(), ".gitignore", "!.env\n");
    write(temp.path(), "kept.txt", "kept\n");
    write(temp.path(), "global.tmp", "ignored\n");
    write(temp.path(), ".env", "SECRET=value\n");
    write(home.path(), ".config/git/ignore", "*.tmp\n");
    write(
        home.path(),
        "gitconfig",
        "[core]\nexcludesFile = ~/.config/git/ignore\n",
    );
    in_dir(temp.path(), || {
        let previous_home = std::env::var_os("HOME");
        let previous_profile = std::env::var_os("USERPROFILE");
        let previous_config = std::env::var_os("GIT_CONFIG_GLOBAL");
        let previous_xdg = std::env::var_os("XDG_CONFIG_HOME");
        std::env::set_var("HOME", home.path());
        std::env::set_var("USERPROFILE", home.path());
        std::env::set_var("GIT_CONFIG_GLOBAL", home.path().join("gitconfig"));
        std::env::remove_var("XDG_CONFIG_HOME");
        let snapshot = resolve(None, Some("."), None).unwrap();
        if let Some(value) = previous_config {
            std::env::set_var("GIT_CONFIG_GLOBAL", value);
        } else {
            std::env::remove_var("GIT_CONFIG_GLOBAL");
        }
        if let Some(value) = previous_xdg {
            std::env::set_var("XDG_CONFIG_HOME", value);
        }
        if let Some(value) = previous_home {
            std::env::set_var("HOME", value);
        } else {
            std::env::remove_var("HOME");
        }
        if let Some(value) = previous_profile {
            std::env::set_var("USERPROFILE", value);
        } else {
            std::env::remove_var("USERPROFILE");
        }
        assert_eq!(snapshot.file_paths, [".gitignore", "kept.txt"]);
    });
}

#[cfg(unix)]
#[test]
fn directory_does_not_follow_file_or_directory_symlinks() {
    let temp = tempfile::tempdir().unwrap();
    write(temp.path(), "real.txt", "included\n");
    write(temp.path(), "nested/real.txt", "excluded\n");
    std::os::unix::fs::symlink("real.txt", temp.path().join("link.txt")).unwrap();
    std::os::unix::fs::symlink("nested", temp.path().join("linked-dir")).unwrap();
    in_dir(temp.path(), || {
        let snapshot = resolve(None, Some("."), None).unwrap();
        assert_eq!(snapshot.file_paths, ["nested/real.txt", "real.txt"]);
    });
}

#[test]
fn git_ref_reads_committed_tree_and_skips_sensitive_and_invalid_files() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    git(root, &["init", "-q"]);
    write(root, "Cargo.toml", "[package]\n");
    write(root, "src/lib.rs", "pub fn committed() {}\n");
    write(root, ".env", "SECRET=committed\n");
    write(root, ".airgap/state", "private\n");
    write(root, "main.tfstate", "{}\n");
    write(root, "main.tfstate.backup", "{}\n");
    write(root, "key.pem", "private\n");
    write(root, "credentials.json", "{}\n");
    write(root, ".npmrc", "//registry.npmjs.org/:_authToken=x\n");
    write(root, ".docker/config.json", "{}\n");
    write(root, "node_modules/pkg/index.js", "module.exports = 1;\n");
    write(root, "target/debug/build.txt", "artifact\n");
    write(root, "binary.dat", [0, 159, 146, 150]);
    commit(root);
    write(root, "src/lib.rs", "pub fn dirty() {}\n");
    write(root, "untracked.rs", "pub fn untracked() {}\n");

    in_dir(root, || {
        let snapshot = resolve(None, None, Some("HEAD")).unwrap();
        assert_eq!(
            snapshot.file_paths,
            ["Cargo.toml".to_owned(), "src/lib.rs".to_owned()]
        );
        assert_eq!(
            snapshot.files["src/lib.rs"].replace("\r\n", "\n"),
            "pub fn committed() {}\n"
        );
        assert!(!snapshot.files.contains_key("untracked.rs"));
        let report = serde_json::to_value(snapshot.manifest()).unwrap();
        assert_eq!(report["skipped_binary_count"], 1);
        assert_eq!(report["skipped_binary_files"], json!(["binary.dat"]));
        let revision = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        assert_eq!(
            report["snapshot_commit"],
            String::from_utf8(revision.stdout).unwrap().trim()
        );
        assert_eq!(report["snapshot_source"], "git_ref");
        assert_eq!(report["snapshot_binary_count"], 0);
        assert_eq!(report["snapshot_sha256"].as_str().unwrap().len(), 64);
        let tree = resolve(None, None, Some("HEAD^{tree}")).unwrap().manifest();
        assert_eq!(tree.snapshot_commit, None);
        assert_eq!(report["snapshot_tree"], tree.snapshot_tree.unwrap());
        assert_eq!(report["snapshot_sha256"], tree.snapshot_sha256);
        let preview = Command::new(env!("CARGO_BIN_EXE_airgap"))
            .args(["exec", "--dry-run", "--git-ref", "HEAD"])
            .output()
            .unwrap();
        assert!(preview.status.success());
        assert!(String::from_utf8_lossy(&preview.stderr).contains("excludes uncommitted"));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&preview.stdout).unwrap(),
            report
        );
        assert!(resolve(None, None, Some("not-a-revision")).is_err());
        assert!(resolve(None, None, Some("a")).is_err());
        assert!(resolve(None, None, Some("--help")).is_err());
    });
    let plain = tempfile::tempdir().unwrap();
    in_dir(plain.path(), || {
        assert!(resolve(None, None, Some("HEAD")).is_err());
    });
}

#[test]
fn git_ref_ignores_dirty_worktree_attributes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    git(root, &["init", "-q"]);
    write(root, "src/lib.rs", "pub fn committed() {}\n");
    write(root, "version.txt", "$Format:%H$\n");
    write(
        root,
        ".gitattributes",
        "src/** export-ignore\nversion.txt export-subst\n",
    );
    commit(root);
    write(root, ".gitattributes", "src/** export-ignore\n");
    in_dir(root, || {
        let snapshot = resolve(None, None, Some("HEAD")).unwrap();
        assert_eq!(
            snapshot.file_paths,
            [".gitattributes", "src/lib.rs", "version.txt"]
        );
        assert_eq!(snapshot.files["version.txt"], "$Format:%H$\n");
    });
}

#[cfg(unix)]
#[test]
fn git_ref_rejects_a_committed_symlink() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    git(root, &["init", "-q"]);
    write(root, "real.txt", "included\n");
    std::os::unix::fs::symlink("real.txt", root.join("link.txt")).unwrap();
    commit(root);
    in_dir(root, || {
        let error = resolve(None, None, Some("HEAD")).unwrap_err();
        assert!(error.to_string().contains("symlink"), "{error}");
    });
}

#[test]
fn git_ref_rejects_an_ambiguous_short_object_prefix() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    git(root, &["init", "-q"]);
    write(root, "one.txt", "one\n");
    commit(root);
    write(root, "two.txt", "two\n");
    commit(root);
    let tree = Command::new("git")
        .args(["rev-parse", "HEAD^{tree}"])
        .current_dir(root)
        .output()
        .unwrap();
    let tree = String::from_utf8(tree.stdout).unwrap();
    let prefix = &tree.trim()[..4];
    let mut collisions = 0;
    for value in 0..200 {
        let blob = Command::new("git")
            .args(["hash-object", "-w", "--stdin"])
            .current_dir(root)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        blob.stdin
            .as_ref()
            .unwrap()
            .write_all(format!("collision-{value}-{prefix}").as_bytes())
            .unwrap();
        let blob = blob.wait_with_output().unwrap();
        assert!(blob.status.success());
        let hash = String::from_utf8(blob.stdout).unwrap();
        collisions += usize::from(hash.starts_with(prefix));
        if collisions > 0 {
            break;
        }
    }
    if collisions == 0 {
        return;
    }
    in_dir(root, || {
        assert!(resolve(None, None, Some(prefix)).is_err());
    });
}

#[test]
fn git_ref_drains_blob_output_while_writing_many_object_ids() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    git(root, &["init", "-q"]);
    for index in 0..2000 {
        write(root, &format!("src/file-{index:04}.txt"), "x".repeat(1024));
    }
    commit(root);
    in_dir(root, || {
        let snapshot = resolve(None, None, Some("HEAD")).unwrap();
        assert_eq!(snapshot.file_count, 2000);
        assert_eq!(snapshot.files["src/file-1999.txt"].len(), 1024);
    });
}

#[test]
fn git_ref_rejects_a_committed_submodule() {
    let temp = tempfile::tempdir().unwrap();
    let inner = tempfile::tempdir().unwrap();
    git(inner.path(), &["init", "-q"]);
    write(inner.path(), "inside.txt", "inside\n");
    commit(inner.path());
    git(temp.path(), &["init", "-q"]);
    write(temp.path(), ".gitignore", "\n");
    git(
        temp.path(),
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            inner.path().to_str().unwrap(),
            "module",
        ],
    );
    let head = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(inner.path())
        .output()
        .unwrap();
    assert!(head.status.success());
    let head = String::from_utf8(head.stdout).unwrap();
    git(
        temp.path(),
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{},module", head.trim()),
        ],
    );
    commit(temp.path());
    let tree = Command::new("git")
        .args(["ls-tree", "-r", "HEAD"])
        .current_dir(temp.path())
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&tree.stdout).contains("160000 commit"));
    in_dir(temp.path(), || {
        let error = resolve(None, None, Some("HEAD")).unwrap_err();
        assert!(error.to_string().contains("submodule"), "{error}");
    });
}

#[test]
fn git_ref_rejects_a_file_over_the_discovered_file_cap() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    git(root, &["init", "-q"]);
    write(
        root,
        "large.txt",
        "x".repeat(MAX_DISCOVERED_FILE_BYTES as usize + 1),
    );
    commit(root);
    in_dir(root, || {
        let error = resolve(None, None, Some("HEAD")).unwrap_err();
        assert!(error.to_string().contains("1 MiB"), "{error}");
    });
}

#[test]
fn source_loader_has_no_network_or_provider_dependency() {
    let temp = tempfile::tempdir().unwrap();
    write(temp.path(), "file.txt", "local\n");
    in_dir(temp.path(), || {
        let snapshot = airgap::tools::snapshot::load(Source::Directory(".")).unwrap();
        assert_eq!(snapshot.file_count, 1);
        assert_eq!(snapshot.file_paths, ["file.txt"]);
    });
    let execution = airgap::gmi::agentbox::ExecutionResult {
        exit_code: 0,
        stdout: String::new(),
        stderr: String::new(),
        duration_ms: 0,
        passed: true,
        provider_failed: false,
        stdout_truncated: false,
        stderr_truncated: false,
        cleanup_warning: None,
        sandbox_note: None,
        est_cost_usd: None,
    };
    let output = serde_json::to_value(RunResult {
        execution,
        sandbox: None,
        manifest: resolve(
            Some([("file.txt".into(), "hello!".into())].into()),
            None,
            None,
        )
        .unwrap()
        .manifest(),
        output_compacted: false,
        replay_token: None,
        checks: Default::default(),
    })
    .unwrap();
    assert_eq!(output["passed"], json!(true));
    assert_eq!(output["snapshot_file_count"], json!(1));
    assert_eq!(output["snapshot_source"], "files");
    assert_eq!(output["snapshot_total_bytes"], 14);
    assert_eq!(output["snapshot_file_paths"], json!(["file.txt"]));
}

#[test]
fn snapshot_limit_errors_say_what_to_do_next() {
    let temp = tempfile::tempdir().unwrap();
    for index in 0..2001 {
        write(temp.path(), &format!("src/file-{index:04}.txt"), "x");
    }
    let large = tempfile::tempdir().unwrap();
    for index in 0..9 {
        write(
            large.path(),
            &format!("file-{index}.txt"),
            "x".repeat(1024 * 1024),
        );
    }
    for (root, limit) in [(temp.path(), "2000 files"), (large.path(), "8 MiB")] {
        in_dir(root, || {
            let error = resolve(None, Some("."), None).err().unwrap().to_string();
            assert!(error.contains(limit), "{error}");
            assert!(error.contains("use a smaller folder"), "{error}");
        });
    }
}
