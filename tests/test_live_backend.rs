use std::{fs, path::Path, process::Command};

fn fixture(root: &Path) {
    fs::write(root.join("control.txt"), "airgap-fixture").unwrap();
    fs::write(root.join("sample.bin"), [0xff, 0x00, 0x01]).unwrap();
    fs::write(root.join(".env"), "DEMO=SYNTHETIC").unwrap();
}

fn exec(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_airgap"));
    cmd.current_dir(root)
        .args(["exec", "--dir", ".", "--include-binary"]);
    cmd
}

fn preview(root: &Path) -> String {
    let out = exec(root).arg("--dry-run").output().unwrap();
    assert!(out.status.success(), "preview failed: {}", out.status);
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["snapshot_file_paths"],
        serde_json::json!(["control.txt", "sample.bin"])
    );
    assert_eq!(report["snapshot_binary_count"], 1);
    report["snapshot_sha256"].as_str().unwrap().to_owned()
}

#[test]
fn smoke_preview_excludes_dummy_env_and_includes_binary() {
    let root = tempfile::tempdir().unwrap();
    fixture(root.path());
    assert_eq!(preview(root.path()).len(), 64);
}

#[test]
#[ignore = "starts one sandbox on the explicitly selected backend; may incur charges"]
fn live_backend_upload() {
    assert_eq!(std::env::var("AIRGAP_LIVE_SMOKE").as_deref(), Ok("1"));
    let name = std::env::var("AIRGAP_SANDBOX_BACKEND").expect("select one backend");
    assert!(airgap::config::Backend::ALL
        .iter()
        .any(|b| b.name() == name));
    let root = tempfile::tempdir().unwrap();
    fixture(root.path());
    let digest = preview(root.path());
    let out = exec(root.path())
        .args(["--", r#"test "$(cat control.txt)" = airgap-fixture && test ! -e .env && test "$(od -An -tx1 sample.bin | tr -d ' \n')" = ff0001 && echo upload-ok"#])
        .output()
        .unwrap();
    assert!(out.status.success(), "{name} smoke failed: {}", out.status);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "upload-ok");
    assert!(String::from_utf8_lossy(&out.stderr).contains(&format!("sha256={digest}")));
}
