use std::{fs, process::Command};

use airgap::replay::{issue, Spec};
use serde_json::json;

#[test]
fn replay_previews_both_phases_and_logs_only_execution_attempts() {
    let home = tempfile::tempdir().unwrap();
    let log = home.path().join(".airgap/audit.jsonl");
    fs::write(
        home.path().join(".airgap.toml"),
        "[network]\ndefault = 'none'\n",
    )
    .unwrap();
    let spec: Spec = serde_json::from_value(json!({
        "v":1,"tool":"sandbox_run","snapshot":"ab".repeat(32),"command":"make",
        "setup_command":"install\n\u{1b}[2J","lock_network_after_setup":true,"timeout_secs":5
    }))
    .unwrap();
    let token = issue(spec).unwrap();
    let cli = |flag: &str| {
        Command::new(env!("CARGO_BIN_EXE_airgap"))
            .current_dir(home.path())
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env("AIRGAP_AUDIT_LOG", "on")
            .env("AIRGAP_SANDBOX_BACKEND", "docker")
            .args(["replay", &token, flag])
            .output()
            .unwrap()
    };
    let preview = cli("--dry-run");
    assert!(preview.status.success(), "{preview:?}");
    let text = String::from_utf8(preview.stdout).unwrap();
    assert!(text.contains(r#"install\n\u{1b}[2J"#), "{text}");
    assert!(text.contains("lock_network_after_setup"), "{text}");
    assert!(text.contains(r#""none""#), "{text}");
    assert!(!log.exists());

    let result = cli("--yes");
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("snapshot no longer matches"));
    let entry: serde_json::Value = serde_json::from_slice(&fs::read(log).unwrap()).unwrap();
    assert_eq!(entry["tool"], "replay");
    assert_eq!(entry["source"], "cli");
    assert_eq!(entry["network"], "none");
    assert_eq!(entry["ok"], false);
}
