//! `airgap scrub-transcripts`: redacts secrets that already landed in Claude Code and Droid
//! session transcripts (`*.jsonl`), keeping a backup of every file it changes.

use std::{
    borrow::Cow,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{bail, ensure, Context, Result};

use crate::tools::secrets;

pub const HELP: &str = "Usage: airgap scrub-transcripts [--dry-run] [--path DIR]...\n\nRedacts secrets in agent session transcripts: every *.jsonl file under ~/.claude/projects\n(Claude Code) and ~/.factory/sessions (Factory Droid), or under each --path DIR instead.\nIt replaces private keys, cloud and API tokens, JWTs, bearer tokens, URL passwords and\nsecret-looking assignments (API_KEY=..., \"password\": ...) inside JSON string values with\n[REDACTED]. Message IDs, signatures and other structure stay unchanged, so sessions still resume.\nEach changed file is first copied to <file>.bak (or .bak.1, .bak.2, ... when that exists).\nThe backups still hold the original secrets: check the sessions, then delete them.\n--dry-run: only print how many values each file would lose; nothing is written.\nSecret values are never printed. Close running sessions first: a file that changes while it is\nscrubbed is skipped.\nA secret that reached a transcript was already sent to the model provider, so rotate it too.\n";

const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;

/// JSON keys whose string values are identifiers or encoded payloads, never secrets. Changing a
/// thinking-block signature or a message ID would break the session.
const SKIP_KEYS: &[&str] = &[
    "signature",
    "data",
    "id",
    "uuid",
    "parentUuid",
    "leafUuid",
    "sessionId",
    "session_id",
    "requestId",
    "messageId",
    "tool_use_id",
    "toolUseId",
];

pub fn run(args: &[String]) -> Result<()> {
    let mut dry_run = false;
    let mut roots = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                print!("{HELP}");
                return Ok(());
            }
            "--dry-run" => dry_run = true,
            "--path" => roots
                .push(PathBuf::from(args.next().context(
                    "--path needs a directory; run airgap scrub-transcripts --help",
                )?)),
            _ => bail!("unknown scrub-transcripts option; run airgap scrub-transcripts --help"),
        }
    }
    if roots.is_empty() {
        let home = crate::setup::home_dir().context("cannot find the home directory")?;
        roots = default_roots(&home);
    } else {
        for root in &roots {
            ensure!(root.is_dir(), "not a directory: {}", root.display());
        }
    }
    let mut files = Vec::new();
    for root in &roots {
        collect(root, &mut files);
    }
    files.sort();
    let (mut total, mut changed, mut failed) = (0, 0, 0);
    for path in &files {
        match scrub_file(path, dry_run) {
            Ok(Scrubbed { found: 0, .. }) => {}
            Ok(Scrubbed { found, backup }) => {
                total += found;
                changed += 1;
                match backup {
                    Some(backup) => println!(
                        "redacted {found} value(s) in {} (backup: {})",
                        path.display(),
                        backup.display()
                    ),
                    None => println!("would redact {found} value(s) in {}", path.display()),
                }
            }
            Err(error) => {
                failed += 1;
                eprintln!("skipped {}: {error:#}", path.display());
            }
        }
    }
    let scanned = files.len();
    match (dry_run, changed) {
        (_, 0) => println!("No secrets found in {scanned} transcript file(s)."),
        (true, _) => println!(
            "Dry run: {total} value(s) in {changed} of {scanned} transcript file(s) would be redacted. Nothing was written."
        ),
        (false, _) => println!(
            "Redacted {total} value(s) in {changed} of {scanned} transcript file(s). The .bak files still hold the original secrets: check the sessions, then delete them. Rotate every secret that was found; it was already sent to the model provider."
        ),
    }
    ensure!(
        failed == 0,
        "{failed} transcript file(s) could not be scrubbed"
    );
    Ok(())
}

/// Transcript directories of Claude Code and Factory Droid that exist under `home`.
pub fn default_roots(home: &Path) -> Vec<PathBuf> {
    [
        home.join(".claude").join("projects"),
        home.join(".factory").join("sessions"),
    ]
    .into_iter()
    .filter(|root| root.is_dir())
    .collect()
}

/// Every `*.jsonl` regular file below `dir`. Symlinks are not followed, so a link cannot point
/// the scrubber at files outside the transcript directories.
pub fn collect(dir: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if kind.is_dir() {
            collect(&path, files);
        } else if kind.is_file() && path.extension().is_some_and(|ext| ext == "jsonl") {
            files.push(path);
        }
    }
}

pub struct Scrubbed {
    /// Values redacted (or that would be, in a dry run).
    pub found: usize,
    /// The backup written before the file was replaced; `None` in a dry run or when unchanged.
    pub backup: Option<PathBuf>,
}

/// Redacts one transcript in place after copying it to a backup.
pub fn scrub_file(path: &Path, dry_run: bool) -> Result<Scrubbed> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(metadata.is_file(), "not a regular file");
    ensure!(metadata.len() <= MAX_FILE_BYTES, "larger than 1 GiB");
    let before = fs::read(path)?;
    let text = std::str::from_utf8(&before).context("not UTF-8")?;
    let (after, found) = scrub_jsonl(text);
    if found == 0 || dry_run {
        return Ok(Scrubbed {
            found,
            backup: None,
        });
    }
    let backup = backup_path(path);
    let mut copy = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&backup)
        .with_context(|| format!("cannot create {}", backup.display()))?;
    copy.write_all(&before)?;
    copy.set_permissions(metadata.permissions())?;
    copy.sync_all()?;
    drop(copy);
    let parent = path
        .parent()
        .context("transcript has no parent directory")?;
    let temp = parent.join(format!(".airgap-scrub-{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(after.as_bytes())?;
        file.set_permissions(metadata.permissions())?;
        file.sync_all()?;
        drop(file);
        ensure!(
            fs::read(path)? == before,
            "it changed while being scrubbed (is the session still running?)"
        );
        fs::rename(&temp, path).context("cannot replace the file")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
        let _ = fs::remove_file(&backup);
    }
    result?;
    Ok(Scrubbed {
        found,
        backup: Some(backup),
    })
}

fn backup_path(path: &Path) -> PathBuf {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let mut backup = path.with_file_name(format!("{name}.bak"));
    let mut index = 1;
    while backup.exists() {
        backup = path.with_file_name(format!("{name}.bak.{index}"));
        index += 1;
    }
    backup
}

/// Redacts every line of a JSONL document; see [`scrub_line`].
pub fn scrub_jsonl(text: &str) -> (String, usize) {
    let mut found = 0;
    let mut output = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let (body, ending) = match line.strip_suffix("\r\n") {
            Some(body) => (body, "\r\n"),
            None => match line.strip_suffix('\n') {
                Some(body) => (body, "\n"),
                None => (line, ""),
            },
        };
        let (scrubbed, count) = scrub_line(body);
        found += count;
        output.push_str(&scrubbed);
        output.push_str(ending);
    }
    (output, found)
}

/// Redacts secrets inside the string values of one JSON line and leaves every other byte
/// (key order, spacing, numbers) as it was. A line that is not valid JSON is returned unchanged.
pub fn scrub_line(line: &str) -> (Cow<'_, str>, usize) {
    if serde_json::from_str::<serde::de::IgnoredAny>(line).is_err() {
        return (Cow::Borrowed(line), 0);
    }
    let bytes = line.as_bytes();
    let (mut output, mut last, mut found) = (String::new(), 0, 0);
    let mut skip_at = None;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'"' {
            index += 1;
            continue;
        }
        let start = index;
        index += 1;
        while index < bytes.len() && bytes[index] != b'"' {
            index += if bytes[index] == b'\\' { 2 } else { 1 };
        }
        let end = (index + 1).min(bytes.len());
        index = end;
        let Ok(value) = serde_json::from_str::<String>(&line[start..end]) else {
            continue;
        };
        let rest = &line[end..];
        if let Some(after_colon) = rest.trim_start().strip_prefix(':') {
            if SKIP_KEYS.contains(&value.as_str()) {
                let value_start = line.len() - after_colon.trim_start().len();
                skip_at = Some(value_start);
            }
            continue;
        }
        if skip_at == Some(start) {
            continue;
        }
        let redaction = secrets::redact_known(&value);
        if redaction.redacted_items_count == 0 {
            continue;
        }
        let Ok(encoded) = serde_json::to_string(&redaction.sanitized_text) else {
            continue;
        };
        found += redaction.redacted_items_count;
        output.push_str(&line[last..start]);
        output.push_str(&encoded);
        last = end;
    }
    if found == 0 {
        return (Cow::Borrowed(line), 0);
    }
    output.push_str(&line[last..]);
    (Cow::Owned(output), found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn aws_key() -> String {
        format!("AKIA{}", "IOSFODNN7EXAMPLE")
    }

    #[test]
    fn scrub_line_redacts_values_and_keeps_everything_else() {
        let key = aws_key();
        let line = format!(
            r#"{{"uuid":"u-1","type":"user","message":{{"content":[{{"type":"tool_result","tool_use_id":"toolu_01","content":"AWS_ACCESS_KEY_ID={key}\nDB_PASSWORD=hunter2\n"}}]}},"z":1}}"#
        );
        let (scrubbed, found) = scrub_line(&line);
        assert_eq!(found, 2, "{scrubbed}");
        assert!(!scrubbed.contains(&key) && !scrubbed.contains("hunter2"));
        assert!(scrubbed.starts_with(r#"{"uuid":"u-1","type":"user","message""#));
        assert!(scrubbed.ends_with(r#","z":1}"#));
        let value: Value = serde_json::from_str(&scrubbed).unwrap();
        assert_eq!(
            value["message"]["content"][0]["content"],
            "AWS_ACCESS_KEY_ID=[REDACTED]\nDB_PASSWORD=[REDACTED]\n"
        );
        assert_eq!(value["message"]["content"][0]["tool_use_id"], "toolu_01");
    }

    #[test]
    fn scrub_line_leaves_ids_signatures_keys_and_bad_lines_alone() {
        let jwt = format!("eyJhbGciOiJIUzI1NiJ9.{}.c2lnbmF0dXJl", "eyJzdWIiOiIxIn0");
        let line = format!(
            r#"{{"signature":"{jwt}","requestId":"req_011CUabcdEFGH1234567890xyz","api_key":"plain","text":"see {jwt}"}}"#
        );
        let (scrubbed, found) = scrub_line(&line);
        assert_eq!(found, 1, "{scrubbed}");
        let value: Value = serde_json::from_str(&scrubbed).unwrap();
        assert_eq!(value["signature"], jwt);
        assert_eq!(value["requestId"], "req_011CUabcdEFGH1234567890xyz");
        assert_eq!(value["api_key"], "plain");
        assert_eq!(value["text"], "see [REDACTED]");
        for line in [
            "not json AKIAIOSFODNN7EXAMPLE",
            r#"{"text":"nothing here"}"#,
            "",
        ] {
            let (scrubbed, found) = scrub_line(line);
            assert_eq!((scrubbed.as_ref(), found), (line, 0));
        }
        let escaped = r#"{"text":"quote \" and \\ then token=abcdef123456 end"}"#;
        let (scrubbed, found) = scrub_line(escaped);
        assert_eq!(found, 1);
        let value: Value = serde_json::from_str(&scrubbed).unwrap();
        assert_eq!(value["text"], "quote \" and \\ then token=[REDACTED] end");
    }

    #[test]
    fn scrub_file_writes_a_backup_and_dry_run_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let sessions = dir.path().join("project");
        fs::create_dir_all(&sessions).unwrap();
        let path = sessions.join("s.jsonl");
        let key = aws_key();
        let original =
            format!("{{\"text\":\"clean\"}}\r\n{{\"text\":\"key {key}\"}}\nnot json {key}\n");
        fs::write(&path, &original).unwrap();
        fs::write(sessions.join("notes.txt"), format!("{key}\n")).unwrap();

        let mut files = Vec::new();
        collect(dir.path(), &mut files);
        assert_eq!(files.as_slice(), std::slice::from_ref(&path));

        let dry = scrub_file(&path, true).unwrap();
        assert_eq!((dry.found, dry.backup.is_none()), (1, true));
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert!(!sessions.join("s.jsonl.bak").exists());

        let done = scrub_file(&path, false).unwrap();
        assert_eq!(done.found, 1);
        assert_eq!(
            done.backup.as_deref(),
            Some(sessions.join("s.jsonl.bak").as_path())
        );
        assert_eq!(
            fs::read_to_string(sessions.join("s.jsonl.bak")).unwrap(),
            original
        );
        let scrubbed = fs::read_to_string(&path).unwrap();
        assert_eq!(
            scrubbed,
            format!("{{\"text\":\"clean\"}}\r\n{{\"text\":\"key [REDACTED]\"}}\nnot json {key}\n")
        );
        assert_eq!(scrub_file(&path, false).unwrap().found, 0);

        fs::write(&path, &original).unwrap();
        let again = scrub_file(&path, false).unwrap();
        assert_eq!(
            again.backup.as_deref(),
            Some(sessions.join("s.jsonl.bak.1").as_path()),
            "an earlier backup is never overwritten"
        );
        assert!(fs::read_dir(&sessions)
            .unwrap()
            .flatten()
            .all(|entry| !entry.file_name().to_string_lossy().ends_with(".tmp")));
    }

    #[test]
    fn default_roots_are_claude_and_droid_transcripts_that_exist() {
        let home = tempfile::tempdir().unwrap();
        assert!(default_roots(home.path()).is_empty());
        fs::create_dir_all(home.path().join(".factory/sessions")).unwrap();
        assert_eq!(
            default_roots(home.path()),
            [home.path().join(".factory").join("sessions")]
        );
        fs::create_dir_all(home.path().join(".claude/projects")).unwrap();
        assert_eq!(default_roots(home.path()).len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn collect_does_not_follow_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("x.jsonl"), "{}\n").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("x.jsonl"), dir.path().join("y.jsonl"))
            .unwrap();
        let mut files = Vec::new();
        collect(dir.path(), &mut files);
        assert!(files.is_empty(), "{files:?}");
    }
}
