//! Apply a unified git diff to an in-memory snapshot. `airgap_verify_patch` uses this when the
//! provider rejects the `git init && git apply` execution: the patched files are uploaded and the
//! test command runs through the plain sandbox path instead.

use anyhow::{anyhow, bail, ensure, Context, Result};

use crate::gmi::agentbox::{validate_files, Files};

/// Applies every file section in `diff` to `files` and returns the patched snapshot.
pub fn apply(files: &Files, diff: &str) -> Result<Files> {
    let mut patched = files.clone();
    let patches = parse(diff)?;
    ensure!(!patches.is_empty(), "expected a unified git diff");
    for patch in patches {
        patch.apply(&mut patched)?;
    }
    validate_files(&patched)?;
    Ok(patched)
}

struct FilePatch {
    old_path: Option<String>,
    new_path: Option<String>,
    rename_from: Option<String>,
    rename_to: Option<String>,
    new_file: bool,
    deleted_file: bool,
    header: String,
    hunks: Vec<Hunk>,
}

struct Hunk {
    old_start: usize,
    old_len: usize,
    new_len: usize,
    lines: Vec<HunkLine>,
}

struct HunkLine {
    kind: char,
    text: String,
    no_newline: bool,
}

fn parse(diff: &str) -> Result<Vec<FilePatch>> {
    let mut lines: Vec<&str> = diff.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    let mut sections: Vec<Vec<&str>> = Vec::new();
    for line in lines {
        if line.starts_with("diff --git ") {
            sections.push(vec![line]);
        } else {
            let section = sections
                .last_mut()
                .context("diff must start with 'diff --git '")?;
            section.push(line);
        }
    }
    sections
        .iter()
        .map(|section| parse_section(section))
        .collect()
}

fn parse_section(lines: &[&str]) -> Result<FilePatch> {
    let mut patch = FilePatch {
        old_path: None,
        new_path: None,
        rename_from: None,
        rename_to: None,
        new_file: false,
        deleted_file: false,
        header: lines[0].to_owned(),
        hunks: Vec::new(),
    };
    let mut index = 1;
    while index < lines.len() {
        let line = lines[index];
        if line.starts_with("@@") {
            let (hunk, next) = parse_hunk(lines, index)?;
            patch.hunks.push(hunk);
            index = next;
            continue;
        }
        if let Some(raw) = line.strip_prefix("--- ") {
            patch.old_path = diff_path(raw, "a/")?;
        } else if let Some(raw) = line.strip_prefix("+++ ") {
            patch.new_path = diff_path(raw, "b/")?;
        } else if let Some(raw) = line.strip_prefix("rename from ") {
            patch.rename_from = Some(quoted_path(raw)?);
        } else if let Some(raw) = line.strip_prefix("rename to ") {
            patch.rename_to = Some(quoted_path(raw)?);
        } else if let Some(mode) = line.strip_prefix("new file mode ") {
            patch.new_file = true;
            regular_mode(mode)?;
        } else if let Some(mode) = line.strip_prefix("deleted file mode ") {
            patch.deleted_file = true;
            regular_mode(mode)?;
        } else if let Some(mode) = line.strip_prefix("old mode ") {
            regular_mode(mode)?;
        } else if let Some(mode) = line.strip_prefix("new mode ") {
            regular_mode(mode)?;
        } else if line.starts_with("copy from ") || line.starts_with("copy to ") {
            bail!("copied files are not supported in a verification diff; send the copy as a new file");
        } else if line.starts_with("GIT binary patch") || line.starts_with("Binary files ") {
            bail!("binary diffs are not supported in a verification diff");
        } else if line.starts_with("index ")
            || line.starts_with("similarity index ")
            || line.starts_with("dissimilarity index ")
            || line.starts_with("diff --git ")
        {
            // Metadata that does not change how the content is applied.
        } else {
            bail!("unexpected line in a verification diff; send the output of `git diff`");
        }
        index += 1;
    }
    if patch.old_path.is_none()
        && patch.new_path.is_none()
        && patch.rename_from.is_none()
        && patch.rename_to.is_none()
    {
        let (old, new) = header_paths(&patch.header)?;
        if patch.new_file {
            patch.new_path = Some(new);
        } else if patch.deleted_file {
            patch.old_path = Some(old);
        } else {
            ensure!(
                old == new,
                "a diff section without --- and +++ headers renames the file; regenerate it with `git diff`"
            );
            patch.old_path = Some(old);
            patch.new_path = Some(new);
        }
    }
    ensure!(
        patch.old_path.is_some()
            || patch.new_path.is_some()
            || patch.rename_from.is_some()
            || patch.rename_to.is_some(),
        "a diff section names no file"
    );
    Ok(patch)
}

/// The fallback uploads regular 0644 files, so a patch that changes the file mode or type
/// cannot be represented faithfully.
fn regular_mode(raw: &str) -> Result<()> {
    let mode = raw.trim();
    ensure!(
        mode == "100644",
        "the diff changes a file mode or type ({mode}); the sandbox_run fallback uploads regular 0644 files and cannot test it"
    );
    Ok(())
}

/// Paths from a `diff --git` header, for empty-file sections that carry no `---`/`+++` lines.
fn header_paths(header: &str) -> Result<(String, String)> {
    let rest = header
        .strip_prefix("diff --git ")
        .context("malformed diff header")?;
    ensure!(
        !rest.starts_with('"'),
        "empty-file diffs with quoted paths are not supported by the sandbox_run fallback"
    );
    // The two halves name the same path, so use that to find the real split even when
    // the path itself contains " b/".
    let mut candidates = rest.match_indices(" b/").filter_map(|(index, _)| {
        let old = &rest[..index];
        let new = &rest[index + 3..];
        (old.strip_prefix("a/") == Some(new)).then_some((old, new))
    });
    let (Some((old, new)), None) = (candidates.next(), candidates.next()) else {
        bail!("cannot parse the paths in a diff --git header without --- and +++ lines");
    };
    Ok((
        validate_path(old.strip_prefix("a/").unwrap_or(old))?,
        validate_path(new)?,
    ))
}

fn parse_hunk(lines: &[&str], header: usize) -> Result<(Hunk, usize)> {
    let rest = lines[header]
        .strip_prefix("@@ -")
        .context("malformed hunk header")?;
    let (old, tail) = rest
        .split_once(" +")
        .context("malformed hunk header; expected '@@ -start,count +start,count @@'")?;
    let new = tail.split(" @@").next().context("malformed hunk header")?;
    let (old_start, old_len) = parse_range(old)?;
    let (_, new_len) = parse_range(new)?;
    let mut hunk = Hunk {
        old_start,
        old_len,
        new_len,
        lines: Vec::new(),
    };
    let mut index = header + 1;
    while index < lines.len() {
        let line = lines[index];
        if line.starts_with("@@") {
            break;
        }
        match line.chars().next() {
            Some(kind @ (' ' | '+' | '-')) => hunk.lines.push(HunkLine {
                kind,
                text: line[1..].to_owned(),
                no_newline: false,
            }),
            Some('\\') => {
                let last = hunk
                    .lines
                    .last_mut()
                    .context("unexpected no-newline marker in a hunk")?;
                ensure!(!last.no_newline, "duplicate no-newline marker in a hunk");
                last.no_newline = true;
            }
            _ => bail!("malformed hunk body; every line must start with space, '+' or '-'"),
        }
        index += 1;
    }
    ensure!(
        !hunk.lines.is_empty(),
        "a hunk contains no lines; regenerate the diff with `git diff`"
    );
    Ok((hunk, index))
}

fn parse_range(value: &str) -> Result<(usize, usize)> {
    let (start, len) = match value.split_once(',') {
        Some((start, len)) => (start, Some(len)),
        None => (value, None),
    };
    let start: usize = start.parse().context("invalid hunk line number")?;
    let len: usize = match len {
        Some(len) => len.parse().context("invalid hunk line count")?,
        None => 1,
    };
    Ok((start, len))
}

/// Parses a `---`/`+++` path, dropping the side prefix and rejecting unsafe targets.
fn diff_path(raw: &str, prefix: &str) -> Result<Option<String>> {
    let raw = raw.split('\t').next().unwrap_or(raw);
    if raw == "/dev/null" {
        return Ok(None);
    }
    let path = unquote(raw)?;
    let path = path.strip_prefix(prefix).unwrap_or(&path);
    Ok(Some(validate_path(path)?))
}

fn quoted_path(raw: &str) -> Result<String> {
    validate_path(&unquote(raw)?)
}

fn unquote(raw: &str) -> Result<String> {
    if !raw.starts_with('"') {
        return Ok(raw.to_owned());
    }
    ensure!(
        raw.len() >= 2 && raw.ends_with('"'),
        "unterminated quoted path in the diff"
    );
    let inner = &raw.as_bytes()[1..raw.len() - 1];
    let mut bytes = Vec::with_capacity(inner.len());
    let mut index = 0;
    while index < inner.len() {
        if inner[index] != b'\\' {
            bytes.push(inner[index]);
            index += 1;
            continue;
        }
        index += 1;
        let escape = *inner
            .get(index)
            .context("quoted path ends with a backslash")?;
        match escape {
            b'\\' | b'"' => bytes.push(escape),
            b't' => bytes.push(b'\t'),
            b'n' => bytes.push(b'\n'),
            b'r' => bytes.push(b'\r'),
            b'a' => bytes.push(0x07),
            b'b' => bytes.push(0x08),
            b'f' => bytes.push(0x0c),
            b'v' => bytes.push(0x0b),
            b'0'..=b'7' => {
                let mut value = (escape - b'0') as u16;
                let mut extra = 0;
                while extra < 2 {
                    match inner.get(index + 1) {
                        Some(next @ b'0'..=b'7') => {
                            value = value * 8 + (next - b'0') as u16;
                            index += 1;
                            extra += 1;
                        }
                        _ => break,
                    }
                }
                ensure!(value <= 255, "invalid octal escape in a quoted diff path");
                bytes.push(value as u8);
            }
            _ => bail!("unsupported escape in a quoted diff path"),
        }
        index += 1;
    }
    String::from_utf8(bytes).map_err(|_| anyhow!("diff path is not valid UTF-8"))
}

fn validate_path(path: &str) -> Result<String> {
    ensure!(
        !path.is_empty()
            && path.len() <= 240
            && !path.contains(['\\', ':'])
            && !path.chars().any(char::is_control),
        "invalid path in the diff"
    );
    ensure!(
        !path.starts_with('/')
            && path.split('/').all(|part| !part.is_empty()
                && part != "."
                && part != ".."
                && !part.eq_ignore_ascii_case(".git")),
        "diff paths must be relative without traversal or .git metadata"
    );
    ensure!(
        path != ".airgap" && !path.starts_with(".airgap/"),
        ".airgap is reserved for verification"
    );
    Ok(path.to_owned())
}

impl FilePatch {
    fn apply(self, files: &mut Files) -> Result<()> {
        let source = self.old_path.or(self.rename_from);
        let target = self.new_path.or(self.rename_to);
        match (source, target) {
            (Some(old), Some(new)) => {
                let base = files.get(&old).with_context(|| {
                    format!("the diff changes {old}, which is not in the base snapshot")
                })?;
                let patched = apply_hunks(base, &self.hunks, &old)?;
                if old == new {
                    files.insert(old, patched);
                } else {
                    ensure!(
                        !files.contains_key(&new),
                        "the diff renames {old} to {new}, but {new} already exists in the base snapshot"
                    );
                    files.remove(&old);
                    files.insert(new, patched);
                }
            }
            (None, Some(new)) => {
                ensure!(
                    !files.contains_key(&new),
                    "the diff creates {new}, but it already exists in the base snapshot"
                );
                let patched = apply_hunks("", &self.hunks, &new)?;
                files.insert(new, patched);
            }
            (Some(old), None) => {
                let base = files.get(&old).with_context(|| {
                    format!("the diff deletes {old}, which is not in the base snapshot")
                })?;
                let patched = apply_hunks(base, &self.hunks, &old)?;
                ensure!(
                    patched.is_empty(),
                    "the diff deletes {old}, but its hunks leave content behind"
                );
                files.remove(&old);
            }
            (None, None) => bail!("a diff section names no file"),
        }
        Ok(())
    }
}

fn apply_hunks(old: &str, hunks: &[Hunk], path: &str) -> Result<String> {
    let old_lines = lines_with_terminators(old);
    let mut out = String::with_capacity(old.len());
    let mut cursor = 0usize;
    for (index, hunk) in hunks.iter().enumerate() {
        let hunk_number = index + 1;
        // A zero-length old range names the line to insert after, not a line to replace.
        let start = if hunk.old_len == 0 {
            hunk.old_start
        } else {
            hunk.old_start.saturating_sub(1)
        };
        ensure!(
            start >= cursor && start <= old_lines.len(),
            "patch for {path} hunk {hunk_number} starts outside the remaining file"
        );
        for line in &old_lines[cursor..start] {
            out.push_str(line);
        }
        cursor = start;
        let mut consumed = 0usize;
        let mut produced = 0usize;
        for line in &hunk.lines {
            match line.kind {
                ' ' => {
                    let expected = expected_line(&line.text, line.no_newline);
                    ensure!(
                        old_lines
                            .get(cursor)
                            .is_some_and(|actual| *actual == expected),
                        "patch for {path} hunk {hunk_number} does not match the base file"
                    );
                    out.push_str(old_lines[cursor]);
                    cursor += 1;
                    consumed += 1;
                    produced += 1;
                }
                '-' => {
                    let expected = expected_line(&line.text, line.no_newline);
                    ensure!(
                        old_lines
                            .get(cursor)
                            .is_some_and(|actual| *actual == expected),
                        "patch for {path} hunk {hunk_number} does not match the base file"
                    );
                    cursor += 1;
                    consumed += 1;
                }
                '+' => {
                    out.push_str(&expected_line(&line.text, line.no_newline));
                    produced += 1;
                }
                _ => unreachable!("hunk lines are validated while parsing"),
            }
        }
        ensure!(
            consumed == hunk.old_len,
            "patch for {path} hunk {hunk_number} declares {} old lines but carries {consumed}",
            hunk.old_len
        );
        ensure!(
            produced == hunk.new_len,
            "patch for {path} hunk {hunk_number} declares {} new lines but produces {produced}",
            hunk.new_len
        );
    }
    for line in &old_lines[cursor..] {
        out.push_str(line);
    }
    Ok(out)
}

fn expected_line(text: &str, no_newline: bool) -> String {
    if no_newline {
        text.to_owned()
    } else {
        format!("{text}\n")
    }
}

/// Lines with their `\n` terminator, except a final line without one.
fn lines_with_terminators(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    for (index, byte) in text.bytes().enumerate() {
        if byte == b'\n' {
            lines.push(&text[start..=index]);
            start = index + 1;
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(entries: &[(&str, &str)]) -> Files {
        entries
            .iter()
            .map(|(path, content)| ((*path).into(), (*content).into()))
            .collect()
    }

    #[test]
    fn replaces_a_line() {
        let patched = apply(
            &files(&[("x", "old\n")]),
            "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n",
        )
        .unwrap();
        assert_eq!(patched["x"], "new\n");
    }

    #[test]
    fn adds_context_lines_in_place() {
        let base = "one\ntwo\nthree\nfour\n";
        let patched = apply(
            &files(&[("x", base)]),
            "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -2,2 +2,3 @@\n two\n+two-and-a-half\n three\n@@ -4 +5 @@\n-four\n+four!\n",
        )
        .unwrap();
        assert_eq!(patched["x"], "one\ntwo\ntwo-and-a-half\nthree\nfour!\n");
    }

    #[test]
    fn creates_and_deletes_files() {
        let patched = apply(
            &files(&[("gone", "a\nb\n"), ("keep", "k\n")]),
            "diff --git a/new b/new\nnew file mode 100644\n--- /dev/null\n+++ b/new\n@@ -0,0 +1,2 @@\n+a\n+b\ndiff --git a/gone b/gone\ndeleted file mode 100644\n--- a/gone\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-a\n-b\n",
        )
        .unwrap();
        assert_eq!(patched["new"], "a\nb\n");
        assert!(!patched.contains_key("gone"));
        assert_eq!(patched["keep"], "k\n");
    }

    #[test]
    fn renames_a_file_with_and_without_hunks() {
        let patched = apply(
            &files(&[("old.txt", "hello\n"), ("moved.txt", "same\n")]),
            "diff --git a/old.txt b/new.txt\nsimilarity index 100%\nrename from old.txt\nrename to new.txt\ndiff --git a/moved.txt b/other.txt\nsimilarity index 100%\nrename from moved.txt\nrename to other.txt\n--- a/moved.txt\n+++ b/other.txt\n@@ -1 +1 @@\n-same\n+changed\n",
        )
        .unwrap();
        assert_eq!(patched["new.txt"], "hello\n");
        assert!(!patched.contains_key("old.txt"));
        assert_eq!(patched["other.txt"], "changed\n");
        assert!(!patched.contains_key("moved.txt"));
    }

    #[test]
    fn keeps_a_missing_final_newline() {
        let patched = apply(
            &files(&[("x", "old")]),
            "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n\\ No newline at end of file\n+new\n\\ No newline at end of file\n",
        )
        .unwrap();
        assert_eq!(patched["x"], "new");
    }

    #[test]
    fn inserts_after_the_named_line() {
        let patched = apply(
            &files(&[("x", "a\nb\n")]),
            "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -2,0 +3 @@\n+c\n",
        )
        .unwrap();
        assert_eq!(patched["x"], "a\nb\nc\n");
        let patched = apply(
            &files(&[("x", "")]),
            "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -0,0 +1 @@\n+first\n",
        )
        .unwrap();
        assert_eq!(patched["x"], "first\n");
    }

    #[test]
    fn creates_and_deletes_empty_files_from_the_header() {
        let patched = apply(
            &files(&[("gone", "")]),
            "diff --git a/empty b/empty\nnew file mode 100644\nindex 0000000..e69de29\ndiff --git a/gone b/gone\ndeleted file mode 100644\nindex e69de29..0000000\n",
        )
        .unwrap();
        assert_eq!(patched["empty"], "");
        assert!(!patched.contains_key("gone"));
    }

    #[test]
    fn reads_empty_file_paths_containing_a_space_b_segment() {
        let patched = apply(
            &files(&[]),
            "diff --git a/x b/y b/x b/y\nnew file mode 100644\n",
        )
        .unwrap();
        assert_eq!(patched["x b/y"], "");
    }

    #[test]
    fn rejects_modes_the_fallback_cannot_represent() {
        for mode in ["100755", "120000"] {
            let diff = format!(
                "diff --git a/x b/x\nnew file mode {mode}\n--- /dev/null\n+++ b/x\n@@ -0,0 +1 @@\n+x\n"
            );
            let error = apply(&files(&[]), &diff).unwrap_err().to_string();
            assert!(error.contains("file mode or type"), "{error}");
        }
    }

    #[test]
    fn rejects_a_mismatched_hunk() {
        let error = apply(
            &files(&[("x", "actual\n")]),
            "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("does not match the base file"), "{error}");
    }

    #[test]
    fn rejects_traversal_and_reserved_paths() {
        for path in ["../escape", "/abs", ".git/config", ".airgap/patch.diff"] {
            let diff =
                format!("diff --git a/x b/x\n--- a/x\n+++ b/{path}\n@@ -1 +1 @@\n-old\n+new\n");
            assert!(
                apply(&files(&[("x", "old\n")]), &diff).is_err(),
                "{path} was accepted"
            );
        }
    }

    #[test]
    fn rejects_binary_diffs() {
        let error = apply(
            &files(&[("x", "old\n")]),
            "diff --git a/x b/x\nindex 1111111..2222222 100644\nGIT binary patch\nliteral 4\n",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("binary diffs are not supported"), "{error}");
    }

    #[test]
    fn parses_quoted_paths_with_spaces() {
        let patched = apply(
            &files(&[("sp ace.txt", "old\n")]),
            "diff --git \"a/sp ace.txt\" \"b/sp ace.txt\"\n--- \"a/sp ace.txt\"\n+++ \"b/sp ace.txt\"\n@@ -1 +1 @@\n-old\n+new\n",
        )
        .unwrap();
        assert_eq!(patched["sp ace.txt"], "new\n");
    }
}
