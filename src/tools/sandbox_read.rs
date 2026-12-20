use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use rmcp::schemars;
use serde::{Deserialize, Serialize};

use crate::gmi::agentbox::{shell_quote, AgentBox};

pub const DEFAULT_READ_MAX_BYTES: usize = 128 * 1024;
pub const MIN_READ_MAX_BYTES: usize = 1024;
pub const MAX_READ_MAX_BYTES: usize = 512 * 1024;
pub const DEFAULT_READ_MAX_ENTRIES: usize = 500;
pub const MIN_READ_MAX_ENTRIES: usize = 1;
pub const MAX_READ_MAX_ENTRIES: usize = 2000;
pub const DEFAULT_READ_TIMEOUT_SECS: u64 = 30;
pub const MAX_READ_TIMEOUT_SECS: u64 = 120;
const WORKSPACE_ROOT: &str = "/workspace";

/// What to retrieve from a kept sandbox's `/workspace`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ReadMode {
    /// Read a single regular file at `path` under `/workspace`.
    #[default]
    File,
    /// List relative files, directories, and symlinks under `/workspace` (or `path`).
    List,
    /// Return a unified `git diff` of workspace changes (plus untracked file paths).
    Diff,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadRequest {
    /// `sandbox_id` returned by an earlier `airgap_sandbox_run` call that set `keep_alive_secs`.
    pub sandbox_id: String,
    /// What to read: "file" (default, read one regular file at `path`), "list" (list entries
    /// under `/workspace` or `path`), or "diff" (unified `git diff` of workspace changes,
    /// optionally scoped to `path`).
    pub mode: Option<ReadMode>,
    /// Relative path inside `/workspace` (no leading `/`, no `..`, no `.git`, no control
    /// characters). Required when `mode` is "file"; optional subdirectory or path filter for
    /// "list" and "diff".
    pub path: Option<String>,
    /// Maximum bytes returned for file content or diff output (1024..=524288, default 131072).
    /// Larger files or diffs are truncated to this cap and `truncated` is set to true.
    #[schemars(range(min = 1024, max = 524_288))]
    pub max_bytes: Option<usize>,
    /// Maximum entries returned when `mode` is "list" (1..=2000, default 500).
    #[schemars(range(min = 1, max = 2000))]
    pub max_entries: Option<usize>,
    /// Execution timeout in seconds for the read command (1..=120, default 30).
    #[schemars(range(min = 1, max = 120))]
    pub timeout_secs: Option<u64>,
}

/// Encoding of `ReadResult.content`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContentEncoding {
    Utf8,
    Base64,
}

/// A single entry inside `/workspace` returned by `mode: "list"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceEntry {
    /// Path relative to `/workspace`.
    pub path: String,
    /// Entry kind: "file", "dir", or "symlink".
    pub kind: String,
    /// File size in bytes for regular files (omitted for directories and symlinks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Structured result of `airgap_sandbox_read`.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct ReadResult {
    pub sandbox_id: String,
    pub mode: ReadMode,
    /// Resolved relative path inside `/workspace` ("." for the workspace root).
    pub path: String,
    /// File content (`mode: "file"`) or unified git diff (`mode: "diff"`), with secrets redacted
    /// when `encoding` is "utf8".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// Encoding of `content` ("utf8" for text/diffs, "base64" for binary files).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<ContentEncoding>,
    /// Workspace entries returned when `mode` is "list".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<WorkspaceEntry>,
    /// Raw byte length returned in `content` (before base64 encoding for binary files).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_returned: Option<usize>,
    /// Full byte length of the source file or diff before truncation, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    /// True when file content, diff output, or directory listing hit `max_bytes` or `max_entries`.
    pub truncated: bool,
    /// Untracked non-ignored files reported alongside `mode: "diff"` (up to 200 paths).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub untracked_files: Vec<String>,
    /// Number of secret values redacted from UTF-8 content, diff, or paths.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub redacted_items_count: usize,
    /// Remaining lifetime of the kept sandbox in seconds.
    pub lifetime_remaining_secs: u64,
}

/// Validates and normalizes a caller-supplied relative workspace path.
pub(crate) fn validate_read_path(mode: ReadMode, path: Option<&str>) -> Result<String> {
    let raw = match path {
        None => match mode {
            ReadMode::File => bail!("mode=\"file\" requires `path` relative to /workspace"),
            ReadMode::List | ReadMode::Diff => return Ok(".".into()),
        },
        Some(value) => value.trim_end_matches('/'),
    };
    if raw == "." {
        ensure!(
            mode != ReadMode::File,
            "mode=\"file\" requires a file path, not \".\""
        );
        return Ok(".".into());
    }
    ensure!(
        !raw.is_empty() && raw.len() <= 240,
        "path must be 1..=240 bytes relative to /workspace"
    );
    ensure!(
        !raw.starts_with('/'),
        "path must be relative to /workspace (no leading '/')"
    );
    ensure!(
        !raw.contains(['\\', ':']) && !raw.chars().any(char::is_control),
        "path contains invalid characters"
    );
    ensure!(
        raw.split('/').all(|part| {
            !part.is_empty() && part != "." && part != ".." && !part.eq_ignore_ascii_case(".git")
        }),
        "path must stay inside /workspace without traversal or .git metadata"
    );
    Ok(raw.to_owned())
}

fn validate_limits(request: &ReadRequest) -> Result<(usize, usize, u64)> {
    ensure!(
        !request.sandbox_id.trim().is_empty() && !request.sandbox_id.chars().any(char::is_control),
        "sandbox_id must be a non-empty identifier"
    );
    let max_bytes = request.max_bytes.unwrap_or(DEFAULT_READ_MAX_BYTES);
    ensure!(
        (MIN_READ_MAX_BYTES..=MAX_READ_MAX_BYTES).contains(&max_bytes),
        "max_bytes must be between {MIN_READ_MAX_BYTES} and {MAX_READ_MAX_BYTES}"
    );
    let max_entries = request.max_entries.unwrap_or(DEFAULT_READ_MAX_ENTRIES);
    ensure!(
        (MIN_READ_MAX_ENTRIES..=MAX_READ_MAX_ENTRIES).contains(&max_entries),
        "max_entries must be between {MIN_READ_MAX_ENTRIES} and {MAX_READ_MAX_ENTRIES}"
    );
    let timeout = request.timeout_secs.unwrap_or(DEFAULT_READ_TIMEOUT_SECS);
    ensure!(
        (1..=MAX_READ_TIMEOUT_SECS).contains(&timeout),
        "timeout must be between 1 and {MAX_READ_TIMEOUT_SECS}"
    );
    Ok((max_bytes, max_entries, timeout))
}

/// Builds a portable POSIX `sh` helper script to read from `/workspace` safely.
pub(crate) fn build_read_script(
    mode: ReadMode,
    rel_path: &str,
    max_bytes: usize,
    max_entries: usize,
    nonce: &str,
) -> String {
    build_read_script_in(
        WORKSPACE_ROOT,
        mode,
        rel_path,
        max_bytes,
        max_entries,
        nonce,
    )
}

fn build_read_script_in(
    workspace_root: &str,
    mode: ReadMode,
    rel_path: &str,
    max_bytes: usize,
    max_entries: usize,
    nonce: &str,
) -> String {
    let root_q = shell_quote(workspace_root);
    let rel_q = shell_quote(rel_path);
    let nonce_q = shell_quote(nonce);
    let preamble = format!(
        r#"#!/bin/sh
set -u
NONCE={nonce_q}
BASE="$(cd -P -- {root_q} 2>/dev/null && pwd -P)" || {{
  echo "AIRGAP_READ_ERR:workspace directory {workspace_root} does not exist" >&2
  exit 20
}}
command -v base64 >/dev/null 2>&1 || {{
  echo "AIRGAP_READ_ERR:base64 utility is not available in this sandbox" >&2
  exit 24
}}
if stat -c '%s' /dev/null >/dev/null 2>&1; then
  STAT_FMT=gnu
elif stat -f '%z' /dev/null >/dev/null 2>&1; then
  STAT_FMT=bsd
else
  STAT_FMT=wc
fi
file_size() {{
  case "$STAT_FMT" in
    gnu) stat -c '%s' "$1" 2>/dev/null ;;
    bsd) stat -f '%z' "$1" 2>/dev/null ;;
    *) wc -c < "$1" 2>/dev/null | tr -d '[:space:]' ;;
  esac
}}
resolve_path() {{
  if command -v realpath >/dev/null 2>&1; then
    realpath "$1" 2>/dev/null
  elif readlink -f "$1" >/dev/null 2>&1; then
    readlink -f "$1" 2>/dev/null
  elif [ ! -L "$1" ]; then
    _dir="$(cd -P -- "$(dirname "$1")" 2>/dev/null && pwd -P)" || return 1
    printf '%s/%s\n' "$_dir" "$(basename "$1")"
  else
    return 1
  fi
}}
check_no_git() {{
  case "$1" in
    "$BASE/.git"|"$BASE/.git/"*|"$BASE/"*/.git|"$BASE/"*/.git/*)
      echo "AIRGAP_READ_ERR:.git metadata cannot be read" >&2
      exit 21
      ;;
  esac
}}
"#
    );

    let body = match mode {
        ReadMode::File => format!(
            r#"REL={rel_q}
TARGET="$BASE/$REL"
if [ ! -e "$TARGET" ] && [ ! -L "$TARGET" ]; then
  echo "AIRGAP_READ_ERR:file not found: $REL" >&2
  exit 22
fi
if [ -d "$TARGET" ]; then
  echo 'AIRGAP_READ_ERR:path is a directory; use mode="list" to inspect it' >&2
  exit 23
fi
REAL="$(resolve_path "$TARGET")" || {{
  echo "AIRGAP_READ_ERR:cannot resolve path safely inside /workspace" >&2
  exit 21
}}
case "$REAL" in
  "$BASE"/*) ;;
  *)
    echo "AIRGAP_READ_ERR:path escapes /workspace" >&2
    exit 21
    ;;
esac
check_no_git "$REAL"
if [ ! -f "$REAL" ]; then
  echo "AIRGAP_READ_ERR:path is not a regular file" >&2
  exit 23
fi
if [ ! -r "$REAL" ]; then
  echo "AIRGAP_READ_ERR:file is not readable" >&2
  exit 23
fi
SIZE="$(file_size "$REAL")"
printf 'AIRGAP_READ_%s:SIZE=%s\n' "$NONCE" "$SIZE"
printf 'AIRGAP_READ_%s:BEGIN\n' "$NONCE"
head -c {max_bytes} "$REAL" | base64 | tr -d '\r\n'
printf '\nAIRGAP_READ_%s:END\n' "$NONCE"
"#
        ),
        ReadMode::List => format!(
            r#"REL={rel_q}
if [ "$REL" = "." ]; then
  TARGET="$BASE"
else
  TARGET="$BASE/$REL"
fi
if [ ! -e "$TARGET" ] && [ ! -L "$TARGET" ]; then
  echo "AIRGAP_READ_ERR:directory not found: $REL" >&2
  exit 22
fi
if [ ! -d "$TARGET" ]; then
  echo 'AIRGAP_READ_ERR:path is not a directory; use mode="file" to read it' >&2
  exit 23
fi
REAL="$(cd -P -- "$TARGET" 2>/dev/null && pwd -P)" || {{
  echo "AIRGAP_READ_ERR:cannot resolve directory inside /workspace" >&2
  exit 21
}}
case "$REAL" in
  "$BASE"|"$BASE"/*) ;;
  *)
    echo "AIRGAP_READ_ERR:path escapes /workspace" >&2
    exit 21
    ;;
esac
check_no_git "$REAL"
TMP_LIST="/tmp/airgap-read-list.$$"
TMP_OUT="/tmp/airgap-read-out.$$"
trap 'rm -f "$TMP_LIST" "$TMP_OUT"' EXIT
cd "$BASE" || exit 20
if [ "$REAL" = "$BASE" ]; then
  FIND_ROOT="."
else
  FIND_ROOT="./${{REAL#"$BASE"/}}"
fi
find "$FIND_ROOT" \( -name .git \) -prune -o \( -type f -o -type d -o -type l \) -print 2>/dev/null | LC_ALL=C sort > "$TMP_LIST"
COUNT=0
TRUNCATED=0
: > "$TMP_OUT"
SELF_REL="${{FIND_ROOT#./}}"
while IFS= read -r entry; do
  clean="${{entry#./}}"
  if [ -z "$clean" ] || [ "$clean" = "." ] || [ "$clean" = "$SELF_REL" ]; then
    continue
  fi
  COUNT=$((COUNT + 1))
  if [ "$COUNT" -gt {max_entries} ]; then
    TRUNCATED=1
    break
  fi
  if [ -L "./$clean" ]; then
    printf 'symlink\t\t%s\n' "$clean" >> "$TMP_OUT"
  elif [ -d "./$clean" ]; then
    printf 'dir\t\t%s\n' "$clean" >> "$TMP_OUT"
  elif [ -f "./$clean" ]; then
    sz="$(file_size "./$clean")"
    printf 'file\t%s\t%s\n' "$sz" "$clean" >> "$TMP_OUT"
  fi
done < "$TMP_LIST"
printf 'AIRGAP_READ_%s:TRUNCATED=%s\n' "$NONCE" "$TRUNCATED"
printf 'AIRGAP_READ_%s:BEGIN\n' "$NONCE"
base64 < "$TMP_OUT" | tr -d '\r\n'
printf '\nAIRGAP_READ_%s:END\n' "$NONCE"
"#
        ),
        ReadMode::Diff => format!(
            r#"command -v git >/dev/null 2>&1 || {{
  echo "AIRGAP_READ_ERR:git is not installed in this sandbox" >&2
  exit 24
}}
cd "$BASE" || exit 20
if ! git -c safe.directory="$BASE" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo 'AIRGAP_READ_ERR:workspace is not a git repository; use mode="list" or mode="file" to inspect artifacts' >&2
  exit 25
fi
REL={rel_q}
if [ "$REL" != "." ] && {{ [ -e "$BASE/$REL" ] || [ -L "$BASE/$REL" ]; }}; then
  REAL="$(resolve_path "$BASE/$REL")" || {{
    echo "AIRGAP_READ_ERR:cannot resolve path safely inside /workspace" >&2
    exit 21
  }}
  case "$REAL" in
    "$BASE"|"$BASE"/*) ;;
    *)
      echo "AIRGAP_READ_ERR:path escapes /workspace" >&2
      exit 21
      ;;
  esac
  check_no_git "$REAL"
fi
TMP="$(mktemp -d)" || exit 26
TMP_DIFF="$TMP/diff"
TMP_UNTRACKED="$TMP/untracked"
trap 'rm -f "$TMP_DIFF" "$TMP_UNTRACKED"; rmdir "$TMP"' EXIT
repo_git() {{ git -c safe.directory="$BASE" --literal-pathspecs "$@"; }}
if ! TREE="$(repo_git rev-parse --verify HEAD 2>/dev/null)"; then
  repo_git symbolic-ref -q HEAD >/dev/null || exit 25
  TREE="$(repo_git hash-object -t tree --stdin </dev/null)" || exit 25
fi
repo_git diff --no-color "$TREE" -- "$REL" > "$TMP_DIFF" || exit 26
repo_git ls-files --others --exclude-standard -- "$REL" > "$TMP_UNTRACKED" || exit 26
SIZE="$(file_size "$TMP_DIFF")"
printf 'AIRGAP_READ_%s:SIZE=%s\n' "$NONCE" "$SIZE"
printf 'AIRGAP_READ_%s:BEGIN\n' "$NONCE"
head -c {max_bytes} "$TMP_DIFF" | base64 | tr -d '\r\n'
printf '\nAIRGAP_READ_%s:END\n' "$NONCE"
printf 'AIRGAP_READ_%s:UNTRACKED_BEGIN\n' "$NONCE"
head -n 200 "$TMP_UNTRACKED" | base64 | tr -d '\r\n'
printf '\nAIRGAP_READ_%s:UNTRACKED_END\n' "$NONCE"
"#
        ),
    };

    format!("{preamble}{body}")
}

#[derive(Debug)]
struct FramedPayload {
    size: Option<u64>,
    truncated_flag: bool,
    payload: Vec<u8>,
    untracked: Option<Vec<u8>>,
}

fn extract_block(stdout: &str, begin_marker: &str, end_marker: &str) -> Result<Vec<u8>> {
    let start = stdout
        .find(begin_marker)
        .context("sandbox read output missing payload start marker")?
        + begin_marker.len();
    let rest = &stdout[start..];
    let rest = rest
        .strip_prefix("\r\n")
        .or_else(|| rest.strip_prefix('\n'))
        .unwrap_or(rest);
    let end = rest
        .find(end_marker)
        .context("sandbox read output missing payload end marker")?;
    let b64: String = rest[..end]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if b64.is_empty() {
        return Ok(Vec::new());
    }
    STANDARD
        .decode(b64.as_bytes())
        .context("sandbox read output contained invalid base64 payload")
}

fn parse_framed_output(stdout: &str, nonce: &str, expect_untracked: bool) -> Result<FramedPayload> {
    let prefix = format!("AIRGAP_READ_{nonce}:");
    let size_prefix = format!("{prefix}SIZE=");
    let trunc_prefix = format!("{prefix}TRUNCATED=");
    let mut size = None;
    let mut truncated_flag = false;
    for line in stdout.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(val) = line.strip_prefix(&size_prefix) {
            size = val.trim().parse::<u64>().ok();
        } else if let Some(val) = line.strip_prefix(&trunc_prefix) {
            truncated_flag = val.trim() == "1";
        }
    }
    let payload = extract_block(stdout, &format!("{prefix}BEGIN"), &format!("{prefix}END"))?;
    let untracked = if expect_untracked {
        Some(extract_block(
            stdout,
            &format!("{prefix}UNTRACKED_BEGIN"),
            &format!("{prefix}UNTRACKED_END"),
        )?)
    } else {
        None
    };
    Ok(FramedPayload {
        size,
        truncated_flag,
        payload,
        untracked,
    })
}

fn extract_script_error(stderr: &str) -> Option<String> {
    stderr
        .lines()
        .find_map(|line| line.trim().strip_prefix("AIRGAP_READ_ERR:"))
        .map(str::to_owned)
}

/// Decodes `bytes` as UTF-8 text when valid (and free of NUL bytes). When `truncated` is true
/// and the cut split a trailing multi-byte UTF-8 codepoint, trims only the incomplete tail so
/// truncated text files stay UTF-8 rather than flipping to base64.
fn decode_utf8_text(bytes: &[u8], truncated: bool) -> Option<&str> {
    if bytes.contains(&0) {
        return None;
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => Some(text),
        Err(err) if truncated && err.error_len().is_none() => {
            std::str::from_utf8(&bytes[..err.valid_up_to()]).ok()
        }
        Err(_) => None,
    }
}

fn decode_utf8_lossy_trimmed(bytes: &[u8], truncated: bool) -> String {
    let slice = match std::str::from_utf8(bytes) {
        Ok(text) => return text.to_owned(),
        Err(err) if truncated && err.error_len().is_none() => &bytes[..err.valid_up_to()],
        Err(_) => bytes,
    };
    String::from_utf8_lossy(slice).into_owned()
}

fn parse_list_entries(raw: &str) -> Vec<WorkspaceEntry> {
    let mut entries = Vec::new();
    for line in raw.lines() {
        let mut parts = line.splitn(3, '\t');
        let (Some(kind), Some(size), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if path.is_empty() {
            continue;
        }
        let size_bytes = if kind == "file" {
            size.trim().parse::<u64>().ok()
        } else {
            None
        };
        entries.push(WorkspaceEntry {
            path: path.to_owned(),
            kind: kind.to_owned(),
            size_bytes,
        });
    }
    entries
}

/// Checks decoded content for honeytokens; on tripwire, destroys the compromised kept sandbox
/// before returning the tripwire error.
async fn check_incoming_or_destroy(
    agentbox: &AgentBox,
    sandbox_id: &str,
    where_found: &str,
    text: &str,
) -> Result<()> {
    if let Err(err) = agentbox.honeytokens().check_incoming(where_found, text) {
        let _ = agentbox.close_kept(sandbox_id).await;
        return Err(err);
    }
    Ok(())
}

pub async fn read(agentbox: &AgentBox, request: ReadRequest) -> Result<ReadResult> {
    let mode = request.mode.unwrap_or_default();
    let (max_bytes, max_entries, timeout_secs) = validate_limits(&request)?;
    let rel_path = validate_read_path(mode, request.path.as_deref())?;
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let script = build_read_script(mode, &rel_path, max_bytes, max_entries, &nonce);

    let (raw, info) = agentbox
        .exec_raw_kept(&request.sandbox_id, script, timeout_secs)
        .await?;

    let stderr_lossy = String::from_utf8_lossy(&raw.stderr);
    check_incoming_or_destroy(
        agentbox,
        &request.sandbox_id,
        "sandbox read stderr",
        &stderr_lossy,
    )
    .await?;

    if raw.exit_code != 0 {
        if let Some(msg) = extract_script_error(&stderr_lossy) {
            let (sanitized, _) = agentbox.sanitize_with_count(&msg);
            bail!("{sanitized}");
        }
        let (sanitized_err, _) = agentbox.sanitize_with_count(stderr_lossy.trim());
        if sanitized_err.is_empty() {
            bail!("sandbox read failed with exit code {}", raw.exit_code);
        }
        bail!(
            "sandbox read failed with exit code {}: {}",
            raw.exit_code,
            sanitized_err
        );
    }

    ensure!(
        !raw.stdout_truncated,
        "sandbox read output exceeded provider stream limit; lower max_bytes and retry"
    );
    let stdout_str = String::from_utf8_lossy(&raw.stdout);
    let framed = parse_framed_output(&stdout_str, &nonce, mode == ReadMode::Diff)?;

    match mode {
        ReadMode::File => {
            let total_bytes = framed.size.unwrap_or(framed.payload.len() as u64);
            let truncated = total_bytes > framed.payload.len() as u64;
            let lossy = String::from_utf8_lossy(&framed.payload);
            check_incoming_or_destroy(
                agentbox,
                &request.sandbox_id,
                &format!("file {rel_path:?} from kept sandbox"),
                &lossy,
            )
            .await?;

            if let Some(text) = decode_utf8_text(&framed.payload, truncated) {
                let bytes_returned = text.len();
                let (sanitized, redacted_items_count) = agentbox.sanitize_with_count(text);
                Ok(ReadResult {
                    sandbox_id: info.sandbox_id,
                    mode,
                    path: rel_path,
                    content: Some(sanitized),
                    encoding: Some(ContentEncoding::Utf8),
                    entries: Vec::new(),
                    bytes_returned: Some(bytes_returned),
                    total_bytes: Some(total_bytes),
                    truncated,
                    untracked_files: Vec::new(),
                    redacted_items_count,
                    lifetime_remaining_secs: info.lifetime_remaining_secs,
                })
            } else {
                let bytes_returned = framed.payload.len();
                Ok(ReadResult {
                    sandbox_id: info.sandbox_id,
                    mode,
                    path: rel_path,
                    content: Some(STANDARD.encode(&framed.payload)),
                    encoding: Some(ContentEncoding::Base64),
                    entries: Vec::new(),
                    bytes_returned: Some(bytes_returned),
                    total_bytes: Some(total_bytes),
                    truncated,
                    untracked_files: Vec::new(),
                    redacted_items_count: 0,
                    lifetime_remaining_secs: info.lifetime_remaining_secs,
                })
            }
        }
        ReadMode::List => {
            let raw_list = String::from_utf8_lossy(&framed.payload);
            check_incoming_or_destroy(
                agentbox,
                &request.sandbox_id,
                "directory listing from kept sandbox",
                &raw_list,
            )
            .await?;
            let (sanitized, redacted_items_count) = agentbox.sanitize_with_count(&raw_list);
            let entries = parse_list_entries(&sanitized);
            Ok(ReadResult {
                sandbox_id: info.sandbox_id,
                mode,
                path: rel_path,
                content: None,
                encoding: None,
                entries,
                bytes_returned: None,
                total_bytes: None,
                truncated: framed.truncated_flag,
                untracked_files: Vec::new(),
                redacted_items_count,
                lifetime_remaining_secs: info.lifetime_remaining_secs,
            })
        }
        ReadMode::Diff => {
            let total_bytes = framed.size.unwrap_or(framed.payload.len() as u64);
            let truncated = total_bytes > framed.payload.len() as u64;
            let raw_diff = decode_utf8_lossy_trimmed(&framed.payload, truncated);
            check_incoming_or_destroy(
                agentbox,
                &request.sandbox_id,
                "git diff from kept sandbox",
                &raw_diff,
            )
            .await?;
            let untracked_bytes = framed.untracked.unwrap_or_default();
            let raw_untracked = String::from_utf8_lossy(&untracked_bytes);
            check_incoming_or_destroy(
                agentbox,
                &request.sandbox_id,
                "untracked file list from kept sandbox",
                &raw_untracked,
            )
            .await?;
            let bytes_returned = raw_diff.len();
            let (sanitized_diff, diff_redacted) = agentbox.sanitize_with_count(&raw_diff);
            let (sanitized_untracked, untracked_redacted) =
                agentbox.sanitize_with_count(&raw_untracked);
            let untracked_files: Vec<String> = sanitized_untracked
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect();
            Ok(ReadResult {
                sandbox_id: info.sandbox_id,
                mode,
                path: rel_path,
                content: Some(sanitized_diff),
                encoding: Some(ContentEncoding::Utf8),
                entries: Vec::new(),
                bytes_returned: Some(bytes_returned),
                total_bytes: Some(total_bytes),
                truncated,
                untracked_files,
                redacted_items_count: diff_redacted.saturating_add(untracked_redacted),
                lifetime_remaining_secs: info.lifetime_remaining_secs,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_read_path_accepts_safe_relative_paths_and_rejects_escapes() {
        assert_eq!(
            validate_read_path(ReadMode::File, Some("src/main.rs")).unwrap(),
            "src/main.rs"
        );
        assert_eq!(
            validate_read_path(ReadMode::File, Some("dist/output/")).unwrap(),
            "dist/output"
        );
        assert_eq!(validate_read_path(ReadMode::List, None).unwrap(), ".");
        assert_eq!(validate_read_path(ReadMode::List, Some(".")).unwrap(), ".");
        assert_eq!(validate_read_path(ReadMode::Diff, None).unwrap(), ".");
        assert_eq!(
            validate_read_path(ReadMode::Diff, Some("src/lib.rs")).unwrap(),
            "src/lib.rs"
        );

        assert!(validate_read_path(ReadMode::File, None).is_err());
        assert!(validate_read_path(ReadMode::File, Some(".")).is_err());
        assert!(validate_read_path(ReadMode::File, Some("")).is_err());
        for bad in [
            "/etc/passwd",
            "../secret",
            "a/../../etc/passwd",
            "a/./b",
            "a//b",
            "a\\b",
            "C:foo",
            "a\nb",
            "a\0b",
            ".git",
            ".git/config",
            "sub/.GIT/HEAD",
        ] {
            for mode in [ReadMode::File, ReadMode::List, ReadMode::Diff] {
                assert!(
                    validate_read_path(mode, Some(bad)).is_err(),
                    "expected {mode:?} to reject {bad:?}"
                );
            }
        }
    }

    #[test]
    fn validate_limits_enforces_bounds() {
        let base = |max_bytes, max_entries, timeout_secs| ReadRequest {
            sandbox_id: "sbx_abc".into(),
            mode: Some(ReadMode::File),
            path: Some("a.txt".into()),
            max_bytes,
            max_entries,
            timeout_secs,
        };
        assert_eq!(
            validate_limits(&base(None, None, None)).unwrap(),
            (
                DEFAULT_READ_MAX_BYTES,
                DEFAULT_READ_MAX_ENTRIES,
                DEFAULT_READ_TIMEOUT_SECS
            )
        );
        assert!(validate_limits(&base(Some(512), None, None)).is_err());
        assert!(validate_limits(&base(Some(MAX_READ_MAX_BYTES + 1), None, None)).is_err());
        assert!(validate_limits(&base(None, Some(0), None)).is_err());
        assert!(validate_limits(&base(None, Some(MAX_READ_MAX_ENTRIES + 1), None)).is_err());
        assert!(validate_limits(&base(None, None, Some(0))).is_err());
        assert!(validate_limits(&base(None, None, Some(MAX_READ_TIMEOUT_SECS + 1))).is_err());
        let empty_id = ReadRequest {
            sandbox_id: "   ".into(),
            ..base(None, None, None)
        };
        assert!(validate_limits(&empty_id).is_err());
    }

    #[test]
    fn decode_utf8_text_handles_binary_and_split_multibyte_truncation() {
        assert_eq!(decode_utf8_text(b"hello", false), Some("hello"));
        assert_eq!(decode_utf8_text(b"bin\0data", false), None);
        assert_eq!(decode_utf8_text(&[0xff, 0xfe], false), None);

        // "hié" is b"hi\xc3\xa9"; cutting after 3 bytes leaves a split trailing UTF-8 char.
        let full = "hié".as_bytes();
        assert_eq!(full.len(), 4);
        assert_eq!(decode_utf8_text(&full[..3], false), None);
        assert_eq!(decode_utf8_text(&full[..3], true), Some("hi"));
    }

    #[test]
    fn parse_framed_output_decodes_file_list_and_diff() {
        let nonce = "deadbeef";
        let stdout = format!(
            "AIRGAP_READ_{nonce}:SIZE=11\nAIRGAP_READ_{nonce}:BEGIN\n{}\nAIRGAP_READ_{nonce}:END\n",
            STANDARD.encode("hello world")
        );
        let parsed = parse_framed_output(&stdout, nonce, false).unwrap();
        assert_eq!(parsed.size, Some(11));
        assert_eq!(parsed.payload, b"hello world");
        assert!(!parsed.truncated_flag);

        let list_raw = "dir\t\tsrc\nfile\t42\tsrc/main.rs\nsymlink\t\tlink\n";
        let list_stdout = format!(
            "AIRGAP_READ_{nonce}:TRUNCATED=1\nAIRGAP_READ_{nonce}:BEGIN\n{}\nAIRGAP_READ_{nonce}:END\n",
            STANDARD.encode(list_raw)
        );
        let parsed = parse_framed_output(&list_stdout, nonce, false).unwrap();
        assert!(parsed.truncated_flag);
        let entries = parse_list_entries(&String::from_utf8(parsed.payload).unwrap());
        assert_eq!(
            entries,
            vec![
                WorkspaceEntry {
                    path: "src".into(),
                    kind: "dir".into(),
                    size_bytes: None,
                },
                WorkspaceEntry {
                    path: "src/main.rs".into(),
                    kind: "file".into(),
                    size_bytes: Some(42),
                },
                WorkspaceEntry {
                    path: "link".into(),
                    kind: "symlink".into(),
                    size_bytes: None,
                },
            ]
        );

        let diff_stdout = format!(
            "AIRGAP_READ_{nonce}:SIZE=5\nAIRGAP_READ_{nonce}:BEGIN\n{}\nAIRGAP_READ_{nonce}:END\nAIRGAP_READ_{nonce}:UNTRACKED_BEGIN\n{}\nAIRGAP_READ_{nonce}:UNTRACKED_END\n",
            STANDARD.encode("+new\n"),
            STANDARD.encode("gen.txt\n")
        );
        let parsed = parse_framed_output(&diff_stdout, nonce, true).unwrap();
        assert_eq!(parsed.payload, b"+new\n");
        assert_eq!(parsed.untracked.unwrap(), b"gen.txt\n");
    }

    #[cfg(unix)]
    #[test]
    fn generated_posix_script_reads_lists_diffs_and_blocks_symlink_escapes() {
        use std::{os::unix::fs::symlink, process::Command};

        let outer = tempfile::tempdir().unwrap();
        let ws = outer.path().join("workspace");
        let outside_file = outer.path().join("secret.txt");
        let outside_dir = outer.path().join("outside_dir");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::write(&outside_file, "TOP_SECRET").unwrap();
        std::fs::write(outside_dir.join("leak.txt"), "OUTSIDE").unwrap();
        std::fs::write(ws.join("src/hello.txt"), "hello world\n").unwrap();
        std::fs::write(ws.join("bin.dat"), [0u8, 1, 2, 255]).unwrap();
        symlink(&outside_file, ws.join("escape_file")).unwrap();
        symlink(&outside_dir, ws.join("escape_dir")).unwrap();
        symlink(ws.join("src/hello.txt"), ws.join("inside_link")).unwrap();

        let run_sh = |mode, rel, max_bytes, max_entries, nonce| {
            let script = build_read_script_in(
                ws.to_str().unwrap(),
                mode,
                rel,
                max_bytes,
                max_entries,
                nonce,
            );
            Command::new("sh").arg("-c").arg(script).output().unwrap()
        };

        // 1. Read regular UTF-8 file
        let out = run_sh(ReadMode::File, "src/hello.txt", 1024, 100, "n1");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let framed =
            parse_framed_output(&String::from_utf8_lossy(&out.stdout), "n1", false).unwrap();
        assert_eq!(framed.size, Some(12));
        assert_eq!(framed.payload, b"hello world\n");

        // 2. Truncate file to 5 bytes
        let out = run_sh(ReadMode::File, "src/hello.txt", 5, 100, "n2");
        assert!(out.status.success());
        let framed =
            parse_framed_output(&String::from_utf8_lossy(&out.stdout), "n2", false).unwrap();
        assert_eq!(framed.size, Some(12));
        assert_eq!(framed.payload, b"hello");

        // 3. Read binary file cleanly
        let out = run_sh(ReadMode::File, "bin.dat", 1024, 100, "n3");
        assert!(out.status.success());
        let framed =
            parse_framed_output(&String::from_utf8_lossy(&out.stdout), "n3", false).unwrap();
        assert_eq!(framed.payload, vec![0u8, 1, 2, 255]);

        // 4. Inside-workspace symlink is allowed
        let out = run_sh(ReadMode::File, "inside_link", 1024, 100, "n4");
        assert!(out.status.success());
        let framed =
            parse_framed_output(&String::from_utf8_lossy(&out.stdout), "n4", false).unwrap();
        assert_eq!(framed.payload, b"hello world\n");

        // 5. Symlink escaping /workspace is blocked!
        let out = run_sh(ReadMode::File, "escape_file", 1024, 100, "n5");
        assert!(!out.status.success());
        assert_eq!(
            extract_script_error(&String::from_utf8_lossy(&out.stderr)).as_deref(),
            Some("path escapes /workspace")
        );

        // 6. File under symlinked directory escaping /workspace is blocked!
        let out = run_sh(ReadMode::File, "escape_dir/leak.txt", 1024, 100, "n6");
        assert!(!out.status.success());
        assert_eq!(
            extract_script_error(&String::from_utf8_lossy(&out.stderr)).as_deref(),
            Some("path escapes /workspace")
        );

        // 7. Listing a symlinked directory escaping /workspace is blocked!
        let out = run_sh(ReadMode::List, "escape_dir", 1024, 100, "n7");
        assert!(!out.status.success());
        assert_eq!(
            extract_script_error(&String::from_utf8_lossy(&out.stderr)).as_deref(),
            Some("path escapes /workspace")
        );

        // 8. List workspace root (does not traverse symlinks, supports max_entries truncation)
        let out = run_sh(ReadMode::List, ".", 1024, 2, "n8");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let framed =
            parse_framed_output(&String::from_utf8_lossy(&out.stdout), "n8", false).unwrap();
        assert!(framed.truncated_flag);
        let entries = parse_list_entries(&String::from_utf8(framed.payload).unwrap());
        assert_eq!(entries.len(), 2);

        // 9. Diff fails cleanly when workspace is not a git repo
        let out = run_sh(ReadMode::Diff, ".", 1024, 100, "n9");
        assert!(!out.status.success());
        assert!(extract_script_error(&String::from_utf8_lossy(&out.stderr))
            .unwrap_or_default()
            .contains("not a git repository"));

        // 10. Real git repo: diff + untracked files + symlink into .git/config blocked
        if Command::new("git").arg("--version").output().is_ok() {
            let run_git = |args: &[&str]| {
                assert!(Command::new("git")
                    .current_dir(&ws)
                    .args(args)
                    .status()
                    .unwrap()
                    .success());
            };
            run_git(&["init", "-q"]);
            run_git(&["config", "user.email", "test@example.com"]);
            run_git(&["config", "user.name", "Test"]);
            run_git(&["add", "src/hello.txt"]);
            for path in [".", "src/hello.txt"] {
                let out = run_sh(ReadMode::Diff, path, 4096, 100, "first");
                assert!(out.status.success(), "{out:?}");
                let framed =
                    parse_framed_output(&String::from_utf8_lossy(&out.stdout), "first", true)
                        .unwrap();
                assert!(String::from_utf8_lossy(&framed.payload).contains("+hello world"));
            }
            run_git(&["commit", "-q", "-m", "init"]);
            std::fs::write(ws.join("src/hello.txt"), "hello updated\n").unwrap();
            std::fs::write(ws.join("new_artifact.txt"), "generated\n").unwrap();
            symlink(ws.join(".git/config"), ws.join("git_cfg_link")).unwrap();

            // Symlink to .git/config is blocked!
            let out = run_sh(ReadMode::File, "git_cfg_link", 1024, 100, "n10");
            assert!(!out.status.success());
            assert_eq!(
                extract_script_error(&String::from_utf8_lossy(&out.stderr)).as_deref(),
                Some(".git metadata cannot be read")
            );

            // List prunes .git
            let out = run_sh(ReadMode::List, ".", 1024, 100, "n11");
            assert!(out.status.success());
            let framed =
                parse_framed_output(&String::from_utf8_lossy(&out.stdout), "n11", false).unwrap();
            let entries = parse_list_entries(&String::from_utf8(framed.payload).unwrap());
            assert!(entries.iter().all(|e| !e.path.starts_with(".git")));

            // Diff returns unified diff + untracked files
            let out = run_sh(ReadMode::Diff, ".", 4096, 100, "n12");
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let framed =
                parse_framed_output(&String::from_utf8_lossy(&out.stdout), "n12", true).unwrap();
            let diff_text = String::from_utf8(framed.payload).unwrap();
            assert!(diff_text.contains("-hello world"), "{diff_text}");
            assert!(diff_text.contains("+hello updated"), "{diff_text}");
            let untracked = String::from_utf8(framed.untracked.unwrap()).unwrap();
            assert!(untracked.contains("new_artifact.txt"), "{untracked}");

            std::fs::write(ws.join(".git/index"), "invalid index").unwrap();
            let out = run_sh(ReadMode::Diff, ".", 4096, 100, "broken");
            assert!(!out.status.success(), "{out:?}");
            assert!(out.stdout.is_empty());
        }
    }
}
