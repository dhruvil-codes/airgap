use std::{collections::BTreeMap, io::Cursor};

use anyhow::{ensure, Context, Result};
use flate2::{write::GzEncoder, Compression};
use reqwest::multipart;

use crate::{
    backend::{self, SandboxHandle},
    config::Backend,
    gmi::response_json,
};

use super::AgentBox;

pub type Files = BTreeMap<String, String>;
pub const MAX_FILES_BYTES: usize = 8 * 1024 * 1024;

// /tmp is a 1 GiB tmpfs; package managers need the 20 GiB root disk.
pub(super) const WORKSPACE_SETUP: &str = "mkdir -p /workspace /root/tmp && export TMPDIR=/root/tmp && tar -xzf /tmp/airgap-input.tar.gz -C /workspace && (corepack enable 2>/dev/null || true)";

pub(super) fn workspace_script(command: &str) -> String {
    format!(
        "cd /workspace || exit 1\nexport TMPDIR=/root/tmp\nexport PNPM_HOME=/root/.local/share/pnpm\nexport PATH=\"$PNPM_HOME:$PATH\"\nexec sh -c {}\n",
        shell_quote(command)
    )
}

pub(super) fn validate_command(command: &str) -> Result<()> {
    ensure!(
        !command.trim().is_empty() && command.len() <= 64 * 1024 && !command.contains('\0'),
        "command must contain 1..65536 bytes without NUL"
    );
    Ok(())
}

pub(super) fn validate_image(image: &str) -> Result<()> {
    ensure!(
        !image.trim().is_empty() && image.len() <= 512 && !image.chars().any(char::is_control),
        "invalid image reference"
    );
    Ok(())
}

impl AgentBox {
    pub(super) async fn upload(&self, id: &SandboxHandle, archive: Vec<u8>) -> Result<()> {
        self.upload_bytes(
            id,
            "/tmp/airgap-input.tar.gz",
            "airgap-input.tar.gz",
            "application/gzip",
            archive,
        )
        .await
    }

    pub(super) async fn upload_bytes(
        &self,
        sandbox: &SandboxHandle,
        remote_path: &str,
        file_name: &str,
        mime: &str,
        bytes: Vec<u8>,
    ) -> Result<()> {
        match self.config.backend {
            Backend::AgentBox => {
                self.gmi_upload(&sandbox.id, remote_path, file_name, mime, bytes)
                    .await
            }
            Backend::E2b => {
                backend::e2b::upload(
                    &self.client,
                    &self.config,
                    sandbox,
                    remote_path,
                    file_name,
                    mime,
                    bytes,
                )
                .await
            }
            Backend::Docker => backend::docker::upload(sandbox, remote_path, bytes).await,
        }
    }

    async fn gmi_upload(
        &self,
        id: &str,
        remote_path: &str,
        file_name: &str,
        mime: &str,
        bytes: Vec<u8>,
    ) -> Result<()> {
        const UPLOAD: &str = "GMI AgentBox POST /tasks/.../files";
        let form = multipart::Form::new().part(
            "file",
            multipart::Part::bytes(bytes)
                .file_name(file_name.to_owned())
                .mime_str(mime)?,
        );
        let response = self
            .client
            .post(format!(
                "{}/tasks/{id}/files",
                self.config.agentbox_base_url
            ))
            .bearer_auth(
                self.config
                    .agentbox_key
                    .as_deref()
                    .context("missing compute key")?,
            )
            .query(&[("path", remote_path)])
            .multipart(form)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("{UPLOAD}: network request failed"))?;
        response_json(response, UPLOAD).await?;
        Ok(())
    }
}

/// present and writable; otherwise installs use a per-sandbox local store.
pub const PREWARMED_PNPM_STORE: &str = "/opt/airgap/cache/pnpm";
pub const PREWARMED_CARGO_HOME: &str = "/opt/airgap/cache/cargo";
const LEGACY_PNPM_STORE: &str = "/opt/airgap/pnpm-store";
pub const LOCAL_PNPM_STORE: &str = "/root/.local/share/pnpm/store";
/// Empty store used to retry an install when a pre-warmed or hydrated store is missing packages or corrupt.
pub const CLEAN_PNPM_STORE: &str = "/root/tmp/pnpm-store-clean";
const MAX_CACHE_ARCHIVE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Shell lines that pick the pnpm store and `CARGO_HOME`, preferring pre-warmed template caches.
/// Sets `AIRGAP_PNPM_CACHED=1` when the chosen store was not created fresh for this run.
pub fn package_store_setup() -> String {
    format!(
        r#"AIRGAP_PNPM_CACHED=0
if [ -d {prewarmed} ] && [ -w {prewarmed} ]; then
  export PNPM_STORE_DIR={prewarmed}
  AIRGAP_PNPM_CACHED=1
  echo "AIRGAP_INFO: using pre-warmed pnpm store {prewarmed}" >&2
elif [ -d {legacy} ] && [ -w {legacy} ]; then
  export PNPM_STORE_DIR={legacy}
  AIRGAP_PNPM_CACHED=1
  echo "AIRGAP_INFO: using pre-warmed pnpm store {legacy}" >&2
else
  export PNPM_STORE_DIR={local}
fi
# pnpm re-hashes every store file against the lockfile integrity before linking it.
export npm_config_verify_store_integrity=true
if [ -d {cargo} ] && [ -w {cargo} ]; then
  export CARGO_HOME={cargo}
  echo "AIRGAP_INFO: using pre-warmed cargo home {cargo}" >&2
fi"#,
        prewarmed = PREWARMED_PNPM_STORE,
        legacy = LEGACY_PNPM_STORE,
        local = LOCAL_PNPM_STORE,
        cargo = PREWARMED_CARGO_HOME,
    )
}

/// Shell lines that fetch `<cache_base_url>/pnpm-<sha256(pnpm-lock.yaml)>.tar.zst` and unpack it
/// into `$PNPM_STORE_DIR`. A missing, oversized, or corrupt archive is skipped so the install
/// falls back to the network.
pub fn pnpm_cache_hydration(cache_base_url: Option<&str>) -> String {
    let Some(base) = cache_base_url else {
        return String::new();
    };
    format!(
        r#"if [ -f pnpm-lock.yaml ] && command -v curl >/dev/null 2>&1 && command -v zstd >/dev/null 2>&1; then
  LOCK_HASH="$(sha256sum pnpm-lock.yaml | awk '{{print $1}}')"
  case "$LOCK_HASH" in
    *[!0-9a-f]*) LOCK_HASH="" ;;
  esac
  if [ "${{#LOCK_HASH}}" -eq 64 ]; then
    CACHE_ARCHIVE=/root/tmp/pnpm-cache.tar.zst
    if curl -fsSL --max-time 30 --max-filesize {max_bytes} {base_q}"/pnpm-${{LOCK_HASH}}.tar.zst" -o "$CACHE_ARCHIVE" 2>/dev/null \
      && zstd -tq -T0 "$CACHE_ARCHIVE" 2>/dev/null; then
      mkdir -p "$PNPM_STORE_DIR"
      # Even a partial extraction leaves the store dirty, so mark it cached to enable the clean-store retry.
      AIRGAP_PNPM_CACHED=1
      if zstd -dcq -T0 "$CACHE_ARCHIVE" | tar --no-same-owner --no-same-permissions -xf - -C "$PNPM_STORE_DIR" 2>/dev/null; then
        echo "AIRGAP_INFO: hydrated pnpm store from lockfile cache pnpm-${{LOCK_HASH}}" >&2
      else
        echo "AIRGAP_INFO: lockfile cache extraction failed; continuing with network install" >&2
      fi
    else
      echo "AIRGAP_INFO: no usable lockfile cache for pnpm-${{LOCK_HASH}}; continuing with network install" >&2
    fi
    rm -f "$CACHE_ARCHIVE"
  fi
fi"#,
        max_bytes = MAX_CACHE_ARCHIVE_BYTES,
        base_q = shell_quote(base)
    )
}

pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

pub fn validate_files(files: &Files) -> Result<()> {
    ensure!(files.len() <= 2000, "maximum 2000 files per snapshot");
    let mut total = 0usize;
    for (path, content) in files {
        ensure!(
            !path.is_empty()
                && path.len() <= 240
                && !path.contains(['\\', ':'])
                && !path.chars().any(char::is_control),
            "invalid snapshot path"
        );
        ensure!(
            path.split('/').all(|part| !part.is_empty()
                && part != "."
                && part != ".."
                && !part.eq_ignore_ascii_case(".git")),
            "paths must be relative without traversal or .git metadata"
        );
        total = total
            .checked_add(path.len() + content.len())
            .context("snapshot size overflow")?;
        ensure!(total <= MAX_FILES_BYTES, "snapshot exceeds 8 MiB limit");
    }
    Ok(())
}

impl AgentBox {
    pub(super) fn pack_snapshot(
        &self,
        files: &Files,
        binary: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Vec<u8>> {
        for (path, bytes) in binary {
            self.honeytokens.check_outgoing(
                &format!("uploaded file {path:?}"),
                &String::from_utf8_lossy(bytes),
            )?;
        }
        pack_with_binary(files, binary)
    }
}

pub fn pack_files(files: &Files) -> Result<Vec<u8>> {
    pack_with_binary(files, &BTreeMap::new())
}

fn pack_with_binary(files: &Files, binary: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>> {
    validate_files(files)?;
    let total = files
        .iter()
        .map(|(path, text)| path.len() + text.len())
        .sum::<usize>()
        + binary.values().map(Vec::len).sum::<usize>();
    ensure!(total <= MAX_FILES_BYTES, "snapshot exceeds 8 MiB limit");
    let mut archive = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    for (path, content) in files {
        let content = binary.get(path).map_or(content.as_bytes(), Vec::as_slice);
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        archive.append_data(&mut header, path, Cursor::new(content))?;
    }
    Ok(archive.into_inner()?.finish()?)
}

#[test]
fn binary_tar_roundtrip() {
    let path = String::from("testdata/sample.zip");
    let data = vec![80, 75, 255, 0];
    let archive = pack_with_binary(
        &Files::from([(path.clone(), String::new())]),
        &BTreeMap::from([(path.clone(), data.clone())]),
    )
    .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    tar::Archive::new(flate2::read::GzDecoder::new(&archive[..]))
        .unpack(tmp.path())
        .unwrap();
    assert_eq!(std::fs::read(tmp.path().join(path)).unwrap(), data);
}

pub fn detect_image(files: &Files) -> &'static str {
    if files.contains_key("Cargo.toml") || files.keys().any(|p| p.ends_with(".rs")) {
        "docker.io/library/rust:1-bookworm"
    } else if files.contains_key("package.json")
        || files.keys().any(|p| {
            p.ends_with(".ts")
                || p.ends_with(".tsx")
                || p.ends_with(".js")
                || p.ends_with(".jsx")
                || p.ends_with(".mjs")
                || p.ends_with(".cjs")
        })
    {
        crate::config::DEFAULT_NODE_IMAGE
    } else {
        "docker.io/library/python:3.12-bookworm"
    }
}
