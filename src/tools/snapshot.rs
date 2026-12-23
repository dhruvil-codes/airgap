use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Component, Path},
    process::{Command, Stdio},
};

use anyhow::{bail, ensure, Context, Result};
use ignore::WalkBuilder;
use serde::Serialize;

use crate::{
    gmi::agentbox::{validate_files, Files, MAX_FILES_BYTES},
    tools::sandbox::SnapshotManifest,
};

pub const MAX_DISCOVERED_FILE_BYTES: u64 = 1024 * 1024;
const MAX_FILES: usize = 2000;

#[derive(Clone, Debug, Serialize)]
pub struct Snapshot {
    pub files: Files,
    #[serde(skip)]
    pub(crate) binary: std::collections::BTreeMap<String, Vec<u8>>,
    #[serde(skip)]
    source: &'static str,
    #[serde(skip)]
    commit: Option<String>,
    #[serde(skip)]
    tree: Option<String>,
    pub file_count: usize,
    pub file_paths: Vec<String>,
    pub skipped_binary_count: usize,
    pub skipped_binary_files: Vec<String>,
}

impl Snapshot {
    pub fn new(files: Files) -> Result<Self> {
        validate_files(&files)?;
        let file_paths = files.keys().cloned().collect();
        Ok(Self {
            source: if files.is_empty() { "none" } else { "files" },
            commit: None,
            tree: None,
            file_count: files.len(),
            files,
            binary: Default::default(),
            file_paths,
            skipped_binary_count: 0,
            skipped_binary_files: Vec::new(),
        })
    }

    fn insert(
        &mut self,
        path: String,
        bytes: Vec<u8>,
        include_binary: bool,
        total: &mut usize,
    ) -> Result<()> {
        let size = bytes.len();
        let content = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(err) if include_binary => {
                // Keep one path index for validation and image detection. The tar writer uses the original bytes.
                self.binary.insert(path.clone(), err.into_bytes());
                String::new()
            }
            Err(_) => {
                self.skipped_binary_count += 1;
                if self.skipped_binary_files.len() < 20 {
                    self.skipped_binary_files.push(path);
                }
                return Ok(());
            }
        };
        ensure!(
            self.files.len() < MAX_FILES,
            "maximum 2000 files per snapshot"
        );
        *total = checked_snapshot_size(*total, &path, size)?;
        ensure!(
            self.files.insert(path, content).is_none(),
            "duplicate snapshot path"
        );
        Ok(())
    }

    fn finish(mut self) -> Result<Self> {
        validate_files(&self.files)?;
        self.file_count = self.files.len();
        self.file_paths = self.files.keys().cloned().collect();
        Ok(self)
    }

    pub fn manifest(&self) -> SnapshotManifest {
        SnapshotManifest {
            snapshot_source: self.source,
            snapshot_sha256: crate::replay::snapshot_sha256(self),
            snapshot_commit: self.commit.clone(),
            snapshot_tree: self.tree.clone(),
            snapshot_binary_count: self.binary.len(),
            snapshot_file_count: self.file_count,
            snapshot_total_bytes: self
                .files
                .iter()
                .map(|(path, content)| path.len() + content.len())
                .sum::<usize>()
                + self.binary.values().map(Vec::len).sum::<usize>(),
            snapshot_file_paths: self.file_paths.iter().take(200).cloned().collect(),
            snapshot_paths_truncated: self.file_count > 200,
            skipped_binary_count: self.skipped_binary_count,
            skipped_binary_files: self.skipped_binary_files.clone(),
        }
    }
}

pub enum Source<'a> {
    Directory(&'a str),
    GitRef(&'a str),
}

pub fn load(source: Source<'_>) -> Result<Snapshot> {
    discover(source, false)
}

pub(crate) fn discover(source: Source<'_>, include_binary: bool) -> Result<Snapshot> {
    match source {
        Source::Directory(dir) => {
            let mut snapshot = load_directory(dir, include_binary)?;
            snapshot.source = "dir";
            Ok(snapshot)
        }
        Source::GitRef(git_ref) => load_git_ref(git_ref, include_binary),
    }
}

pub fn validate_source(
    files: Option<&Files>,
    dir: Option<&str>,
    git_ref: Option<&str>,
) -> Result<()> {
    ensure!(
        usize::from(files.is_some()) + usize::from(dir.is_some()) + usize::from(git_ref.is_some())
            == 1,
        "choose exactly one snapshot source: files, dir or git_ref"
    );
    Ok(())
}

fn load_directory(dir: &str, include_binary: bool) -> Result<Snapshot> {
    validate_source_path(dir)?;
    let mut selected = Path::new(dir).to_path_buf();
    let mut ancestors = Vec::new();
    while selected.as_os_str() != "" {
        ancestors.push(selected.clone());
        if !selected.pop() {
            break;
        }
    }
    for path in ancestors.iter().rev() {
        ensure!(
            !mandatory_excluded(path),
            "snapshot dir must not select a sensitive directory"
        );
        let metadata = fs::symlink_metadata(path).context("cannot inspect snapshot directory")?;
        ensure!(
            !metadata.file_type().is_symlink(),
            "snapshot dir must not contain a symlink or junction"
        );
    }
    let root = Path::new(dir).to_path_buf();
    ensure!(
        fs::symlink_metadata(&root)?.is_dir(),
        "snapshot dir must be a directory"
    );
    let excluded_root = root.clone();
    let mut overrides = ignore::overrides::OverrideBuilder::new(&root);
    for pattern in [
        "!.git",
        "!.airgap",
        "!.ssh",
        "!.gnupg",
        "!.aws",
        "!.docker",
        "!.kube",
        "!node_modules",
        "!target",
        "!.env",
        "!.env.*",
        "!*.tfstate",
        "!*.tfstate.backup",
        "!*.pem",
        "!*.key",
        "!*.p12",
        "!*.pfx",
        "!*.jks",
        "!*.keystore",
        "!*.kdbx",
        "!credentials",
        "!credentials.json",
        "!credentials.yml",
        "!credentials.yaml",
        "!credentials.xml",
        "!credentials.db",
        "!.git-credentials",
        "!.netrc",
        "!_netrc",
        "!.npmrc",
        "!.pypirc",
        "!auth.json",
        "!token.json",
        "!secrets.json",
        "!secrets.yml",
        "!secrets.yaml",
        "!id_rsa*",
        "!id_dsa*",
        "!id_ecdsa*",
        "!id_ed25519*",
    ] {
        overrides.add(pattern)?;
    }
    let mut snapshot = Snapshot::new(Files::new())?;
    let mut total_bytes = 0usize;
    for entry in WalkBuilder::new(&root)
        .hidden(false)
        .overrides(overrides.build()?)
        .follow_links(false)
        .max_filesize(Some(MAX_DISCOVERED_FILE_BYTES))
        .require_git(false)
        .filter_entry(move |entry| {
            entry
                .path()
                .strip_prefix(&excluded_root)
                .is_ok_and(|path| !mandatory_excluded(path))
        })
        .build()
    {
        let entry = entry.context("cannot walk snapshot directory")?;
        if entry.depth() == 0 || !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let relative = entry.path().strip_prefix(&root)?;
        let Some(path) = archive_path(relative) else {
            continue;
        };
        if mandatory_excluded(Path::new(&path)) {
            continue;
        }
        let bytes = read_bounded(entry.path())?;
        snapshot.insert(path, bytes, include_binary, &mut total_bytes)?;
    }
    snapshot.finish()
}

fn load_git_ref(git_ref: &str, include_binary: bool) -> Result<Snapshot> {
    ensure!(
        !git_ref.trim().is_empty() && !git_ref.contains('\0'),
        "git_ref must not be empty or contain NUL"
    );
    if (4..40).contains(&git_ref.len()) && git_ref.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let matches = git(&["rev-parse", &format!("--disambiguate={git_ref}")])?;
        ensure!(
            matches
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty())
                .count()
                == 1,
            "git_ref is an ambiguous object prefix"
        );
    }
    // Resolve a moving ref once. A peeled tag may point to a tree rather than a commit.
    let object = git(&[
        "rev-parse",
        "--verify",
        "--end-of-options",
        &format!("{git_ref}^{{}}"),
    ])?;
    let object = String::from_utf8(object).context("git returned a non-UTF-8 object id")?;
    let object = object.trim();
    let tree = git(&[
        "rev-parse",
        "--verify",
        "--end-of-options",
        &format!("{object}^{{tree}}"),
    ])?;
    let tree = String::from_utf8(tree).context("git returned a non-UTF-8 tree id")?;
    let tree = tree.trim();
    ensure!(
        matches!(tree.len(), 40 | 64) && tree.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "git returned an invalid tree id"
    );
    let entries = git(&["ls-tree", "-r", "-z", tree])?;
    let mut blobs = Vec::new();
    for entry in entries
        .split(|byte| *byte == 0)
        .filter(|line| !line.is_empty())
    {
        let separator = entry
            .iter()
            .position(|byte| *byte == b'\t')
            .context("git returned an invalid tree entry")?;
        let (metadata, path) = entry.split_at(separator);
        let path = &path[1..];
        let fields = metadata
            .split(|byte| *byte == b' ')
            .filter(|field| !field.is_empty())
            .collect::<Vec<_>>();
        ensure!(fields.len() == 3, "git returned an invalid tree entry");
        ensure!(fields[1] != b"commit", "git snapshot contains a submodule");
        ensure!(fields[0] != b"120000", "git snapshot contains a symlink");
        ensure!(
            matches!(fields[0], b"100644" | b"100755") && fields[1] == b"blob",
            "git snapshot contains an unsupported entry"
        );
        ensure!(
            matches!(fields[2].len(), 40 | 64) && fields[2].iter().all(u8::is_ascii_hexdigit),
            "git returned an invalid blob id"
        );
        let path = archive_path_bytes(path).context("invalid path in git tree")?;
        if mandatory_excluded(Path::new(&path)) {
            continue;
        }
        ensure!(blobs.len() < MAX_FILES, "maximum 2000 files per snapshot");
        blobs.push((fields[2].to_vec(), path));
    }
    let mut snapshot = read_git_blobs(&blobs, include_binary)?;
    snapshot.source = "git_ref";
    snapshot.commit = (object != tree).then(|| object.to_owned());
    snapshot.tree = Some(tree.to_owned());
    Ok(snapshot)
}

fn git(args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new("git")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .context("could not run git")?;
    ensure!(
        output.status.success(),
        "git_ref is not a valid committed tree in the server working directory"
    );
    Ok(output.stdout)
}

fn read_git_blobs(blobs: &[(Vec<u8>, String)], include_binary: bool) -> Result<Snapshot> {
    let mut child = Command::new("git")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env("GIT_OPTIONAL_LOCKS", "0")
        .spawn()
        .context("could not run git cat-file")?;
    let mut input = child
        .stdin
        .take()
        .context("git cat-file stdin unavailable")?;
    let object_ids = blobs.iter().map(|(oid, _)| oid.clone()).collect::<Vec<_>>();
    let writer = std::thread::spawn(move || -> std::io::Result<()> {
        for oid in object_ids {
            input.write_all(&oid)?;
            input.write_all(b"\n")?;
        }
        input.flush()
    });
    let mut output = BufReader::new(
        child
            .stdout
            .take()
            .context("git cat-file stdout unavailable")?,
    );
    let mut snapshot = Snapshot::new(Files::new())?;
    let mut total_bytes = 0usize;
    for (expected_oid, path) in blobs {
        let mut header = Vec::new();
        output
            .by_ref()
            .take(256)
            .read_until(b'\n', &mut header)
            .context("cannot read git blob header")?;
        let fields = header.split(|byte| *byte == b' ').collect::<Vec<_>>();
        ensure!(fields.len() == 3, "git returned an invalid blob header");
        ensure!(
            fields[0] == expected_oid && fields[1] == b"blob",
            "git returned the wrong object"
        );
        let size = std::str::from_utf8(fields[2])?
            .trim_end()
            .parse::<u64>()
            .context("invalid git blob size")?;
        ensure!(
            size <= MAX_DISCOVERED_FILE_BYTES,
            "git snapshot contains a file over the 1 MiB limit"
        );
        let mut bytes = vec![0; size as usize];
        output.read_exact(&mut bytes)?;
        let mut newline = [0];
        output.read_exact(&mut newline)?;
        ensure!(newline == *b"\n", "invalid git blob separator");
        snapshot.insert(path.clone(), bytes, include_binary, &mut total_bytes)?;
    }
    writer
        .join()
        .map_err(|_| anyhow::anyhow!("git cat-file writer stopped"))??;
    let status = child.wait().context("could not wait for git cat-file")?;
    ensure!(status.success(), "git cat-file failed");
    snapshot.finish()
}

fn checked_snapshot_size(total: usize, path: &str, size: usize) -> Result<usize> {
    let total = total
        .checked_add(path.len() + size)
        .context("snapshot size overflow")?;
    ensure!(total <= MAX_FILES_BYTES, "snapshot exceeds 8 MiB limit");
    Ok(total)
}

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let file = fs::File::open(path).context("cannot read snapshot file")?;
    let mut bytes = Vec::new();
    file.take(MAX_DISCOVERED_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("cannot read snapshot file")?;
    ensure!(
        bytes.len() as u64 <= MAX_DISCOVERED_FILE_BYTES,
        "snapshot file grew beyond the per-file limit"
    );
    Ok(bytes)
}

fn validate_source_path(value: &str) -> Result<()> {
    ensure!(!value.is_empty(), "snapshot dir must not be empty");
    let path = Path::new(value);
    ensure!(
        !value.split(['/', '\\']).any(|component| component == ".."),
        "snapshot dir must not contain traversal"
    );
    ensure!(!path.is_absolute(), "snapshot dir must be relative");
    for component in path.components() {
        match component {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir => bail!("snapshot dir must not contain traversal"),
            Component::RootDir | Component::Prefix(_) => {
                bail!("snapshot dir must be relative without a drive prefix")
            }
        }
    }
    ensure!(
        !value.chars().any(char::is_control),
        "snapshot dir contains a control character"
    );
    Ok(())
}

fn archive_path_bytes(path: &[u8]) -> Option<String> {
    let path = std::str::from_utf8(path).ok()?;
    archive_path(Path::new(path))
}

fn archive_path(path: &Path) -> Option<String> {
    let parts = path
        .components()
        .map(|component| match component {
            Component::Normal(part) => part.to_str().map(str::to_owned),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn mandatory_excluded(path: &Path) -> bool {
    let components = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(value) => value.to_str(),
            _ => None,
        })
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>();
    if components.iter().any(|part| {
        matches!(
            part.as_str(),
            ".git"
                | ".airgap"
                | ".ssh"
                | ".gnupg"
                | ".aws"
                | ".docker"
                | ".kube"
                | "node_modules"
                | "target"
        )
    }) || components
        .windows(2)
        .any(|pair| pair == [".config", "gcloud"])
    {
        return true;
    }
    let Some(name) = components.last() else {
        return false;
    };
    name == ".env"
        || name.starts_with(".env.")
        || name.ends_with(".tfstate")
        || name.ends_with(".tfstate.backup")
        || matches!(
            name.as_str(),
            "credentials"
                | "credentials.json"
                | "credentials.yml"
                | "credentials.yaml"
                | "credentials.xml"
                | "credentials.db"
                | ".git-credentials"
                | ".netrc"
                | "_netrc"
                | ".npmrc"
                | ".pypirc"
                | "auth.json"
                | "token.json"
                | "secrets.json"
                | "secrets.yml"
                | "secrets.yaml"
        )
        || ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
        || [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
}
