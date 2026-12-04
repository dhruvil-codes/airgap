use std::{
    fs,
    io::Read,
    path::{Component, Path},
    process::{Command, Stdio},
};

use anyhow::{bail, ensure, Context, Result};
use ignore::WalkBuilder;
use serde::Serialize;

use crate::{
    gmi::agentbox::{validate_files, Files},
    tools::sandbox::SnapshotManifest,
};

pub const MAX_DISCOVERED_FILE_BYTES: u64 = 1024 * 1024;
const MAX_FILES: usize = 2000;

#[derive(Clone, Debug, Serialize)]
pub struct Snapshot {
    pub files: Files,
    pub file_count: usize,
    pub file_paths: Vec<String>,
}

impl Snapshot {
    pub fn new(files: Files) -> Result<Self> {
        validate_files(&files)?;
        let file_paths = files.keys().cloned().collect();
        Ok(Self {
            file_count: files.len(),
            files,
            file_paths,
        })
    }

    pub fn manifest(&self) -> SnapshotManifest {
        SnapshotManifest {
            snapshot_file_count: self.file_count,
            snapshot_total_bytes: self
                .files
                .iter()
                .map(|(path, content)| path.len() + content.len())
                .sum(),
            snapshot_file_paths: self.file_paths.iter().take(200).cloned().collect(),
            snapshot_paths_truncated: self.file_count > 200,
        }
    }
}

pub enum Source<'a> {
    Directory(&'a str),
    GitRef(&'a str),
}

pub fn load(source: Source<'_>) -> Result<Snapshot> {
    match source {
        Source::Directory(dir) => load_directory(dir),
        Source::GitRef(git_ref) => load_git_ref(git_ref),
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

fn load_directory(dir: &str) -> Result<Snapshot> {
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
        let metadata = fs::symlink_metadata(path).context("cannot inspect snapshot directory")?;
        ensure!(
            !metadata.file_type().is_symlink(),
            "snapshot dir must not contain a symlink or junction"
        );
    }
    let root = fs::canonicalize(dir).context("snapshot directory is unavailable")?;
    let current = std::env::current_dir().context("cannot determine server working directory")?;
    let current = fs::canonicalize(current).context("cannot resolve server working directory")?;
    ensure_no_linked_ancestors(&current)?;
    if root != current {
        ensure_no_linked_ancestors(&root)?;
    }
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
        "!.env",
        "!.env.*",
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
    let mut files = Files::new();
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
        let Ok(content) = String::from_utf8(bytes) else {
            continue;
        };
        ensure!(files.len() < MAX_FILES, "maximum 2000 files per snapshot");
        ensure!(
            files.insert(path, content).is_none(),
            "duplicate snapshot path"
        );
    }
    Snapshot::new(files)
}

fn ensure_no_linked_ancestors(path: &Path) -> Result<()> {
    for ancestor in path.ancestors() {
        let metadata =
            fs::symlink_metadata(ancestor).context("cannot inspect snapshot directory")?;
        ensure!(
            !metadata.file_type().is_symlink(),
            "snapshot dir must not contain a symlink or junction"
        );
    }
    Ok(())
}

fn load_git_ref(git_ref: &str) -> Result<Snapshot> {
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
    let tree = git(&[
        "rev-parse",
        "--verify",
        "--end-of-options",
        &format!("{git_ref}^{{tree}}"),
    ])?;
    let tree = String::from_utf8(tree).context("git returned a non-UTF-8 tree id")?;
    let tree = tree.trim();
    ensure!(
        matches!(tree.len(), 40 | 64) && tree.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "git returned an invalid tree id"
    );
    let entries = git(&["ls-tree", "-r", tree])?;
    let mut files_in_tree = 0usize;
    for entry in entries
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let metadata = entry
            .split(|byte| *byte == b'\t')
            .next()
            .unwrap_or_default();
        let fields = metadata
            .split(|byte| *byte == b' ')
            .filter(|field| !field.is_empty())
            .collect::<Vec<_>>();
        ensure!(fields.len() == 3, "git returned an invalid tree entry");
        ensure!(fields[1] != b"commit", "git snapshot contains a submodule");
        ensure!(fields[0] != b"120000", "git snapshot contains a symlink");
        if fields[1] == b"blob" {
            files_in_tree += 1;
            ensure!(
                files_in_tree <= MAX_FILES,
                "maximum 2000 files per snapshot"
            );
        }
    }
    let mut child = Command::new("git")
        .args(["archive", "--format=tar", "--worktree-attributes", tree])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env("GIT_OPTIONAL_LOCKS", "0")
        .spawn()
        .context("could not run git archive")?;
    let stdout = child
        .stdout
        .take()
        .context("git archive stdout unavailable")?;
    let files = read_git_archive(stdout);
    let status = child.wait().context("could not wait for git archive")?;
    let files = files?;
    ensure!(status.success(), "git archive failed");
    Snapshot::new(files)
}

fn git(args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new("git")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .context("could not run git rev-parse")?;
    ensure!(
        output.status.success(),
        "git_ref is not a valid committed tree in the server working directory"
    );
    Ok(output.stdout)
}

fn read_git_archive(stdout: impl Read) -> Result<Files> {
    let mut archive = tar::Archive::new(stdout);
    let mut files = Files::new();
    for entry in archive.entries().context("invalid git archive")? {
        let mut entry = entry.context("invalid git archive entry")?;
        let kind = entry.header().entry_type();
        let mode = entry.header().mode().context("invalid git entry mode")?;
        ensure!(
            mode & 0o170000 != 0o160000,
            "git snapshot contains a submodule; refusing the whole snapshot"
        );
        ensure!(
            !matches!(kind, tar::EntryType::Symlink | tar::EntryType::Link),
            "git snapshot contains a symlink; refusing the whole snapshot"
        );
        if !kind.is_file() {
            continue;
        }
        let path = entry.path().context("invalid path in git archive")?;
        let path = archive_path(&path).context("invalid path in git archive")?;
        if mandatory_excluded(Path::new(&path)) {
            continue;
        }
        ensure!(
            entry.size() <= MAX_DISCOVERED_FILE_BYTES,
            "git snapshot contains a file over the 1 MiB limit"
        );
        ensure!(files.len() < MAX_FILES, "maximum 2000 files per snapshot");
        let mut bytes = Vec::with_capacity(entry.size() as usize);
        entry
            .by_ref()
            .take(MAX_DISCOVERED_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .context("cannot read git archive entry")?;
        let Ok(content) = String::from_utf8(bytes) else {
            continue;
        };
        ensure!(
            files.insert(path, content).is_none(),
            "duplicate git archive path"
        );
    }
    Ok(files)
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
            ".git" | ".airgap" | ".ssh" | ".gnupg" | ".aws" | ".docker" | ".kube"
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
