use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::{Duration, Instant},
};

use anyhow::{bail, ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{oneshot, Mutex, OwnedSemaphorePermit},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

use crate::{
    backend::{RawOutput, SandboxHandle},
    config::Config,
    honeypot::is_tripwire,
};

use super::{
    detached::is_unstopped,
    upload::{
        detect_image, validate_command, validate_files, validate_image, Files, WORKSPACE_SETUP,
    },
    AgentBox, ExecutionResult,
};
/// Idle timeout bounds for a sandbox kept open between commands.
pub const MIN_KEEP_ALIVE_SECS: u64 = 60;
pub const MAX_KEEP_ALIVE_SECS: u64 = 1800;
/// Provider-side task lifetime of a kept sandbox, so it is deleted even if airgap dies.
pub const KEPT_LIFETIME_SECS: u64 = 3600;
pub const MAX_KEPT_PER_OWNER: usize = 2;
const REAP_INTERVAL: Duration = Duration::from_secs(15);

fn validate_keep_alive(seconds: u64) -> Result<()> {
    ensure!(
        (MIN_KEEP_ALIVE_SECS..=MAX_KEEP_ALIVE_SECS).contains(&seconds),
        "keep_alive_secs must be between {MIN_KEEP_ALIVE_SECS} and {MAX_KEEP_ALIVE_SECS}"
    );
    Ok(())
}

/// A sandbox kept open by `start_kept`, as reported to the caller.

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct KeptSandbox {
    pub sandbox_id: String,
    pub image: String,
    pub keep_alive_secs: u64,
    pub lifetime_remaining_secs: u64,
}

/// Read-only view of an active kept sandbox for `airgap://sandboxes`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeptSandboxSummary {
    pub sandbox_id: String,
    pub image: String,
    pub network: crate::network::NetworkPolicy,
    pub keep_alive_secs: u64,
    pub idle_remaining_secs: u64,
    pub lifetime_remaining_secs: u64,
    pub busy: bool,
}

struct Kept {
    owner: Arc<str>,
    sandbox: SandboxHandle,
    image: String,
    network: crate::network::NetworkPolicy,
    // The credentials that created the task; later calls and cleanup use the same ones.
    config: Arc<Config>,
    created: Instant,
    keep_alive: Duration,
    last_used: Instant,
    busy: Arc<Mutex<()>>,
    // A kept sandbox occupies one of its owner's sandbox slots until it is deleted.
    _permit: OwnedSemaphorePermit,
}

impl Kept {
    fn info(&self, id: &str) -> KeptSandbox {
        KeptSandbox {
            sandbox_id: id.into(),
            image: self.image.clone(),
            keep_alive_secs: self.keep_alive.as_secs(),
            lifetime_remaining_secs: KEPT_LIFETIME_SECS
                .saturating_sub(self.created.elapsed().as_secs()),
        }
    }

    fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.created) >= Duration::from_secs(KEPT_LIFETIME_SECS)
            || (now.saturating_duration_since(self.last_used) >= self.keep_alive
                && self.busy.try_lock().is_ok())
    }
}

#[derive(Default)]
struct KeptState {
    sandboxes: HashMap<String, Kept>,
    // Kept sandboxes still provisioning, counted against the per-owner cap.
    starting: HashMap<Arc<str>, usize>,
}

#[derive(Default)]
pub(super) struct KeptRegistry {
    state: StdMutex<KeptState>,
    reaper_started: AtomicBool,
}

impl KeptRegistry {
    fn lock(&self) -> std::sync::MutexGuard<'_, KeptState> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
}

struct Reservation {
    registry: Arc<KeptRegistry>,
    owner: Arc<str>,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut state = self.registry.lock();
        if let Some(count) = state.starting.get_mut(&self.owner) {
            *count -= 1;
            if *count == 0 {
                state.starting.remove(&self.owner);
            }
        }
    }
}

impl AgentBox {
    /// Like `run`, but keeps the microVM open afterwards for `keep_alive_secs` idle seconds
    /// (bounded by `KEPT_LIFETIME_SECS`) and returns its `sandbox_id` for `reuse_kept`.
    pub async fn start_kept(
        &self,
        command: String,
        files: Files,
        image: Option<String>,
        timeout_seconds: u64,
        keep_alive_secs: u64,
    ) -> Result<(ExecutionResult, KeptSandbox)> {
        self.start_snapshot(
            command,
            crate::tools::snapshot::Snapshot::new(files)?,
            image,
            timeout_seconds,
            keep_alive_secs,
        )
        .await
    }

    pub(crate) async fn start_snapshot(
        &self,
        command: String,
        snapshot: crate::tools::snapshot::Snapshot,
        image: Option<String>,
        timeout_seconds: u64,
        keep_alive_secs: u64,
    ) -> Result<(ExecutionResult, KeptSandbox)> {
        self.start_snapshot_with_setup(
            command,
            None,
            snapshot,
            image,
            timeout_seconds,
            keep_alive_secs,
        )
        .await
        .map(|(execution, kept, _)| (execution, kept))
    }

    pub(crate) async fn start_snapshot_with_setup(
        &self,
        command: String,
        setup: Option<super::SetupPhase>,
        snapshot: crate::tools::snapshot::Snapshot,
        image: Option<String>,
        timeout_seconds: u64,
        keep_alive_secs: u64,
    ) -> Result<(ExecutionResult, KeptSandbox, bool)> {
        let files = snapshot.files;
        self.check_timeout(timeout_seconds)?;
        validate_keep_alive(keep_alive_secs)?;
        validate_command(&command)?;
        if let Some(phase) = &setup {
            validate_command(&phase.command)?;
            self.honeytokens
                .check_outgoing("the setup command", &phase.command)?;
            if phase.lock_network {
                crate::backend::check_two_phase_network(&self.config)?;
            }
        }
        validate_files(&files)?;
        self.check_upload(&command, &files)?;
        self.config.compute_ready()?;
        ensure!(!self.shutdown.is_cancelled(), "server is shutting down");
        ensure!(!self.is_cancelled(), "caller cancelled sandbox request");
        let reservation = {
            let mut state = self.kept.lock();
            let open = state
                .sandboxes
                .values()
                .filter(|kept| kept.owner == self.owner)
                .count()
                + state.starting.get(&self.owner).copied().unwrap_or(0);
            ensure!(
                open < MAX_KEPT_PER_OWNER,
                "{MAX_KEPT_PER_OWNER} kept sandboxes are already open; close one with airgap_sandbox_close"
            );
            *state.starting.entry(self.owner.clone()).or_default() += 1;
            Reservation {
                registry: self.kept.clone(),
                owner: self.owner.clone(),
            }
        };
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .context("four sandbox jobs already running; retry later")?;
        let image = image.unwrap_or_else(|| detect_image(&files).into());
        validate_image(&image)?;
        let archive = self.pack_snapshot(&files, &snapshot.binary)?;
        self.ensure_reaper();
        let this = self.clone();
        let (sender, receiver) = oneshot::channel();
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let guard = cancel.drop_guard();
        self.jobs.spawn(async move {
            let _reservation = reservation;
            let result = async {
                let mut locked = false;
                let (execution, task_id) = this
                    .run_job(
                        command,
                        setup,
                        archive,
                        image.clone(),
                        timeout_seconds,
                        true,
                        worker_cancel,
                        &mut None,
                        &mut locked,
                    )
                    .await?;
                let task_id = task_id.context("sandbox was not kept")?;
                let kept_network = if locked {
                    crate::network::NetworkPolicy::Mode(crate::network::NetworkMode::None)
                } else {
                    this.network.clone()
                };
                // Check shutdown under the reaper's registry lock so a VM cannot be
                // registered after the final shutdown drain exits.
                match this.register(task_id, image, kept_network, keep_alive_secs, permit) {
                    Ok(info) => Ok((execution, info, locked)),
                    Err(sandbox) => {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(30),
                            this.cleanup(Some(&sandbox)),
                        )
                        .await;
                        bail!("server shutting down; sandbox deleted");
                    }
                }
            }
            .await;
            let _ = sender.send(result);
        });
        let result = receiver.await.context("sandbox worker stopped")?;
        guard.disarm();
        result
    }

    /// Runs `command` in a sandbox kept open by `start_kept`, extracting `files` over
    /// /workspace first. `keep_alive_secs` replaces the idle timeout when given.
    pub async fn reuse_kept(
        &self,
        sandbox_id: &str,
        command: String,
        files: Files,
        image: Option<String>,
        timeout_seconds: u64,
        keep_alive_secs: Option<u64>,
    ) -> Result<(ExecutionResult, KeptSandbox)> {
        self.reuse_snapshot(
            sandbox_id,
            command,
            crate::tools::snapshot::Snapshot::new(files)?,
            image,
            timeout_seconds,
            keep_alive_secs,
        )
        .await
    }

    pub(crate) async fn reuse_snapshot(
        &self,
        sandbox_id: &str,
        command: String,
        snapshot: crate::tools::snapshot::Snapshot,
        image: Option<String>,
        timeout_seconds: u64,
        keep_alive_secs: Option<u64>,
    ) -> Result<(ExecutionResult, KeptSandbox)> {
        let files = snapshot.files;
        self.check_timeout(timeout_seconds)?;
        if let Some(seconds) = keep_alive_secs {
            validate_keep_alive(seconds)?;
        }
        validate_command(&command)?;
        validate_files(&files)?;
        self.check_upload(&command, &files)?;
        ensure!(!self.shutdown.is_cancelled(), "server is shutting down");
        ensure!(!self.is_cancelled(), "caller cancelled sandbox request");
        let (task_id, config, busy, created) = {
            let mut state = self.kept.lock();
            let kept = state
                .sandboxes
                .get_mut(sandbox_id)
                .filter(|kept| kept.owner == self.owner)
                .context(
                    "unknown or expired sandbox_id; start a new sandbox with keep_alive_secs",
                )?;
            ensure!(
                self.network.is_open() || self.network == kept.network,
                "a kept sandbox keeps the network policy it was created with ({}); start a new sandbox to change it",
                kept.network.describe()
            );
            if let Some(image) = &image {
                ensure!(
                    *image == kept.image,
                    "a kept sandbox keeps the image it started with ({})",
                    kept.image
                );
            }
            if let Some(seconds) = keep_alive_secs {
                kept.keep_alive = Duration::from_secs(seconds);
            }
            // Touch before releasing the lock so the reaper cannot treat it as idle.
            kept.last_used = Instant::now();
            (
                kept.sandbox.clone(),
                kept.config.clone(),
                kept.busy.clone(),
                kept.created,
            )
        };
        let busy = busy.try_lock_owned().map_err(|_| {
            anyhow::anyhow!("sandbox {sandbox_id} is still running another command")
        })?;
        let remaining = KEPT_LIFETIME_SECS.saturating_sub(created.elapsed().as_secs());
        ensure!(
            timeout_seconds + 60 <= remaining,
            "sandbox {sandbox_id} reaches its {KEPT_LIFETIME_SECS}s lifetime in {remaining}s, too soon for a {timeout_seconds}s command; close it and start a new one"
        );
        let archive = if files.is_empty() {
            None
        } else {
            Some(self.pack_snapshot(&files, &snapshot.binary)?)
        };
        let this = self.with_config(config);
        let id = sandbox_id.to_owned();
        let (sender, receiver) = oneshot::channel();
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let guard = cancel.drop_guard();
        self.jobs.spawn(async move {
            let start = Instant::now();
            let job = async {
                if let Some(archive) = archive {
                    this.report_progress(format!("Uploading files to kept sandbox {id}"))
                        .await;
                    this.upload(&task_id, archive).await?;
                    let setup = this.execute(&task_id, WORKSPACE_SETUP.into(), 30).await?;
                    ensure!(setup.exit_code == 0, "remote workspace extraction failed");
                }
                let run_label = format!("Running command in kept sandbox {id}");
                this.report_progress(run_label.clone()).await;
                let _heartbeat = this
                    .progress
                    .spawn_heartbeat(run_label, super::HEARTBEAT_INTERVAL);
                this.execute_in_workspace(&task_id, &command, timeout_seconds)
                    .await
            };
            let req_cancel = this.request_cancel.clone();
            let req_cancelled = async move {
                match req_cancel {
                    Some(token) => token.cancelled().await,
                    None => std::future::pending::<()>().await,
                }
            };
            let result = tokio::select! {
                _ = this.shutdown.cancelled() => Err(anyhow::anyhow!("server shutting down; sandbox cancelled")),
                _ = worker_cancel.cancelled() => Err(anyhow::anyhow!("caller cancelled sandbox request")),
                _ = req_cancelled => Err(anyhow::anyhow!("caller cancelled sandbox request")),
                result = tokio::time::timeout(Duration::from_secs(timeout_seconds + 120), job) => result.context("sandbox execution deadline exceeded").and_then(|r| r),
            };
            if result
                .as_ref()
                .is_err_and(|error| is_tripwire(error) || is_unstopped(error))
            {
                // A sandbox that returned a honeytoken, or may still run a timed-out
                // command, is never reused.
                let removed = this.kept.lock().sandboxes.remove(&id);
                if let Some(kept) = removed {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(30),
                        this.cleanup(Some(&kept.sandbox)),
                    )
                    .await;
                }
            }
            let info = {
                let mut state = this.kept.lock();
                state.sandboxes.get_mut(&id).map(|kept| {
                    kept.last_used = Instant::now();
                    kept.info(&id)
                })
            };
            let result = match (result, info) {
                (Ok(execution), Some(info)) => {
                    Ok((this.priced(this.with_note(execution), start), info))
                }
                (Ok(_), None) => Err(anyhow::anyhow!("sandbox {id} was closed while the command ran")),
                (Err(error), Some(_)) => Err(anyhow::anyhow!(
                    "{error}; sandbox {id} is still open, so run again or close it with airgap_sandbox_close"
                )),
                (Err(error), None) => Err(error),
            };
            // Sending wakes the next caller, which may immediately try to acquire this lease.
            drop(busy);
            let _ = sender.send(result);
        });
        let result = receiver.await.context("sandbox worker stopped")?;
        guard.disarm();
        result
    }

    /// Runs an internal helper script inside a kept sandbox and returns its raw, unredacted
    /// output bytes. Used by `airgap_sandbox_read` so base64 framing is not corrupted by
    /// high-entropy redaction before decoding; callers must screen decoded payloads for
    /// honeytokens and redact secrets before returning anything.
    pub(crate) async fn exec_raw_kept(
        &self,
        sandbox_id: &str,
        script: String,
        timeout_seconds: u64,
    ) -> Result<(RawOutput, KeptSandbox)> {
        self.check_timeout(timeout_seconds)?;
        ensure!(!self.shutdown.is_cancelled(), "server is shutting down");
        ensure!(!self.is_cancelled(), "caller cancelled sandbox request");
        let (task_id, config, busy, created) = {
            let mut state = self.kept.lock();
            let kept = state
                .sandboxes
                .get_mut(sandbox_id)
                .filter(|kept| kept.owner == self.owner)
                .context(
                    "unknown or expired sandbox_id; start a new sandbox with keep_alive_secs",
                )?;
            kept.last_used = Instant::now();
            (
                kept.sandbox.clone(),
                kept.config.clone(),
                kept.busy.clone(),
                kept.created,
            )
        };
        let busy = busy.try_lock_owned().map_err(|_| {
            anyhow::anyhow!("sandbox {sandbox_id} is still running another command")
        })?;
        let remaining = KEPT_LIFETIME_SECS.saturating_sub(created.elapsed().as_secs());
        ensure!(
            timeout_seconds + 15 <= remaining,
            "sandbox {sandbox_id} reaches its {KEPT_LIFETIME_SECS}s lifetime in {remaining}s, too soon for a {timeout_seconds}s read; close it and start a new one"
        );
        let this = self.with_config(config);
        let id = sandbox_id.to_owned();
        let (sender, receiver) = oneshot::channel();
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let guard = cancel.drop_guard();
        self.jobs.spawn(async move {
            let job = async {
                let label = format!("Reading workspace from kept sandbox {id}");
                this.report_progress(label.clone()).await;
                let _heartbeat = this
                    .progress
                    .spawn_heartbeat(label, super::HEARTBEAT_INTERVAL);
                this.run_archived_raw(&task_id, "airgap-read", script, timeout_seconds)
                    .await
            };
            let req_cancel = this.request_cancel.clone();
            let req_cancelled = async move {
                match req_cancel {
                    Some(token) => token.cancelled().await,
                    None => std::future::pending::<()>().await,
                }
            };
            let result = tokio::select! {
                _ = this.shutdown.cancelled() => Err(anyhow::anyhow!("server shutting down; sandbox read cancelled")),
                _ = worker_cancel.cancelled() => Err(anyhow::anyhow!("caller cancelled sandbox read")),
                _ = req_cancelled => Err(anyhow::anyhow!("caller cancelled sandbox read")),
                result = tokio::time::timeout(Duration::from_secs(timeout_seconds + 30), job) => {
                    result.context("sandbox read deadline exceeded").and_then(|r| r)
                }
            };
            let info = {
                let mut state = this.kept.lock();
                state.sandboxes.get_mut(&id).map(|kept| {
                    kept.last_used = Instant::now();
                    kept.info(&id)
                })
            };
            let result = match (result, info) {
                (Ok(raw), Some(info)) => Ok((raw, info)),
                (Ok(_), None) => Err(anyhow::anyhow!(
                    "sandbox {id} was closed while the read ran"
                )),
                (Err(error), Some(_)) => Err(anyhow::anyhow!(
                    "{error}; sandbox {id} is still open, so retry or close it with airgap_sandbox_close"
                )),
                (Err(error), None) => Err(error),
            };
            drop(busy);
            let _ = sender.send(result);
        });
        let result = receiver.await.context("sandbox read worker stopped")?;
        guard.disarm();
        result
    }

    /// Lists non-expired kept sandboxes owned by the current caller, sorted by `sandbox_id`.
    pub fn list_kept(&self) -> Vec<KeptSandboxSummary> {
        let now = Instant::now();
        let state = self.kept.lock();
        let mut items: Vec<KeptSandboxSummary> = state
            .sandboxes
            .iter()
            .filter(|(_, kept)| kept.owner == self.owner && !kept.expired(now))
            .map(|(id, kept)| {
                let busy = kept.busy.try_lock().is_err();
                let idle_elapsed = now.saturating_duration_since(kept.last_used);
                let idle_remaining_secs = kept.keep_alive.saturating_sub(idle_elapsed).as_secs();
                let lifetime_remaining_secs = KEPT_LIFETIME_SECS
                    .saturating_sub(now.saturating_duration_since(kept.created).as_secs());
                KeptSandboxSummary {
                    sandbox_id: id.clone(),
                    image: kept.image.clone(),
                    network: kept.network.clone(),
                    keep_alive_secs: kept.keep_alive.as_secs(),
                    idle_remaining_secs,
                    lifetime_remaining_secs,
                    busy,
                }
            })
            .collect();
        items.sort_by(|a, b| a.sandbox_id.cmp(&b.sandbox_id));
        items
    }

    /// Deletes a sandbox kept open by `start_kept`, even while a command is running in it.
    pub async fn close_kept(&self, sandbox_id: &str) -> Result<()> {
        let kept = {
            let mut state = self.kept.lock();
            ensure!(
                state
                    .sandboxes
                    .get(sandbox_id)
                    .is_some_and(|kept| kept.owner == self.owner),
                "unknown or expired sandbox_id"
            );
            state
                .sandboxes
                .remove(sandbox_id)
                .context("unknown or expired sandbox_id")?
        };
        let this = self.with_config(kept.config.clone());
        match tokio::time::timeout(Duration::from_secs(30), this.cleanup(Some(&kept.sandbox))).await
        {
            Ok(Ok(())) => Ok(()),
            _ => bail!(
                "remote cleanup failed; inspect AgentBox resources (sandbox lifetime is bounded)"
            ),
        }
    }

    fn register(
        &self,
        sandbox: SandboxHandle,
        image: String,
        network: crate::network::NetworkPolicy,
        keep_alive_secs: u64,
        permit: OwnedSemaphorePermit,
    ) -> std::result::Result<KeptSandbox, SandboxHandle> {
        let mut state = self.kept.lock();
        if self.shutdown.is_cancelled() {
            return Err(sandbox);
        }
        let id = format!("sbx_{}", uuid::Uuid::new_v4().simple());
        let now = Instant::now();
        let kept = Kept {
            owner: self.owner.clone(),
            sandbox,
            image,
            network,
            config: self.config.clone(),
            created: now,
            keep_alive: Duration::from_secs(keep_alive_secs),
            last_used: now,
            busy: Arc::new(Mutex::new(())),
            _permit: permit,
        };
        let info = kept.info(&id);
        state.sandboxes.insert(id, kept);
        Ok(info)
    }

    fn ensure_reaper(&self) {
        if self.kept.reaper_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let this = self.clone();
        self.jobs.spawn(async move {
            loop {
                tokio::select! {
                    _ = this.shutdown.cancelled() => {
                        this.reap(true).await;
                        return;
                    }
                    _ = tokio::time::sleep(REAP_INTERVAL) => this.reap(false).await,
                }
            }
        });
    }

    /// Deletes idle or over-age kept sandboxes, or all of them when `all` is set.
    pub(super) async fn reap(&self, all: bool) {
        let now = Instant::now();
        let doomed: Vec<Kept> = {
            let mut state = self.kept.lock();
            let ids: Vec<String> = state
                .sandboxes
                .iter()
                .filter(|(_, kept)| all || kept.expired(now))
                .map(|(id, _)| id.clone())
                .collect();
            ids.iter()
                .filter_map(|id| state.sandboxes.remove(id))
                .collect()
        };
        let mut deletions = JoinSet::new();
        for kept in doomed {
            let this = self.with_config(kept.config.clone());
            deletions.spawn(async move {
                let _ = tokio::time::timeout(
                    Duration::from_secs(30),
                    this.cleanup(Some(&kept.sandbox)),
                )
                .await;
            });
        }
        while deletions.join_next().await.is_some() {}
    }
}
