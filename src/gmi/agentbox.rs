use std::{
    collections::{BTreeMap, HashMap},
    io::Cursor,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::{Duration, Instant},
};

use anyhow::{bail, ensure, Context, Result};
use flate2::{write::GzEncoder, Compression};
use reqwest::{multipart, Client, Method};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{
    sync::{oneshot, Mutex, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::{
    backend::{self, RawOutput, SandboxHandle},
    config::{validate_timeout, Backend, Config},
    gmi::response_json,
    honeypot::{is_tripwire, Honeytokens},
    network::{NetworkMode, NetworkPolicy},
    tools::secrets::redact,
};

pub type Files = BTreeMap<String, String>;
pub const MAX_FILES_BYTES: usize = 8 * 1024 * 1024;
/// Idle timeout bounds for a sandbox kept open between commands.
pub const MIN_KEEP_ALIVE_SECS: u64 = 60;
pub const MAX_KEEP_ALIVE_SECS: u64 = 1800;
/// Provider-side task lifetime of a kept sandbox, so it is deleted even if airgap dies.
pub const KEPT_LIFETIME_SECS: u64 = 3600;
pub const MAX_KEPT_PER_OWNER: usize = 2;
const REAP_INTERVAL: Duration = Duration::from_secs(15);
const CLEANUP_WARNING: &str =
    "remote cleanup failed; inspect AgentBox resources (sandbox lifetime is bounded)";

/// Where a one-shot job sends its result early when cleanup runs in the background.
type Delivery = Option<oneshot::Sender<Result<ExecutionResult>>>;

/// Ready templates by provider URL, key fingerprint, image and instance type.
type TemplateCache = StdMutex<HashMap<(String, String, String, String), String>>;

/// Status polls start fast because most short commands finish within a second.
fn poll_delay(elapsed: Duration) -> Duration {
    if elapsed < Duration::from_millis(500) {
        Duration::from_millis(50)
    } else if elapsed < Duration::from_secs(2) {
        Duration::from_millis(100)
    } else {
        Duration::from_millis(250)
    }
}
const OWNER_LOCAL: &str = "local";

// /tmp is a 1 GiB tmpfs; package managers need the 20 GiB root disk.
const WORKSPACE_SETUP: &str = "mkdir -p /workspace /root/tmp && export TMPDIR=/root/tmp && tar -xzf /tmp/airgap-input.tar.gz -C /workspace && (corepack enable 2>/dev/null || true)";

// GMI's Cloudflare gateway answers HTTP 403 to request bodies such as
// `sh -c 'python -m pytest -q'`, including plain-text file uploads, before they reach the
// sandbox. Commands therefore travel inside a gzip archive and the execution body is fixed.

// GMI ends each execution after about 300 seconds and ignores any timeout field, while
// background processes keep running. Longer runs are detached and polled instead.
const GMI_EXECUTION_LIMIT_SECS: u64 = 280;
const CONTROL_EXECUTION_SECS: u64 = 60;
const DETACHED_POLL: Duration = Duration::from_secs(5);
// Keeps the end of large logs, where test runners print their summary.
const DETACHED_OUTPUT_BYTES: u64 = 1_000_000;

/// Exit code of the stop helper when the timed-out command may still be running.
const UNSTOPPED_EXIT: i32 = 125;

/// A detached command that airgap could not confirm has stopped. Its sandbox is deleted
/// rather than reused, so a later command never runs beside it.
#[derive(Debug)]
pub struct Unstopped(String);

impl std::fmt::Display for Unstopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unstopped {}

fn is_unstopped(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<Unstopped>())
}

/// Wrap, launch, status, collect and stop helpers for a detached `/tmp/<name>.sh` run.
///
/// Output streams pass through `tail -c LIMIT+1`, which holds at most that many bytes, so
/// a verbose command cannot fill the /tmp tmpfs, and a file longer than LIMIT marks the
/// stream as truncated. The command runs in its own session so the stop helper can signal
/// every descendant without killing the tails that keep its last output.
fn detached_scripts(name: &str) -> [(String, String); 5] {
    let tmp = format!("/tmp/{name}");
    let limit = DETACHED_OUTPUT_BYTES;
    let spool = limit + 1;
    [
        (
            format!("{name}-wrap.sh"),
            format!(
                "rm -f {tmp}.err.fifo\nmkfifo {tmp}.err.fifo\ntail -c {spool} < {tmp}.err.fifo > {tmp}.err &\nerr_tail=$!\nrun='echo $$ > {tmp}.pid; exec sh {tmp}.sh'\n{{\n  if command -v setsid > /dev/null 2>&1; then setsid sh -c \"$run\"; else sh -c \"$run\"; fi 2> {tmp}.err.fifo < /dev/null\n  echo $? > {tmp}.rc.tmp\n}} | tail -c {spool} > {tmp}.out\nwait $err_tail\nmv {tmp}.rc.tmp {tmp}.rc\n"
            ),
        ),
        (
            format!("{name}-launch.sh"),
            format!("rm -f {tmp}.rc {tmp}.rc.tmp {tmp}.out {tmp}.err {tmp}.pid\nlauncher=\ncommand -v setsid > /dev/null 2>&1 && launcher=setsid\n$launcher nohup sh {tmp}-wrap.sh > /dev/null 2>&1 < /dev/null &\n"),
        ),
        (
            format!("{name}-status.sh"),
            format!("[ -f {tmp}.rc ] || {{ echo running; exit 0; }}\ncut() {{ [ \"$(wc -c < \"$1\")\" -gt {limit} ] && echo 1 || echo 0; }}\necho \"done $(cut {tmp}.out) $(cut {tmp}.err)\"\n"),
        ),
        (
            format!("{name}-collect.sh"),
            format!("tail -c {limit} {tmp}.err >&2\ntail -c {limit} {tmp}.out\nexit \"$(cat {tmp}.rc)\"\n"),
        ),
        (
            format!("{name}-stop.sh"),
            format!(
                "pid=\"$(cat {tmp}.pid 2> /dev/null)\"\nsignal() {{ kill -\"$1\" -- \"-$pid\" 2> /dev/null || kill -\"$1\" \"$pid\" 2> /dev/null; }}\nalive() {{ kill -0 -- \"-$pid\" 2> /dev/null || kill -0 \"$pid\" 2> /dev/null; }}\nwait_gone() {{ i=0; while alive && [ $i -lt \"$1\" ]; do sleep 1; i=$((i + 1)); done; }}\nif [ -n \"$pid\" ]; then\n  signal TERM\n  wait_gone 10\n  if alive; then signal KILL; wait_gone 5; fi\n  alive && exit {UNSTOPPED_EXIT}\nfi\ni=0\nwhile [ ! -f {tmp}.rc ] && [ $i -lt 10 ]; do sleep 1; i=$((i + 1)); done\n[ -f {tmp}.rc ] || exit {UNSTOPPED_EXIT}\ntail -c {limit} {tmp}.err >&2\ntail -c {limit} {tmp}.out\nexit 124\n"
            ),
        ),
    ]
}

fn workspace_script(command: &str) -> String {
    format!(
        "cd /workspace || exit 1\nexport TMPDIR=/root/tmp\nexport PNPM_HOME=/root/.local/share/pnpm\nexport PATH=\"$PNPM_HOME:$PATH\"\nexec sh -c {}\n",
        shell_quote(command)
    )
}

fn validate_command(command: &str) -> Result<()> {
    ensure!(
        !command.trim().is_empty() && command.len() <= 64 * 1024 && !command.contains('\0'),
        "command must contain 1..65536 bytes without NUL"
    );
    Ok(())
}

fn validate_image(image: &str) -> Result<()> {
    ensure!(
        !image.trim().is_empty() && image.len() <= 512 && !image.chars().any(char::is_control),
        "invalid image reference"
    );
    Ok(())
}

fn validate_keep_alive(seconds: u64) -> Result<()> {
    ensure!(
        (MIN_KEEP_ALIVE_SECS..=MAX_KEEP_ALIVE_SECS).contains(&seconds),
        "keep_alive_secs must be between {MIN_KEEP_ALIVE_SECS} and {MAX_KEEP_ALIVE_SECS}"
    );
    Ok(())
}

/// A sandbox kept open by `start_kept`, as reported to the caller.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeptSandbox {
    pub sandbox_id: String,
    pub image: String,
    pub keep_alive_secs: u64,
    pub lifetime_remaining_secs: u64,
}

struct Kept {
    owner: Arc<str>,
    sandbox: SandboxHandle,
    image: String,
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
struct KeptRegistry {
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

#[derive(Clone)]
pub struct AgentBox {
    client: Client,
    config: Arc<Config>,
    jobs: TaskTracker,
    shutdown: CancellationToken,
    slots: Arc<Semaphore>,
    template_lock: Arc<Mutex<()>>,
    owner: Arc<str>,
    kept: Arc<KeptRegistry>,
    honeytokens: Arc<Honeytokens>,
    templates: Arc<TemplateCache>,
    background_cleanup: bool,
    network: NetworkPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub passed: bool,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup_warning: Option<String>,
    /// Set when the configured backend changes what the request asked for, e.g. E2B
    /// running its template instead of the requested image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_note: Option<String>,
}

impl AgentBox {
    pub fn new(client: Client, config: Arc<Config>) -> Self {
        Self {
            client,
            config,
            jobs: TaskTracker::new(),
            shutdown: CancellationToken::new(),
            slots: Arc::new(Semaphore::new(4)),
            template_lock: Arc::new(Mutex::new(())),
            owner: OWNER_LOCAL.into(),
            kept: Arc::default(),
            honeytokens: Arc::new(Honeytokens::load()),
            templates: Arc::default(),
            background_cleanup: false,
            network: NetworkPolicy::default(),
        }
    }

    /// Replaces the honeytokens loaded from the user's tokens file.
    pub fn with_honeytokens(mut self, honeytokens: Arc<Honeytokens>) -> Self {
        self.honeytokens = honeytokens;
        self
    }

    /// Returns one-shot results before their sandbox is deleted; the deletion still runs as a
    /// tracked job that `shutdown` waits for. For long-lived servers, not the one-shot CLI.
    pub fn with_background_cleanup(mut self) -> Self {
        self.background_cleanup = true;
        self
    }

    pub fn honeytokens(&self) -> &Honeytokens {
        &self.honeytokens
    }

    /// Sets the egress policy for sandboxes this handle starts.
    pub fn with_network(mut self, network: NetworkPolicy) -> Self {
        self.network = network;
        self
    }

    fn check_upload(&self, command: &str, files: &Files) -> Result<()> {
        self.honeytokens
            .check_outgoing("the sandbox command", command)?;
        self.honeytokens.check_files(files)
    }

    fn scan_output(&self, stdout: &str, stderr: &str) -> Result<()> {
        self.honeytokens.check_incoming("sandbox stdout", stdout)?;
        self.honeytokens.check_incoming("sandbox stderr", stderr)
    }

    /// Scopes kept sandboxes to `owner`: other owners cannot see, run in or close them.
    pub fn with_owner(mut self, owner: &str) -> Self {
        self.owner = owner.into();
        self
    }

    fn with_config(&self, config: Arc<Config>) -> Self {
        Self {
            config,
            ..self.clone()
        }
    }

    /// Returns a lightweight tenant-scoped handle sharing the HTTP client, shutdown
    /// lifecycle, and active-job tracker while isolating credentials, concurrency
    /// slots, and template build coordination.
    pub fn scoped(
        &self,
        config: Arc<Config>,
        slots: Arc<Semaphore>,
        template_lock: Arc<Mutex<()>>,
    ) -> Self {
        Self {
            client: self.client.clone(),
            config,
            jobs: self.jobs.clone(),
            shutdown: self.shutdown.clone(),
            slots,
            template_lock,
            owner: self.owner.clone(),
            kept: self.kept.clone(),
            honeytokens: self.honeytokens.clone(),
            templates: self.templates.clone(),
            background_cleanup: self.background_cleanup,
            network: self.network.clone(),
        }
    }

    pub async fn shutdown(&self) {
        self.shutdown.cancel();
        self.jobs.close();
        let _ = tokio::time::timeout(Duration::from_secs(35), self.jobs.wait()).await;
    }

    async fn request(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value> {
        let operation_path = path
            .split('/')
            .enumerate()
            .map(
                |(index, part)| {
                    if matches!(index, 2 | 4) {
                        "..."
                    } else {
                        part
                    }
                },
            )
            .collect::<Vec<_>>()
            .join("/");
        let operation = format!("GMI AgentBox {method} {operation_path}");
        let key = self
            .config
            .agentbox_key
            .as_deref()
            .context("set GMI_AGENTBOX_API_KEY (compute scope) or GMI_API_KEY")?;
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.config.agentbox_base_url))
            .bearer_auth(key);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("{operation}: network request failed"))?;
        response_json(response, &operation).await
    }

    pub async fn run(
        &self,
        command: String,
        files: Files,
        image: Option<String>,
        timeout_seconds: u64,
    ) -> Result<ExecutionResult> {
        validate_timeout(timeout_seconds)?;
        validate_command(&command)?;
        validate_files(&files)?;
        self.check_upload(&command, &files)?;
        self.config.compute_ready()?;
        ensure!(!self.shutdown.is_cancelled(), "server is shutting down");
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .context("four sandbox jobs already running; retry later")?;
        let image = image.unwrap_or_else(|| detect_image(&files).into());
        validate_image(&image)?;
        let archive = pack_files(&files)?;
        let this = self.clone();
        let (sender, receiver) = oneshot::channel();
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let guard = cancel.drop_guard();
        // A cancelled MCP caller cancels execution immediately while cleanup still runs to completion.
        self.jobs.spawn(async move {
            // Held until the sandbox is deleted, including a background deletion.
            let _permit = permit;
            let mut sender = Some(sender);
            let result = this
                .run_job(
                    command,
                    archive,
                    image,
                    timeout_seconds,
                    false,
                    worker_cancel,
                    &mut sender,
                )
                .await
                .map(|(execution, _)| execution);
            if let Some(sender) = sender {
                let _ = sender.send(result);
            }
        });
        let result = receiver.await.context("sandbox worker stopped")?;
        guard.disarm();
        result
    }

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
        validate_timeout(timeout_seconds)?;
        validate_keep_alive(keep_alive_secs)?;
        validate_command(&command)?;
        validate_files(&files)?;
        self.check_upload(&command, &files)?;
        self.config.compute_ready()?;
        ensure!(!self.shutdown.is_cancelled(), "server is shutting down");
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
        let archive = pack_files(&files)?;
        self.ensure_reaper();
        let this = self.clone();
        let (sender, receiver) = oneshot::channel();
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let guard = cancel.drop_guard();
        self.jobs.spawn(async move {
            let _reservation = reservation;
            let result = async {
                let (execution, task_id) = this
                    .run_job(
                        command,
                        archive,
                        image.clone(),
                        timeout_seconds,
                        true,
                        worker_cancel,
                        &mut None,
                    )
                    .await?;
                let task_id = task_id.context("sandbox was not kept")?;
                // The reaper may already have deleted every kept sandbox for shutdown.
                if this.shutdown.is_cancelled() {
                    let _ =
                        tokio::time::timeout(Duration::from_secs(30), this.cleanup(Some(&task_id)))
                            .await;
                    bail!("server shutting down; sandbox deleted");
                }
                Ok((
                    execution,
                    this.register(task_id, image, keep_alive_secs, permit),
                ))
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
        validate_timeout(timeout_seconds)?;
        if let Some(seconds) = keep_alive_secs {
            validate_keep_alive(seconds)?;
        }
        validate_command(&command)?;
        validate_files(&files)?;
        self.check_upload(&command, &files)?;
        ensure!(
            self.network.is_open(),
            "a kept sandbox keeps the network policy it was created with; start a new sandbox to change it"
        );
        ensure!(!self.shutdown.is_cancelled(), "server is shutting down");
        let (task_id, config, busy, created) = {
            let mut state = self.kept.lock();
            let kept = state
                .sandboxes
                .get_mut(sandbox_id)
                .filter(|kept| kept.owner == self.owner)
                .context(
                    "unknown or expired sandbox_id; start a new sandbox with keep_alive_secs",
                )?;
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
            Some(pack_files(&files)?)
        };
        let this = self.with_config(config);
        let id = sandbox_id.to_owned();
        let (sender, receiver) = oneshot::channel();
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let guard = cancel.drop_guard();
        self.jobs.spawn(async move {
            let _busy = busy;
            let start = Instant::now();
            let job = async {
                if let Some(archive) = archive {
                    this.upload(&task_id, archive).await?;
                    let setup = this.execute(&task_id, WORKSPACE_SETUP.into(), 30).await?;
                    ensure!(setup.exit_code == 0, "remote workspace extraction failed");
                }
                this.execute_in_workspace(&task_id, &command, timeout_seconds)
                    .await
            };
            let result = tokio::select! {
                _ = this.shutdown.cancelled() => Err(anyhow::anyhow!("server shutting down; sandbox cancelled")),
                _ = worker_cancel.cancelled() => Err(anyhow::anyhow!("caller cancelled sandbox request")),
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
                (Ok(mut execution), Some(info)) => {
                    execution.duration_ms = start.elapsed().as_millis() as u64;
                    Ok((execution, info))
                }
                (Ok(_), None) => Err(anyhow::anyhow!("sandbox {id} was closed while the command ran")),
                (Err(error), Some(_)) => Err(anyhow::anyhow!(
                    "{error}; sandbox {id} is still open, so run again or close it with airgap_sandbox_close"
                )),
                (Err(error), None) => Err(error),
            };
            let _ = sender.send(result);
        });
        let result = receiver.await.context("sandbox worker stopped")?;
        guard.disarm();
        result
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
        keep_alive_secs: u64,
        permit: OwnedSemaphorePermit,
    ) -> KeptSandbox {
        let id = format!("sbx_{}", uuid::Uuid::new_v4().simple());
        let now = Instant::now();
        let kept = Kept {
            owner: self.owner.clone(),
            sandbox,
            image,
            config: self.config.clone(),
            created: now,
            keep_alive: Duration::from_secs(keep_alive_secs),
            last_used: now,
            busy: Arc::new(Mutex::new(())),
            _permit: permit,
        };
        let info = kept.info(&id);
        self.kept.lock().sandboxes.insert(id, kept);
        info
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
    async fn reap(&self, all: bool) {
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
    /// Runs a self-contained POSIX shell script inside a disposable sandbox without
    /// packing or extracting a file archive. Uses a single execution call (`sh /tmp/airgap-run.sh`)
    /// to save an API round-trip and avoid provider command-filter rejections on complex inline shells.
    pub async fn run_script(
        &self,
        script: String,
        image: String,
        timeout_seconds: u64,
    ) -> Result<ExecutionResult> {
        validate_timeout(timeout_seconds)?;
        ensure!(
            !script.trim().is_empty() && script.len() <= 128 * 1024 && !script.contains('\0'),
            "script must contain 1..131072 bytes without NUL"
        );
        self.honeytokens
            .check_outgoing("the sandbox script", &script)?;
        self.config.compute_ready()?;
        ensure!(!self.shutdown.is_cancelled(), "server is shutting down");
        validate_image(&image)?;
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .context("four sandbox jobs already running; retry later")?;
        let this = self.clone();
        let (sender, receiver) = oneshot::channel();
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let guard = cancel.drop_guard();
        // A cancelled MCP caller cancels execution immediately while cleanup still runs to completion.
        self.jobs.spawn(async move {
            let _permit = permit;
            let mut sender = Some(sender);
            let result = this
                .run_script_job(script, image, timeout_seconds, worker_cancel, &mut sender)
                .await;
            if let Some(sender) = sender {
                let _ = sender.send(result);
            }
        });
        let result = receiver.await.context("sandbox worker stopped")?;
        guard.disarm();
        result
    }

    pub fn default_node_image(&self) -> &str {
        &self.config.node_image
    }

    pub fn cache_base_url(&self) -> Option<&str> {
        self.config.cache_base_url.as_deref()
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_job(
        &self,
        command: String,
        archive: Vec<u8>,
        image: String,
        seconds: u64,
        keep: bool,
        cancel: CancellationToken,
        early: &mut Delivery,
    ) -> Result<(ExecutionResult, Option<SandboxHandle>)> {
        let mut sandbox = None;
        let start = Instant::now();
        let task_seconds = if keep {
            KEPT_LIFETIME_SECS
        } else {
            seconds + 180
        };
        // Provisioning gets its own budget: building a new image can take minutes.
        let job = async {
            let id = self.launch(&image, task_seconds).await?;
            sandbox = Some(id.clone());
            self.wait_ready(&id).await?;
            self.upload(&id, archive).await?;
            let setup = self.execute(&id, WORKSPACE_SETUP.into(), 30).await?;
            ensure!(setup.exit_code == 0, "remote workspace extraction failed");
            self.execute_in_workspace(&id, &command, seconds).await
        };
        let result = tokio::select! {
            _ = self.shutdown.cancelled() => Err(anyhow::anyhow!("server shutting down; sandbox cancelled")),
            _ = cancel.cancelled() => Err(anyhow::anyhow!("caller cancelled sandbox request")),
            result = tokio::time::timeout(Duration::from_secs(seconds + 600), job) => result.context("sandbox provisioning or execution deadline exceeded").and_then(|r| r),
        };
        let result = result.map(|execution| self.with_note(execution));
        match (keep, result, sandbox) {
            (true, Ok(mut execution), Some(id)) => {
                execution.duration_ms = start.elapsed().as_millis() as u64;
                Ok((execution, Some(id)))
            }
            (_, result, sandbox) => self
                .finalize_job(result, sandbox.as_ref(), start, early)
                .await
                .map(|execution| (execution, None)),
        }
    }
    async fn run_script_job(
        &self,
        script: String,
        image: String,
        seconds: u64,
        cancel: CancellationToken,
        early: &mut Delivery,
    ) -> Result<ExecutionResult> {
        let mut sandbox = None;
        let start = Instant::now();
        let job = async {
            let id = self.launch(&image, seconds + 180).await?;
            sandbox = Some(id.clone());
            self.wait_ready(&id).await?;
            self.run_archived(&id, "airgap-run", script, seconds).await
        };
        let result = tokio::select! {
            _ = self.shutdown.cancelled() => Err(anyhow::anyhow!("server shutting down; sandbox cancelled")),
            _ = cancel.cancelled() => Err(anyhow::anyhow!("caller cancelled sandbox request")),
            result = tokio::time::timeout(Duration::from_secs(seconds + 600), job) => result.context("sandbox provisioning or execution deadline exceeded").and_then(|r| r),
        };
        let result = result.map(|execution| self.with_note(execution));
        self.finalize_job(result, sandbox.as_ref(), start, early)
            .await
    }

    fn with_note(&self, mut execution: ExecutionResult) -> ExecutionResult {
        execution.sandbox_note = match self.config.backend {
            Backend::AgentBox => None,
            Backend::E2b => Some(format!(
                "ran in an E2B sandbox from template {}; the image setting applies only to the agentbox and docker backends",
                self.config.e2b_template
            )),
            Backend::Docker => Some(
                "ran in a local Docker container, which shares this machine's kernel".into(),
            ),
        };
        execution
    }

    /// Starts a sandbox that lives for at most `task_seconds`.
    async fn launch(&self, image: &str, task_seconds: u64) -> Result<SandboxHandle> {
        self.network.validate()?;
        match (self.config.backend, &self.network) {
            (Backend::AgentBox, NetworkPolicy::Mode(NetworkMode::Open)) => {}
            (Backend::AgentBox, _) => bail!(
                "GMI AgentBox does not expose egress control; set AIRGAP_SANDBOX_BACKEND=e2b or docker, or omit network"
            ),
            (Backend::Docker, NetworkPolicy::Allow(_)) => bail!(
                "the Docker backend cannot enforce an egress allowlist; use network \"none\" or the E2B backend"
            ),
            _ => {}
        }
        match self.config.backend {
            Backend::AgentBox => {
                let agent_slug = self.template(image).await?;
                let id = match self.launch_task(&agent_slug, task_seconds).await {
                    // A cached template deleted on the provider side: look it up again once.
                    Err(error)
                        if crate::gmi::http_status(&error.to_string()) == Some(404)
                            && self.forget_template(image, &agent_slug) =>
                    {
                        let agent_slug = self.template(image).await?;
                        self.launch_task(&agent_slug, task_seconds).await?
                    }
                    result => result?,
                };
                Ok(SandboxHandle { id, token: None })
            }
            Backend::E2b => {
                backend::e2b::create(&self.client, &self.config, task_seconds, &self.network).await
            }
            Backend::Docker => backend::docker::launch(image, task_seconds, &self.network).await,
        }
    }

    async fn wait_ready(&self, sandbox: &SandboxHandle) -> Result<()> {
        match self.config.backend {
            Backend::AgentBox => self.wait_running(&sandbox.id).await,
            // E2B and Docker return only once the sandbox runs.
            Backend::E2b | Backend::Docker => Ok(()),
        }
    }

    async fn launch_task(&self, agent_slug: &str, task_seconds: u64) -> Result<String> {
        let launched = self
            .request(
                Method::POST,
                &format!("/deployments/{agent_slug}/tasks"),
                Some(json!({
                    "idc_name": self.config.idc, "instance_type": self.config.instance_type,
                    "timeout_seconds": task_seconds, "env": [], "ports": [],
                    "metadata": {"application": "airgap"}
                })),
            )
            .await?;
        identifier(&launched, &["task_id", "id"])
    }

    async fn wait_running(&self, id: &str) -> Result<()> {
        let start = Instant::now();
        loop {
            let state = self
                .request(Method::GET, &format!("/tasks/{id}"), None)
                .await?;
            match state
                .get("task_status")
                .or_else(|| state.get("status"))
                .and_then(Value::as_str)
            {
                Some("running") => return Ok(()),
                Some("error" | "deleted" | "stopped" | "stopping") => {
                    bail!("AgentBox sandbox failed to start")
                }
                _ => tokio::time::sleep(poll_delay(start.elapsed())).await,
            }
        }
    }

    async fn finalize_job(
        &self,
        result: Result<ExecutionResult>,
        sandbox: Option<&SandboxHandle>,
        start: Instant,
        early: &mut Delivery,
    ) -> Result<ExecutionResult> {
        // Successful results go back first; failures (tripwires included) wait for the delete.
        if let (true, Some(_), Ok(execution)) = (self.background_cleanup, sandbox, &result) {
            if let Some(sender) = early.take() {
                let mut execution = execution.clone();
                execution.duration_ms = start.elapsed().as_millis() as u64;
                let _ = sender.send(Ok(execution.clone()));
                let cleanup =
                    tokio::time::timeout(Duration::from_secs(30), self.cleanup(sandbox)).await;
                if !matches!(cleanup, Ok(Ok(()))) {
                    eprintln!("airgap: {CLEANUP_WARNING}");
                }
                return Ok(execution);
            }
        }
        // Explicit awaited cleanup, including failures. Drop cannot await network IO.
        let cleanup = tokio::time::timeout(Duration::from_secs(30), self.cleanup(sandbox)).await;
        let cleanup_failed = !matches!(cleanup, Ok(Ok(())));
        match result {
            Ok(mut result) => {
                result.duration_ms = start.elapsed().as_millis() as u64;
                if cleanup_failed {
                    result.cleanup_warning = Some(CLEANUP_WARNING.into());
                }
                Ok(result)
            }
            Err(error) if cleanup_failed => Err(error.context(CLEANUP_WARNING)),
            Err(error) => Err(error),
        }
    }

    /// Returns the slug of a ready template for `image`, reusing a warm one when the
    /// provider already has it. Templates are never deleted, so later runs skip the build.
    async fn template(&self, image: &str) -> Result<String> {
        let key = self.template_key(image);
        if let Some(slug) = self.cached_templates().get(&key).cloned() {
            return Ok(slug);
        }
        let slug = self.resolve_template(image).await?;
        self.cached_templates().insert(key, slug.clone());
        Ok(slug)
    }

    fn cached_templates(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<(String, String, String, String), String>> {
        self.templates
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn template_key(&self, image: &str) -> (String, String, String, String) {
        // Different keys can belong to different GMI accounts with different templates.
        let account = crate::receipt::fingerprint(&self.config.agentbox_key).unwrap_or_default();
        (
            self.config.agentbox_base_url.clone(),
            account,
            image.to_owned(),
            self.config.instance_type.clone(),
        )
    }

    /// Drops `slug` from the cache; true when it was the cached template for `image`.
    fn forget_template(&self, image: &str, slug: &str) -> bool {
        let key = self.template_key(image);
        let mut cache = self.cached_templates();
        if cache.get(&key).is_some_and(|cached| cached == slug) {
            cache.remove(&key);
            return true;
        }
        false
    }

    async fn resolve_template(&self, image: &str) -> Result<String> {
        // Serialize template lookup and creation so concurrent cold runs do not race
        // to create duplicate permanent templates on GMI Cloud.
        let _guard = self.template_lock.lock().await;
        let title = template_title(image, &self.config.instance_type);
        // Discovery is an optimization; a failed listing falls back to creating a template.
        if let Ok(listing) = self.request(Method::GET, "/deployments", None).await {
            if let Some(slug) = ready_template(&listing, &title, image) {
                return Ok(slug);
            }
            // Live GMI `GET /deployments` omits `template_build_status` from list items;
            // verify every matching deployment via `GET /deployments/{slug}` before creating a duplicate.
            for slug in unlisted_status_templates(&listing, &title, image) {
                if let Ok(detail) = self
                    .request(Method::GET, &format!("/deployments/{slug}"), None)
                    .await
                {
                    if detail.get("template_build_status").and_then(Value::as_str) == Some("ready")
                    {
                        return Ok(slug);
                    }
                }
            }
        }
        let agent = self.request(Method::POST, "/deployments", Some(json!({
            "title": title,
            "image_url": image, "idc": self.config.idc, "instance_type": self.config.instance_type,
            "runtime": "sandbox", "deployment_type": "gmi-ce", "start_cmd": "sleep infinity",
            "env": [], "ports": []
        }))).await?;
        let agent_slug = identifier(&agent, &["slug"])?;
        let mut state = agent;
        loop {
            match state.get("template_build_status").and_then(Value::as_str) {
                Some("ready") => return Ok(agent_slug),
                Some("error" | "deleted" | "delete_failed") => {
                    bail!("AgentBox template build failed")
                }
                _ => {}
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            state = self
                .request(Method::GET, &format!("/deployments/{agent_slug}"), None)
                .await?;
        }
    }

    async fn upload(&self, id: &SandboxHandle, archive: Vec<u8>) -> Result<()> {
        self.upload_bytes(
            id,
            "/tmp/airgap-input.tar.gz",
            "airgap-input.tar.gz",
            "application/gzip",
            archive,
        )
        .await
    }

    async fn upload_bytes(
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

    async fn execute(
        &self,
        sandbox: &SandboxHandle,
        command: String,
        seconds: u64,
    ) -> Result<ExecutionResult> {
        let start = Instant::now();
        let raw = match self.config.backend {
            Backend::AgentBox => return self.gmi_execute(&sandbox.id, command, seconds).await,
            Backend::E2b => {
                backend::e2b::execute(&self.client, &self.config, sandbox, command, seconds).await?
            }
            Backend::Docker => backend::docker::execute(sandbox, command, seconds).await?,
        };
        // Scan before redaction, which can rewrite a high-entropy token.
        self.scan_output(
            &String::from_utf8_lossy(&raw.stdout),
            &String::from_utf8_lossy(&raw.stderr),
        )?;
        Ok(self.finish(raw, start))
    }

    async fn execute_in_workspace(
        &self,
        sandbox: &SandboxHandle,
        command: &str,
        seconds: u64,
    ) -> Result<ExecutionResult> {
        self.run_archived(sandbox, "airgap-cmd", workspace_script(command), seconds)
            .await
    }

    /// Uploads `script` as `/tmp/<name>.sh` inside a gzip archive and runs it.
    async fn run_archived(
        &self,
        sandbox: &SandboxHandle,
        name: &str,
        script: String,
        seconds: u64,
    ) -> Result<ExecutionResult> {
        let detached =
            self.config.backend == Backend::AgentBox && seconds > GMI_EXECUTION_LIMIT_SECS;
        let mut files = Files::from([(format!("{name}.sh"), script)]);
        if detached {
            files.extend(detached_scripts(name));
        }
        self.upload_bytes(
            sandbox,
            &format!("/tmp/{name}.tar.gz"),
            &format!("{name}.tar.gz"),
            "application/gzip",
            pack_files(&files)?,
        )
        .await?;
        if !detached {
            return self
                .execute(
                    sandbox,
                    format!("tar -xzf /tmp/{name}.tar.gz -C /tmp && sh /tmp/{name}.sh"),
                    seconds,
                )
                .await;
        }
        self.gmi_detached(&sandbox.id, name, seconds).await
    }

    /// Runs a long script in the background and polls for its exit-code file, because
    /// GMI ends every execution after about 300 seconds whatever timeout it is sent.
    async fn gmi_detached(&self, id: &str, name: &str, seconds: u64) -> Result<ExecutionResult> {
        let start = Instant::now();
        let launch = self
            .gmi_execute(
                id,
                format!("tar -xzf /tmp/{name}.tar.gz -C /tmp && sh /tmp/{name}-launch.sh"),
                CONTROL_EXECUTION_SECS,
            )
            .await?;
        if launch.exit_code != 0 {
            return Ok(launch);
        }
        match self.monitor_detached(id, name, seconds, start).await {
            Ok(result) => Ok(result),
            Err(error) if is_tripwire(&error) || is_unstopped(&error) => Err(error),
            Err(error) => {
                // Monitoring broke while the command may still run: stop it, and never let
                // the sandbox be reused unless that stop is confirmed.
                let stopped = self
                    .gmi_execute(
                        id,
                        format!("sh /tmp/{name}-stop.sh"),
                        CONTROL_EXECUTION_SECS,
                    )
                    .await
                    .is_ok_and(|stop| stop.exit_code == 124);
                if stopped {
                    Err(error)
                } else {
                    Err(Unstopped(format!(
                        "{error}; the background command could not be confirmed stopped"
                    ))
                    .into())
                }
            }
        }
    }

    async fn monitor_detached(
        &self,
        id: &str,
        name: &str,
        seconds: u64,
        start: Instant,
    ) -> Result<ExecutionResult> {
        let deadline = Duration::from_secs(seconds);
        loop {
            let remaining = deadline.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                let mut result = self
                    .gmi_execute(
                        id,
                        format!("sh /tmp/{name}-stop.sh"),
                        CONTROL_EXECUTION_SECS,
                    )
                    .await?;
                if result.exit_code != 124 {
                    return Err(Unstopped(format!(
                        "command timed out after {seconds}s and could not be confirmed stopped"
                    ))
                    .into());
                }
                let (out, err) = self
                    .detached_status(id, name)
                    .await?
                    .unwrap_or((true, true));
                result.stdout_truncated |= out;
                result.stderr_truncated |= err;
                result.passed = false;
                result.duration_ms = start.elapsed().as_millis() as u64;
                return Ok(result);
            }
            tokio::time::sleep(remaining.min(DETACHED_POLL)).await;
            if let Some((out, err)) = self.detached_status(id, name).await? {
                let mut result = self
                    .gmi_execute(
                        id,
                        format!("sh /tmp/{name}-collect.sh"),
                        CONTROL_EXECUTION_SECS,
                    )
                    .await?;
                result.stdout_truncated |= out;
                result.stderr_truncated |= err;
                result.passed &= !out && !err;
                result.duration_ms = start.elapsed().as_millis() as u64;
                return Ok(result);
            }
        }
    }

    /// `None` while the detached command runs; once it has exited, whether its stdout and
    /// stderr logs lost their beginning.
    async fn detached_status(&self, id: &str, name: &str) -> Result<Option<(bool, bool)>> {
        let status = self
            .gmi_execute(
                id,
                format!("sh /tmp/{name}-status.sh"),
                CONTROL_EXECUTION_SECS,
            )
            .await?;
        let line = status.stdout.trim();
        if line == "running" {
            return Ok(None);
        }
        match line.split_whitespace().collect::<Vec<_>>()[..] {
            ["done", out, err] => Ok(Some((out == "1", err == "1"))),
            _ => bail!("unexpected status from the detached command monitor"),
        }
    }

    fn finish(&self, raw: RawOutput, start: Instant) -> ExecutionResult {
        let stdout = self.sanitize(&String::from_utf8_lossy(&raw.stdout));
        let stderr = self.sanitize(&String::from_utf8_lossy(&raw.stderr));
        let passed = crate::tools::sandbox::output_passed(raw.exit_code.into(), &stdout, &stderr);
        ExecutionResult {
            exit_code: raw.exit_code,
            stdout,
            stderr,
            duration_ms: start.elapsed().as_millis() as u64,
            passed,
            stdout_truncated: raw.stdout_truncated,
            stderr_truncated: raw.stderr_truncated,
            cleanup_warning: None,
            sandbox_note: None,
        }
    }

    async fn gmi_execute(
        &self,
        id: &str,
        command: String,
        seconds: u64,
    ) -> Result<ExecutionResult> {
        let start = Instant::now();
        let mut execution = self
            .request(
                Method::POST,
                &format!("/tasks/{id}/executions"),
                Some(json!({"command": command, "wait": false})),
            )
            .await?;
        let execution_id = identifier(&execution, &["execution_id", "id"])?;
        let polling = async {
            loop {
                let status = execution
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if matches!(
                    status,
                    "completed"
                        | "failed"
                        | "succeeded"
                        | "finished"
                        | "exited"
                        | "error"
                        | "cancelled"
                        | "canceled"
                        | "timed_out"
                ) {
                    self.scan_output(
                        execution
                            .get("stdout")
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                        execution
                            .get("stderr")
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                    )?;
                    // Timed-out, cancelled and errored runs report a null exit code.
                    let exit_code = match execution.get("exit_code").and_then(Value::as_i64) {
                        Some(code) => i32::try_from(code).unwrap_or(-1),
                        None => match status {
                            "timed_out" => 124,
                            "cancelled" | "canceled" => 130,
                            _ => -1,
                        },
                    };
                    let stdout = self.sanitize(
                        execution
                            .get("stdout")
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                    );
                    let stderr = self.sanitize(
                        execution
                            .get("stderr")
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                    );
                    let passed = !matches!(
                        status,
                        "failed" | "error" | "cancelled" | "canceled" | "timed_out"
                    ) && crate::tools::sandbox::output_passed(
                        exit_code.into(),
                        &stdout,
                        &stderr,
                    );
                    return Ok(ExecutionResult {
                        exit_code,
                        stdout,
                        stderr,
                        duration_ms: start.elapsed().as_millis() as u64,
                        passed,
                        stdout_truncated: execution
                            .get("stdout_truncated")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        stderr_truncated: execution
                            .get("stderr_truncated")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        cleanup_warning: None,
                        sandbox_note: None,
                    });
                }
                tokio::time::sleep(poll_delay(start.elapsed())).await;
                execution = self
                    .request(
                        Method::GET,
                        &format!("/tasks/{id}/executions/{execution_id}"),
                        None,
                    )
                    .await?;
            }
        };
        match tokio::time::timeout(Duration::from_secs(seconds), polling).await {
            Ok(result) => result,
            Err(_) => {
                let _ = self
                    .request(
                        Method::POST,
                        &format!("/tasks/{id}/executions/{execution_id}/cancel"),
                        None,
                    )
                    .await;
                bail!("remote command exceeded {seconds} second deadline");
            }
        }
    }

    fn sanitize(&self, text: &str) -> String {
        let mut output = text.to_owned();
        for key in [
            &self.config.agentbox_key,
            &self.config.e2b_key,
            &self.config.maas_key,
            &self.config.github_token,
        ]
        .into_iter()
        .flatten()
        {
            if !key.is_empty() {
                output = output.replace(key, "[REDACTED]");
            }
        }
        redact(&output).sanitized_text
    }

    /// Deletes only the ephemeral task; the deployment template stays warm for reuse.
    async fn cleanup(&self, sandbox: Option<&SandboxHandle>) -> Result<()> {
        let Some(sandbox) = sandbox else {
            return Ok(());
        };
        match self.config.backend {
            Backend::AgentBox => self.delete(&format!("/tasks/{}", sandbox.id)).await,
            Backend::E2b => backend::e2b::delete(&self.client, &self.config, sandbox).await,
            Backend::Docker => backend::docker::delete(sandbox).await,
        }
    }

    async fn delete(&self, path: &str) -> Result<()> {
        for attempt in 0..5 {
            let response = self
                .client
                .delete(format!("{}{path}", self.config.agentbox_base_url))
                .bearer_auth(
                    self.config
                        .agentbox_key
                        .as_deref()
                        .context("missing compute key")?,
                )
                .send()
                .await
                .map_err(|_| {
                    anyhow::anyhow!("GMI AgentBox DELETE /tasks/...: network request failed")
                })?;
            if response.status().is_success() || response.status() == reqwest::StatusCode::NOT_FOUND
            {
                return Ok(());
            }
            if !matches!(response.status().as_u16(), 409 | 429 | 500..=599) {
                bail!(
                    "GMI AgentBox DELETE /tasks/... returned HTTP {}",
                    response.status().as_u16()
                );
            }
            tokio::time::sleep(Duration::from_millis(250 * (attempt + 1))).await;
        }
        bail!("GMI AgentBox DELETE /tasks/...: retries exhausted")
    }
}

/// Deterministic template title, so every run with the same image and instance type
/// finds the same warm template.
pub fn template_title(image: &str, instance_type: &str) -> String {
    let safe_image = image
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    format!("airgap-{safe_image}-{instance_type}")
}

/// Finds a ready template named `title` in a `GET /deployments` response, which may be a
/// bare array or an object wrapping the array.
fn ready_template(listing: &Value, title: &str, image: &str) -> Option<String> {
    let deployments = listing.as_array().or_else(|| {
        ["deployments", "data", "items", "results"]
            .iter()
            .find_map(|key| listing.get(*key).and_then(Value::as_array))
    })?;
    deployments.iter().find_map(|deployment| {
        let matches = deployment.get("title").and_then(Value::as_str) == Some(title)
            && deployment.get("template_build_status").and_then(Value::as_str) == Some("ready")
            // Distinct images can sanitize to the same title.
            && deployment
                .get("image_url")
                .and_then(Value::as_str)
                .is_none_or(|url| url == image);
        if matches {
            identifier(deployment, &["slug"]).ok()
        } else {
            None
        }
    })
}

/// Finds all matching deployments in `GET /deployments` whose list items omit
/// `template_build_status` (the real GMI list schema), so `template()` can confirm
/// readiness via `GET /deployments/{slug}` without stopping at a stale/failed match.
fn unlisted_status_templates(listing: &Value, title: &str, image: &str) -> Vec<String> {
    let Some(deployments) = listing.as_array().or_else(|| {
        ["deployments", "data", "items", "results"]
            .iter()
            .find_map(|key| listing.get(*key).and_then(Value::as_array))
    }) else {
        return Vec::new();
    };
    deployments
        .iter()
        .filter_map(|deployment| {
            let matches = deployment.get("title").and_then(Value::as_str) == Some(title)
                && deployment.get("template_build_status").is_none()
                && deployment
                    .get("image_url")
                    .and_then(Value::as_str)
                    .is_none_or(|url| url == image);
            matches
                .then(|| identifier(deployment, &["slug"]).ok())
                .flatten()
        })
        .collect()
}

fn identifier(value: &Value, keys: &[&str]) -> Result<String> {
    let id = keys
        .iter()
        .find_map(|key| value.get(*key).and_then(Value::as_str))
        .context("provider response missing resource identifier")?;
    ensure!(
        !id.is_empty()
            && id.len() <= 200
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "invalid provider resource identifier"
    );
    Ok(id.into())
}

/// Package stores baked into warm sandbox templates by the operator. They are used only when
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

pub fn pack_files(files: &Files) -> Result<Vec<u8>> {
    validate_files(files)?;
    let mut archive = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    for (path, content) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        archive.append_data(&mut header, path, Cursor::new(content.as_bytes()))?;
    }
    Ok(archive.into_inner()?.finish()?)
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
