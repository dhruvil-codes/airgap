mod detached;
mod kept;
mod templates;
mod upload;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{bail, ensure, Context, Result};
use reqwest::{Client, Method};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{oneshot, Mutex, Semaphore};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::{
    backend::{self, RawOutput, SandboxHandle},
    config::{validate_timeout, Backend, Config},
    gmi::response_json,
    honeypot::Honeytokens,
    neon,
    network::NetworkPolicy,
    policy::Policy,
    tools::{
        progress::{ProgressReporter, HEARTBEAT_INTERVAL},
        secrets::redact,
    },
};

use detached::{detached_scripts, GMI_EXECUTION_LIMIT_SECS};
use kept::KeptRegistry;
use templates::{identifier, TemplateCache};
use upload::{
    pack_bundle, unpack_failed, unpack_then, validate_command, validate_image, workspace_script,
    WORKSPACE_SETUP,
};

pub(crate) use detached::Unstopped;
pub use kept::{
    KeptSandbox, KeptSandboxSummary, KEPT_LIFETIME_SECS, MAX_KEEP_ALIVE_SECS, MAX_KEPT_PER_OWNER,
    MIN_KEEP_ALIVE_SECS,
};
pub use templates::template_title;
pub use upload::{
    detect_image, pack_files, package_store_setup, pnpm_cache_hydration, shell_quote,
    validate_files, Files, CLEAN_PNPM_STORE, LOCAL_PNPM_STORE, MAX_FILES_BYTES,
    PREWARMED_CARGO_HOME, PREWARMED_PNPM_STORE,
};
pub(crate) use upload::{TOO_LARGE, TOO_MANY_FILES};

const CLEANUP_WARNING: &str =
    "remote cleanup failed; inspect AgentBox resources (sandbox lifetime is bounded)";

/// Provider deletion runs under this limit, and so does finishing a cancelled database creation.
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(30);

fn cleanup_warning(sandbox: Option<&SandboxHandle>) -> String {
    match sandbox.and_then(|sandbox| sandbox.database.as_deref()) {
        Some(database) => format!("{CLEANUP_WARNING}; {}", neon::leftover(database)),
        None => CLEANUP_WARNING.into(),
    }
}

/// Phase 1 setup command executed in `/workspace` before the main command, with optional
/// hypervisor/container-engine network lockdown (`network: "none"`) in between.
#[derive(Clone, Debug)]
pub(crate) struct SetupPhase {
    pub command: String,
    pub lock_network: bool,
}

/// Where a one-shot job sends its result early when cleanup runs in the background.
type Delivery = Option<oneshot::Sender<Result<(ExecutionResult, bool)>>>;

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
    database: bool,
    request_cancel: Option<CancellationToken>,
    progress: ProgressReporter,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ExecutionResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub passed: bool,
    /// A provider failure is independent of expected failing tests in a before-run.
    #[serde(skip)]
    pub provider_failed: bool,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup_warning: Option<String>,
    /// Set when the run differs from what the request asked for, e.g. E2B running its
    /// template instead of the requested image, or a failed setup_command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_note: Option<String>,
    /// Estimated provider cost of the sandbox for this run, from `crate::cost`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub est_cost_usd: Option<f64>,
}

impl AgentBox {
    pub fn new(client: Client, config: Arc<Config>) -> Self {
        let network = config.policy.default_network();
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
            network,
            database: false,
            request_cancel: None,
            progress: ProgressReporter::noop(),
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

    pub fn policy(&self) -> &Policy {
        &self.config.policy
    }

    /// The requested egress policy, or the policy default when the request names none.
    pub fn with_requested_network(self, requested: Option<NetworkPolicy>) -> Self {
        let network = requested.unwrap_or_else(|| self.config.policy.default_network());
        self.with_network(network)
    }

    fn check_timeout(&self, seconds: u64) -> Result<()> {
        validate_timeout(seconds)?;
        self.config.policy.check_timeout(seconds)
    }

    /// Sets the final duration and the cost estimate for a sandbox started at `start`.
    fn priced(&self, mut execution: ExecutionResult, start: Instant) -> ExecutionResult {
        execution.duration_ms = start.elapsed().as_millis() as u64;
        execution.est_cost_usd = Some(crate::cost::estimate(
            self.config.backend,
            &self.config.instance_type,
            execution.duration_ms,
        ));
        execution
    }

    /// Sets the egress policy for sandboxes this handle starts.
    pub fn with_network(mut self, network: NetworkPolicy) -> Self {
        self.network = network;
        self
    }

    /// Gives each sandbox this handle starts from a snapshot its own temporary Neon database.
    pub fn with_database(mut self, database: bool) -> Self {
        self.database = database;
        self
    }

    /// Links an MCP request cancellation token so client cancel aborts execution and triggers cleanup.
    pub fn with_cancel(mut self, cancel: CancellationToken) -> Self {
        self.request_cancel = Some(cancel);
        self
    }

    /// Attaches an MCP progress reporter for sandbox lifecycle updates.
    pub fn with_progress(mut self, progress: ProgressReporter) -> Self {
        self.progress = progress;
        self
    }

    pub async fn report_progress(&self, message: impl Into<String>) {
        self.progress.report(message).await;
    }

    pub fn is_cancelled(&self) -> bool {
        self.shutdown.is_cancelled()
            || self
                .request_cancel
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
    }

    /// Completes when either the server shuts down or the caller cancels this request.
    pub async fn cancelled(&self) {
        match &self.request_cancel {
            Some(token) => {
                tokio::select! {
                    _ = self.shutdown.cancelled() => {}
                    _ = token.cancelled() => {}
                }
            }
            None => self.shutdown.cancelled().await,
        }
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
            database: self.database,
            request_cancel: self.request_cancel.clone(),
            progress: self.progress.clone(),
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
        self.run_snapshot(
            command,
            crate::tools::snapshot::Snapshot::new(files)?,
            image,
            timeout_seconds,
        )
        .await
    }

    pub(crate) async fn run_snapshot(
        &self,
        command: String,
        snapshot: crate::tools::snapshot::Snapshot,
        image: Option<String>,
        timeout_seconds: u64,
    ) -> Result<ExecutionResult> {
        self.run_snapshot_with_setup(command, None, snapshot, image, timeout_seconds)
            .await
            .map(|(execution, _)| execution)
    }

    pub(crate) async fn run_snapshot_with_setup(
        &self,
        command: String,
        setup: Option<SetupPhase>,
        snapshot: crate::tools::snapshot::Snapshot,
        image: Option<String>,
        timeout_seconds: u64,
    ) -> Result<(ExecutionResult, bool)> {
        let files = snapshot.files;
        self.check_timeout(timeout_seconds)?;
        validate_command(&command)?;
        if let Some(phase) = &setup {
            validate_command(&phase.command)?;
            self.honeytokens
                .check_outgoing("the setup command", &phase.command)?;
            if phase.lock_network {
                backend::check_two_phase_network(&self.config)?;
            }
        }
        validate_files(&files)?;
        self.check_upload(&command, &files)?;
        self.config.compute_ready()?;
        ensure!(!self.shutdown.is_cancelled(), "server is shutting down");
        ensure!(!self.is_cancelled(), "caller cancelled sandbox request");
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .context("four sandbox jobs already running; retry later")?;
        let image = image.unwrap_or_else(|| detect_image(&files).into());
        validate_image(&image)?;
        let archive = self.pack_snapshot(&files, &snapshot.binary)?;
        let this = self.clone();
        let (sender, receiver) = oneshot::channel();
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let guard = cancel.drop_guard();
        // A cancelled MCP caller cancels execution immediately while cleanup still runs to completion.
        self.jobs.spawn(async move {
            // Held until the sandbox is deleted, including a background deletion.
            let _permit = permit;
            let mut locked = false;
            let mut sender = Some(sender);
            let result = this
                .run_job(
                    command,
                    setup,
                    archive,
                    image,
                    timeout_seconds,
                    false,
                    worker_cancel,
                    &mut sender,
                    &mut locked,
                )
                .await
                .map(|(execution, _)| (execution, locked));
            if let Some(sender) = sender {
                let _ = sender.send(result);
            }
        });
        let result = receiver.await.context("sandbox worker stopped")?;
        guard.disarm();
        result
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
        self.run_scripts_internal(script, None, false, image, timeout_seconds)
            .await
            .map(|(execution, _)| execution)
    }

    /// Runs a Phase 1 setup script (with initial `network`), optionally locks all outbound
    /// egress (`network: "none"`) at the hypervisor/container layer, then runs a Phase 2 test
    /// script inside the same sandbox. Returns `(execution, network_was_locked)`.
    pub async fn run_two_phase_scripts(
        &self,
        setup_script: String,
        test_script: String,
        lock_network: bool,
        image: String,
        timeout_seconds: u64,
    ) -> Result<(ExecutionResult, bool)> {
        self.run_scripts_internal(
            setup_script,
            Some(test_script),
            lock_network,
            image,
            timeout_seconds,
        )
        .await
    }

    async fn run_scripts_internal(
        &self,
        first_script: String,
        second_script: Option<String>,
        lock_network: bool,
        image: String,
        timeout_seconds: u64,
    ) -> Result<(ExecutionResult, bool)> {
        self.check_timeout(timeout_seconds)?;
        ensure!(
            !first_script.trim().is_empty()
                && first_script.len() <= 128 * 1024
                && !first_script.contains('\0'),
            "script must contain 1..131072 bytes without NUL"
        );
        self.honeytokens
            .check_outgoing("the sandbox script", &first_script)?;
        if let Some(second) = &second_script {
            ensure!(
                !second.trim().is_empty() && second.len() <= 128 * 1024 && !second.contains('\0'),
                "phase 2 script must contain 1..131072 bytes without NUL"
            );
            self.honeytokens
                .check_outgoing("the phase 2 sandbox script", second)?;
            if lock_network {
                backend::check_two_phase_network(&self.config)?;
            }
        }
        self.config.compute_ready()?;
        ensure!(!self.shutdown.is_cancelled(), "server is shutting down");
        ensure!(!self.is_cancelled(), "caller cancelled sandbox request");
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
            let mut locked = false;
            let mut sender = Some(sender);
            let result = this
                .run_script_job(
                    first_script,
                    second_script,
                    lock_network,
                    image,
                    timeout_seconds,
                    worker_cancel,
                    &mut sender,
                    &mut locked,
                )
                .await
                .map(|execution| (execution, locked));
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

    pub fn backend_name(&self) -> &'static str {
        self.config.backend.name()
    }

    pub fn osv_api_url(&self) -> &str {
        &self.config.osv_api_url
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_job(
        &self,
        command: String,
        setup: Option<SetupPhase>,
        archive: Vec<u8>,
        image: String,
        seconds: u64,
        keep: bool,
        cancel: CancellationToken,
        early: &mut Delivery,
        network_locked: &mut bool,
    ) -> Result<(ExecutionResult, Option<SandboxHandle>)> {
        let mut sandbox: Option<SandboxHandle> = None;
        let mut database_task = None;
        let start = Instant::now();
        let task_seconds = if keep {
            KEPT_LIFETIME_SECS
        } else {
            seconds + 180
        };
        let backend_name = self.config.backend.name();
        // Provisioning gets its own budget: building a new image can take minutes.
        let job = async {
            self.report_progress(format!("Provisioning {backend_name} sandbox ({image})"))
                .await;
            let mut id = self.launch(&image, task_seconds).await?;
            sandbox = Some(id.clone());
            self.report_progress(format!("Waiting for {backend_name} sandbox to be ready"))
                .await;
            self.wait_ready(&mut id).await?;
            sandbox = Some(id.clone());
            if self.database {
                self.report_progress("Creating a temporary Neon database")
                    .await;
                let (client, config) = (self.client.clone(), self.config.clone());
                let created = database_task
                    .insert(tokio::spawn(
                        async move { neon::create(&client, &config).await },
                    ))
                    .await;
                database_task = None;
                let database = Arc::new(created.context("database worker stopped")??);
                id.database = Some(database.clone());
                sandbox = Some(id.clone());
                neon::wait_ready(&self.client, &self.config, &database).await?;
            }
            self.report_progress(format!("Uploading workspace to {backend_name} sandbox"))
                .await;
            let mut workspace = self.stage_workspace(&id, archive).await?;
            let mut remaining = seconds;
            if let Some(phase) = setup {
                let setup_label = format!("Running setup command in {backend_name} sandbox");
                self.report_progress(setup_label.clone()).await;
                let setup_started = Instant::now();
                let mut setup_res = {
                    let _heartbeat = self
                        .progress
                        .spawn_heartbeat(setup_label, HEARTBEAT_INTERVAL);
                    self.execute_in_workspace(&id, &phase.command, remaining, workspace.take())
                        .await?
                };
                if !setup_res.passed {
                    setup_res.sandbox_note =
                        Some("setup_command failed, so command did not run".into());
                    return Ok(setup_res);
                }
                remaining = remaining
                    .saturating_sub(setup_started.elapsed().as_secs())
                    .max(1);
                if phase.lock_network {
                    self.report_progress(format!(
                        "Locking {backend_name} sandbox network before main command"
                    ))
                    .await;
                    backend::lock_network(&self.client, &self.config, &id).await?;
                    *network_locked = true;
                }
            }
            let run_label = if *network_locked {
                format!("Running command in {backend_name} sandbox (network locked)")
            } else {
                format!("Running command in {backend_name} sandbox")
            };
            self.report_progress(run_label.clone()).await;
            let _heartbeat = self.progress.spawn_heartbeat(run_label, HEARTBEAT_INTERVAL);
            self.execute_in_workspace(&id, &command, remaining, workspace)
                .await
        };
        let req_cancel = self.request_cancel.clone();
        let req_cancelled = async move {
            match req_cancel {
                Some(token) => token.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };
        let result = tokio::select! {
            _ = self.shutdown.cancelled() => Err(anyhow::anyhow!("server shutting down; sandbox cancelled")),
            _ = cancel.cancelled() => Err(anyhow::anyhow!("caller cancelled sandbox request")),
            _ = req_cancelled => Err(anyhow::anyhow!("caller cancelled sandbox request")),
            result = tokio::time::timeout(Duration::from_secs(seconds + 600), job) => result.context("sandbox provisioning or execution deadline exceeded").and_then(|r| r),
        };
        // Creating a project cannot be taken back mid-request, so a cancelled run waits for it
        // here and deletes it with the sandbox.
        if let (Some(mut task), Some(sandbox)) = (database_task.take(), sandbox.as_mut()) {
            match tokio::time::timeout(CLEANUP_TIMEOUT, &mut task).await {
                Ok(Ok(Ok(database))) => sandbox.database = Some(Arc::new(database)),
                Ok(Ok(Err(error))) => eprintln!("airgap: {error}"),
                Ok(Err(_)) => eprintln!("airgap: the Neon database worker stopped"),
                Err(_) => {
                    eprintln!(
                        "airgap: a cancelled run may leave a temporary Neon project behind if airgap exits now"
                    );
                    let (client, config) = (self.client.clone(), self.config.clone());
                    tokio::spawn(async move {
                        if let Ok(Ok(database)) = task.await {
                            if neon::delete(&client, &config, &database).await.is_err() {
                                eprintln!("airgap: {}", neon::leftover(&database));
                            }
                        }
                    });
                }
            }
        }
        let result = result.map(|execution| self.with_note(execution, sandbox.as_ref()));
        match (keep, result, sandbox) {
            (true, Ok(execution), Some(id)) => Ok((self.priced(execution, start), Some(id))),
            (_, result, sandbox) => {
                if sandbox.is_some() {
                    self.report_progress(format!("Cleaning up {backend_name} sandbox"))
                        .await;
                }
                self.finalize_job(result, sandbox.as_ref(), start, early, *network_locked)
                    .await
                    .map(|execution| (execution, None))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_script_job(
        &self,
        first_script: String,
        second_script: Option<String>,
        lock_network: bool,
        image: String,
        seconds: u64,
        cancel: CancellationToken,
        early: &mut Delivery,
        network_locked: &mut bool,
    ) -> Result<ExecutionResult> {
        let mut sandbox = None;
        let start = Instant::now();
        let backend_name = self.config.backend.name();
        let job = async {
            self.report_progress(format!("Provisioning {backend_name} sandbox ({image})"))
                .await;
            let mut id = self.launch(&image, seconds + 180).await?;
            sandbox = Some(id.clone());
            self.report_progress(format!("Waiting for {backend_name} sandbox to be ready"))
                .await;
            self.wait_ready(&mut id).await?;
            sandbox = Some(id.clone());
            match second_script {
                None => {
                    let run_label =
                        format!("Running verification script in {backend_name} sandbox");
                    self.report_progress(run_label.clone()).await;
                    let _heartbeat = self.progress.spawn_heartbeat(run_label, HEARTBEAT_INTERVAL);
                    self.run_archived(&id, "airgap-run", first_script, seconds, None)
                        .await
                }
                Some(test_script) => {
                    let setup_label = format!(
                        "Running setup phase (clone/install/build) in {backend_name} sandbox"
                    );
                    self.report_progress(setup_label.clone()).await;
                    let setup_started = Instant::now();
                    let setup_res = {
                        let _heartbeat = self
                            .progress
                            .spawn_heartbeat(setup_label, HEARTBEAT_INTERVAL);
                        self.run_archived(&id, "airgap-setup", first_script, seconds, None)
                            .await?
                    };
                    if !setup_res.passed {
                        return Ok(setup_res);
                    }
                    let remaining = seconds
                        .saturating_sub(setup_started.elapsed().as_secs())
                        .max(1);
                    if lock_network {
                        self.report_progress(format!(
                            "Locking {backend_name} sandbox network before running tests"
                        ))
                        .await;
                        backend::lock_network(&self.client, &self.config, &id).await?;
                        *network_locked = true;
                    }
                    let test_label = if *network_locked {
                        format!("Running tests in {backend_name} sandbox (network locked)")
                    } else {
                        format!("Running tests in {backend_name} sandbox")
                    };
                    self.report_progress(test_label.clone()).await;
                    let _heartbeat = self
                        .progress
                        .spawn_heartbeat(test_label, HEARTBEAT_INTERVAL);
                    self.run_archived(&id, "airgap-test", test_script, remaining, None)
                        .await
                }
            }
        };
        let req_cancel = self.request_cancel.clone();
        let req_cancelled = async move {
            match req_cancel {
                Some(token) => token.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };
        let result = tokio::select! {
            _ = self.shutdown.cancelled() => Err(anyhow::anyhow!("server shutting down; sandbox cancelled")),
            _ = cancel.cancelled() => Err(anyhow::anyhow!("caller cancelled sandbox request")),
            _ = req_cancelled => Err(anyhow::anyhow!("caller cancelled sandbox request")),
            result = tokio::time::timeout(Duration::from_secs(seconds + 600), job) => result.context("sandbox provisioning or execution deadline exceeded").and_then(|r| r),
        };
        let result = result.map(|execution| self.with_note(execution, sandbox.as_ref()));
        if sandbox.is_some() {
            self.report_progress(format!("Cleaning up {backend_name} sandbox"))
                .await;
        }
        self.finalize_job(result, sandbox.as_ref(), start, early, *network_locked)
            .await
    }

    fn with_note(
        &self,
        mut execution: ExecutionResult,
        sandbox: Option<&SandboxHandle>,
    ) -> ExecutionResult {
        let database = sandbox.is_some_and(|sandbox| sandbox.database.is_some());
        let notes: Vec<String> = [
            execution.sandbox_note.take(),
            backend::note(&self.config),
            database.then(|| neon::NOTE.into()),
        ]
        .into_iter()
        .flatten()
        .collect();
        execution.sandbox_note = (!notes.is_empty()).then(|| notes.join("; "));
        execution
    }

    /// Starts a sandbox that lives for at most `task_seconds`.
    async fn launch(&self, image: &str, task_seconds: u64) -> Result<SandboxHandle> {
        self.network.validate()?;
        ensure!(
            !self.database || self.network.is_open(),
            "a Neon database needs network \"open\"; this run uses {}",
            self.network.describe()
        );
        self.config.policy.check_network(&self.network)?;
        // Before any paid sandbox starts; fails closed when spend cannot be checked.
        crate::audit_log::check_budget(&self.config)?;
        backend::check_network(&self.config, &self.network)?;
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
                Ok(SandboxHandle::new(id))
            }
            _ => {
                backend::launch(
                    &self.client,
                    &self.config,
                    image,
                    task_seconds,
                    &self.network,
                )
                .await
            }
        }
    }

    async fn wait_ready(&self, sandbox: &mut SandboxHandle) -> Result<()> {
        match self.config.backend {
            Backend::AgentBox => self.wait_running(&sandbox.id).await,
            _ => backend::wait_ready(&self.client, &self.config, sandbox).await,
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
        network_locked: bool,
    ) -> Result<ExecutionResult> {
        // Successful results go back first; failures (tripwires included) wait for the delete.
        if let (true, Some(_), Ok(execution)) = (self.background_cleanup, sandbox, &result) {
            if let Some(sender) = early.take() {
                let execution = self.priced(execution.clone(), start);
                let _ = sender.send(Ok((execution.clone(), network_locked)));
                let cleanup = tokio::time::timeout(CLEANUP_TIMEOUT, self.cleanup(sandbox)).await;
                if !matches!(cleanup, Ok(Ok(()))) {
                    eprintln!("airgap: {}", cleanup_warning(sandbox));
                }
                return Ok(execution);
            }
        }
        // Explicit awaited cleanup, including failures. Drop cannot await network IO.
        let cleanup = tokio::time::timeout(CLEANUP_TIMEOUT, self.cleanup(sandbox)).await;
        let cleanup_failed = !matches!(cleanup, Ok(Ok(())));
        match result {
            Ok(result) => {
                let mut result = self.priced(result, start);
                if cleanup_failed {
                    result.cleanup_warning = Some(cleanup_warning(sandbox));
                }
                Ok(result)
            }
            Err(error) if cleanup_failed => Err(error.context(cleanup_warning(sandbox))),
            Err(error) => Err(error),
        }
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
            _ => backend::execute(&self.client, &self.config, sandbox, command, seconds).await?,
        };
        self.checked(raw, start)
    }

    fn checked(&self, raw: RawOutput, start: Instant) -> Result<ExecutionResult> {
        // Scan before redaction, which can rewrite a high-entropy token.
        self.scan_output(
            &String::from_utf8_lossy(&raw.stdout),
            &String::from_utf8_lossy(&raw.stderr),
        )?;
        Ok(self.finish(raw, start))
    }

    /// Uploads and unpacks `archive` on GMI AgentBox. Other backends return it, and the next
    /// command carries it in its own upload and unpacks it first.
    async fn stage_workspace(
        &self,
        sandbox: &SandboxHandle,
        archive: Vec<u8>,
    ) -> Result<Option<Vec<u8>>> {
        if self.config.backend != Backend::AgentBox {
            return Ok(Some(archive));
        }
        self.upload(sandbox, archive).await?;
        let extract = self.execute(sandbox, WORKSPACE_SETUP.into(), 30).await?;
        ensure!(extract.exit_code == 0, "remote workspace extraction failed");
        Ok(None)
    }

    /// Runs `command` and returns raw, unredacted output bytes. Callers that decode structured
    /// payloads (such as base64 in `airgap_sandbox_read`) must run honeytoken screening and
    /// secret redaction on the decoded data before returning anything to the agent.
    async fn execute_raw(
        &self,
        sandbox: &SandboxHandle,
        command: String,
        seconds: u64,
    ) -> Result<RawOutput> {
        match self.config.backend {
            Backend::AgentBox => self
                .gmi_execute_raw(&sandbox.id, command, seconds)
                .await
                .map(|(raw, _)| raw),
            _ => backend::execute(&self.client, &self.config, sandbox, command, seconds).await,
        }
    }

    /// `workspace` is a packed workspace from `stage_workspace` to unpack before `command`.
    async fn execute_in_workspace(
        &self,
        sandbox: &SandboxHandle,
        command: &str,
        seconds: u64,
        workspace: Option<Vec<u8>>,
    ) -> Result<ExecutionResult> {
        let mut script = workspace_script(command);
        if let Some(database) = &sandbox.database {
            script = format!(
                "export DATABASE_URL={}\n{script}",
                shell_quote(&database.url)
            );
        }
        if workspace.is_some() {
            script = unpack_then(&script);
        }
        let result = self
            .run_archived(sandbox, "airgap-cmd", script, seconds, workspace)
            .await?;
        ensure!(
            !unpack_failed(&result),
            "remote workspace extraction failed on {}",
            self.config.backend.name()
        );
        Ok(result)
    }

    /// Uploads `script` as `/tmp/<name>.sh` inside a gzip archive, with `workspace` beside it
    /// as `/tmp/airgap-input.tar.gz` when given, and runs it.
    async fn run_archived(
        &self,
        sandbox: &SandboxHandle,
        name: &str,
        script: String,
        seconds: u64,
        workspace: Option<Vec<u8>>,
    ) -> Result<ExecutionResult> {
        let detached =
            self.config.backend == Backend::AgentBox && seconds > GMI_EXECUTION_LIMIT_SECS;
        // SSH direct mode keeps every path inside its work directory; the outer
        // command is relocated by the backend, so the uploaded script must match.
        let script = if self.config.backend == Backend::Ssh
            && self.config.ssh_mode == backend::ssh::SshMode::Direct
        {
            backend::ssh::relocate(&sandbox.id, &script)
        } else {
            script
        };
        let mut files = Files::from([(format!("{name}.sh"), script)]);
        if detached {
            files.extend(detached_scripts(name));
        }
        let bundle = pack_bundle(&files, workspace.as_deref())?;
        if self.config.backend != Backend::AgentBox {
            let start = Instant::now();
            let raw = self.upload_and_run(sandbox, name, bundle, seconds).await?;
            return self.checked(raw, start);
        }
        self.upload_bytes(
            sandbox,
            &format!("/tmp/{name}.tar.gz"),
            &format!("{name}.tar.gz"),
            "application/gzip",
            bundle,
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

    /// Uploads `bundle` as `/tmp/<name>.tar.gz` and runs `/tmp/<name>.sh` from it, on any
    /// backend but GMI AgentBox.
    async fn upload_and_run(
        &self,
        sandbox: &SandboxHandle,
        name: &str,
        bundle: Vec<u8>,
        seconds: u64,
    ) -> Result<RawOutput> {
        backend::upload_and_execute(
            &self.client,
            &self.config,
            sandbox,
            &format!("/tmp/{name}.tar.gz"),
            &format!("{name}.tar.gz"),
            "application/gzip",
            bundle,
            format!("tar -xzf /tmp/{name}.tar.gz -C /tmp && sh /tmp/{name}.sh"),
            seconds,
        )
        .await
    }

    /// Uploads `script` as `/tmp/<name>.sh` and runs it without pre-redacting stdout/stderr.
    async fn run_archived_raw(
        &self,
        sandbox: &SandboxHandle,
        name: &str,
        script: String,
        seconds: u64,
    ) -> Result<RawOutput> {
        let script = if self.config.backend == Backend::Ssh
            && self.config.ssh_mode == backend::ssh::SshMode::Direct
        {
            backend::ssh::relocate(&sandbox.id, &script)
        } else {
            script
        };
        let files = Files::from([(format!("{name}.sh"), script)]);
        if self.config.backend != Backend::AgentBox {
            return self
                .upload_and_run(sandbox, name, pack_files(&files)?, seconds)
                .await;
        }
        self.upload_bytes(
            sandbox,
            &format!("/tmp/{name}.tar.gz"),
            &format!("{name}.tar.gz"),
            "application/gzip",
            pack_files(&files)?,
        )
        .await?;
        self.execute_raw(
            sandbox,
            format!("tar -xzf /tmp/{name}.tar.gz -C /tmp && sh /tmp/{name}.sh"),
            seconds,
        )
        .await
    }

    fn finish(&self, raw: RawOutput, start: Instant) -> ExecutionResult {
        let stdout = self.sanitize(&String::from_utf8_lossy(&raw.stdout));
        let stderr = self.sanitize(&String::from_utf8_lossy(&raw.stderr));
        let passed = !raw.stdout_truncated
            && !raw.stderr_truncated
            && crate::tools::sandbox::output_passed(raw.exit_code.into(), &stdout, &stderr);
        ExecutionResult {
            exit_code: raw.exit_code,
            stdout,
            stderr,
            duration_ms: start.elapsed().as_millis() as u64,
            passed,
            provider_failed: false,
            stdout_truncated: raw.stdout_truncated,
            stderr_truncated: raw.stderr_truncated,
            cleanup_warning: None,
            sandbox_note: None,
            est_cost_usd: None,
        }
    }

    async fn gmi_execute(
        &self,
        id: &str,
        command: String,
        seconds: u64,
    ) -> Result<ExecutionResult> {
        let start = Instant::now();
        let (raw, status) = self.gmi_execute_raw(id, command, seconds).await?;
        let raw_stdout = String::from_utf8_lossy(&raw.stdout);
        let raw_stderr = String::from_utf8_lossy(&raw.stderr);
        self.scan_output(&raw_stdout, &raw_stderr)?;
        let stdout = self.sanitize(&raw_stdout);
        let stderr = self.sanitize(&raw_stderr);
        let provider_failed = matches!(
            status.as_str(),
            "failed" | "error" | "cancelled" | "canceled" | "timed_out"
        );
        let passed = !provider_failed
            && !raw.stdout_truncated
            && !raw.stderr_truncated
            && crate::tools::sandbox::output_passed(raw.exit_code.into(), &stdout, &stderr);
        Ok(ExecutionResult {
            exit_code: raw.exit_code,
            stdout,
            stderr,
            duration_ms: start.elapsed().as_millis() as u64,
            passed,
            provider_failed,
            stdout_truncated: raw.stdout_truncated,
            stderr_truncated: raw.stderr_truncated,
            cleanup_warning: None,
            sandbox_note: None,
            est_cost_usd: None,
        })
    }

    async fn gmi_execute_raw(
        &self,
        id: &str,
        command: String,
        seconds: u64,
    ) -> Result<(RawOutput, String)> {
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
                    // Timed-out, cancelled and errored runs report a null exit code.
                    let exit_code = match execution.get("exit_code").and_then(Value::as_i64) {
                        Some(code) => i32::try_from(code).unwrap_or(-1),
                        None => match status {
                            "timed_out" => 124,
                            "cancelled" | "canceled" => 130,
                            _ => -1,
                        },
                    };
                    let stdout = execution
                        .get("stdout")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .as_bytes()
                        .to_vec();
                    let stderr = execution
                        .get("stderr")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .as_bytes()
                        .to_vec();
                    let stdout_truncated = execution
                        .get("stdout_truncated")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let stderr_truncated = execution
                        .get("stderr_truncated")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    return Ok((
                        RawOutput {
                            exit_code,
                            stdout,
                            stderr,
                            stdout_truncated,
                            stderr_truncated,
                        },
                        status.to_owned(),
                    ));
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
        self.sanitize_with_count(text).0
    }

    /// Redacts configured provider keys and pattern-matched secrets, returning the sanitized
    /// text and total number of redactions applied.
    pub(crate) fn sanitize_with_count(&self, text: &str) -> (String, usize) {
        let keys = [
            &self.config.agentbox_key,
            &self.config.e2b_key,
            &self.config.daytona_key,
            &self.config.runloop_key,
            &self.config.blaxel_key,
            &self.config.vercel_token,
            &self.config.instabox_key,
            &self.config.maas_key,
            &self.config.github_token,
            &self.config.neon_key,
        ]
        .into_iter()
        .flatten()
        .filter(|key| !key.is_empty() && text.contains(key.as_str()))
        .collect::<Vec<_>>();
        if keys.is_empty() {
            let redacted = redact(text);
            return (redacted.sanitized_text, redacted.redacted_items_count);
        }
        let Ok(matcher) = aho_corasick::AhoCorasick::new(keys) else {
            return ("[REDACTED]".into(), 1);
        };
        // Matches arrive in end-offset order. Merge before replacing so one key
        // cannot hide the start of another and leave its suffix in the output.
        let mut spans = Vec::<(usize, usize)>::new();
        for hit in matcher.find_overlapping_iter(text) {
            let mut start = hit.start();
            while let Some(&(previous, end)) = spans.last() {
                if end <= start {
                    break;
                }
                start = start.min(previous);
                spans.pop();
            }
            spans.push((start, hit.end()));
        }
        let key_hits = spans.len();
        let mut output = String::with_capacity(text.len());
        let mut cursor = 0;
        for (start, end) in spans {
            output.push_str(&text[cursor..start]);
            output.push_str("[REDACTED]");
            cursor = end;
        }
        output.push_str(&text[cursor..]);
        let redacted = redact(&output);
        (
            redacted.sanitized_text,
            key_hits.saturating_add(redacted.redacted_items_count),
        )
    }

    /// Deletes the ephemeral task and its database; the deployment template stays warm for reuse.
    async fn cleanup(&self, sandbox: Option<&SandboxHandle>) -> Result<()> {
        let Some(sandbox) = sandbox else {
            return Ok(());
        };
        let delete_sandbox = async {
            match self.config.backend {
                Backend::AgentBox => self.delete(&format!("/tasks/{}", sandbox.id)).await,
                _ => backend::delete(&self.client, &self.config, sandbox).await,
            }
        };
        let delete_database = async {
            match &sandbox.database {
                Some(database) => neon::delete(&self.client, &self.config, database).await,
                None => Ok(()),
            }
        };
        let (sandbox, database) = tokio::join!(delete_sandbox, delete_database);
        sandbox.and(database)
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

#[cfg(test)]
mod redaction_tests {
    use super::*;

    #[test]
    fn configured_keys_cover_overlapping_spans() {
        let mut config = Config::from_values(Default::default()).unwrap();
        config.agentbox_key = Some("first-key".into());
        config.instabox_key = Some("first-key-long".into());
        config.maas_key = Some("long-tail".into());
        let agent = AgentBox::new(Client::new(), Arc::new(config));
        let (text, count) = agent.sanitize_with_count("first-key-long-tail first-key");
        assert_eq!(text, "[REDACTED] [REDACTED]");
        assert_eq!(count, 2);
    }
}
