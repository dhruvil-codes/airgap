//! Per-tenant task registry for the MCP Tasks extension (SEP-2663,
//! `io.modelcontextprotocol/tasks`).
//!
//! Long-running sandbox and repository verification tool calls materialize as
//! asynchronous MCP tasks when the client advertises the tasks extension during
//! `initialize`. Each HTTP tenant (and local stdio) receives an isolated
//! [`TaskManager`] so callers can never observe, update, or cancel another
//! tenant's tasks.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rmcp::{
    model::{GetTaskResult, InputResponses, JsonObject, Task},
    task_manager::{TaskContext, TaskFuture, TaskManager, TaskOptions},
    ErrorData as McpError,
};

/// Upper bound on concurrent non-terminal tasks per owner to guard against unbounded spawning.
pub const MAX_CONCURRENT_TASKS_PER_OWNER: usize = 32;

// The sandbox deadline includes 600s for provisioning. Cleanup gets 30s separately.
const SANDBOX_OVERHEAD_SECS: u64 = 600 + 30;
const AUDIT_PHASES: u64 = 6;
const TASK_MARGIN_SECS: u64 = 60;

/// Maximum execution timeout accepted by Airgap tools.
const MAX_EXECUTION_TIMEOUT_SECS: u64 = 1800;

/// Suggested client polling interval while a sandbox task is working.
const DEFAULT_POLL_INTERVAL_MS: u64 = 1_000;

// rmcp retains results for another TTL after completion. Audit has the longest deadline.
const IDLE_OWNER_PRUNE_AFTER: Duration = Duration::from_secs(
    2 * ((AUDIT_PHASES + 1) * MAX_EXECUTION_TIMEOUT_SECS
        + SANDBOX_OVERHEAD_SECS
        + TASK_MARGIN_SECS),
);
const OWNER_PRUNE_THRESHOLD: usize = 256;

/// Returns `true` for long-running sandbox/audit tools that materialize as SEP-2663 tasks
/// when the client advertises the `io.modelcontextprotocol/tasks` extension.
pub fn is_task_eligible(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "airgap_sandbox_run" | "airgap_verify_pr" | "airgap_verify_patch" | "airgap_audit_repo"
    )
}

/// Human-readable initial `statusMessage` for a newly created task.
pub fn initial_status_message(tool_name: &str) -> &'static str {
    match tool_name {
        "airgap_sandbox_run" => "Starting sandbox execution",
        "airgap_verify_pr" => "Starting pull request verification",
        "airgap_verify_patch" => "Starting patch verification",
        "airgap_audit_repo" => "Starting repository security audit",
        _ => "Running tool",
    }
}

/// Computes task TTL, poll interval, and initial status message for a tool call.
pub fn task_options(
    tool_name: &str,
    arguments: Option<&JsonObject>,
    default_timeout_secs: u64,
) -> TaskOptions {
    let requested = arguments
        .and_then(|args| args.get("timeout_secs"))
        .and_then(serde_json::Value::as_u64);
    let timeout = match tool_name {
        "airgap_verify_pr" => requested.unwrap_or(default_timeout_secs.max(300)),
        "airgap_audit_repo" => default_timeout_secs,
        _ => requested.unwrap_or(default_timeout_secs),
    }
    .clamp(1, MAX_EXECUTION_TIMEOUT_SECS);
    let sandbox = timeout + SANDBOX_OVERHEAD_SECS;
    let seconds = match tool_name {
        // GitHub metadata, manifest batches, OSV and the injection check precede execution.
        "airgap_verify_pr" => sandbox + 300,
        "airgap_verify_patch" => 2 * sandbox, // provider fallback starts a second sandbox
        "airgap_audit_repo" => sandbox + AUDIT_PHASES * timeout,
        _ => sandbox,
    };
    let ttl_ms = (seconds + TASK_MARGIN_SECS) * 1_000;
    TaskOptions::new()
        .with_ttl_ms(Some(ttl_ms))
        .with_poll_interval_ms(DEFAULT_POLL_INTERVAL_MS)
        .with_status_message(initial_status_message(tool_name))
}

struct OwnerEntry {
    manager: TaskManager,
    last_activity: Instant,
}

/// Owner-partitioned registry of SEP-2663 [`TaskManager`] instances.
#[derive(Clone, Default)]
pub struct TaskRegistry {
    owners: Arc<Mutex<HashMap<Option<String>, OwnerEntry>>>,
}

impl TaskRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn spawn<F>(
        &self,
        owner: Option<&str>,
        options: TaskOptions,
        make_future: F,
    ) -> Result<Task, McpError>
    where
        F: FnOnce(TaskContext) -> TaskFuture,
    {
        let manager = self.manager_for_write(owner);
        if manager.running_task_count() >= MAX_CONCURRENT_TASKS_PER_OWNER {
            return Err(McpError::invalid_request(
                format!(
                    "too many concurrent tasks in flight (limit {MAX_CONCURRENT_TASKS_PER_OWNER}); wait for existing tasks to finish or cancel them"
                ),
                None,
            ));
        }
        Ok(manager.spawn(options, make_future))
    }

    pub fn get(&self, owner: Option<&str>, task_id: &str) -> Result<GetTaskResult, McpError> {
        let manager = self
            .manager_for_read(owner)
            .ok_or_else(|| unknown_task(task_id))?;
        manager.get_task(task_id).map(GetTaskResult::new)
    }

    pub fn update(
        &self,
        owner: Option<&str>,
        task_id: &str,
        input_responses: InputResponses,
    ) -> Result<(), McpError> {
        let manager = self
            .manager_for_read(owner)
            .ok_or_else(|| unknown_task(task_id))?;
        manager.update_task(task_id, input_responses)
    }

    pub fn cancel(&self, owner: Option<&str>, task_id: &str) -> Result<(), McpError> {
        let manager = self
            .manager_for_read(owner)
            .ok_or_else(|| unknown_task(task_id))?;
        manager.cancel_task(task_id)
    }

    /// Aborts all running tasks across all owners and drops retained task state.
    pub fn shutdown(&self) {
        let entries: Vec<OwnerEntry> = {
            let mut map = self
                .owners
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            map.drain().map(|(_, entry)| entry).collect()
        };
        for entry in entries {
            entry.manager.shutdown();
        }
    }

    fn manager_for_write(&self, owner: Option<&str>) -> TaskManager {
        let now = Instant::now();
        let key = owner.map(str::to_owned);
        let mut map = self
            .owners
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if map.len() >= OWNER_PRUNE_THRESHOLD {
            map.retain(|existing, entry| {
                existing == &key
                    || entry.manager.running_task_count() > 0
                    || now.saturating_duration_since(entry.last_activity) < IDLE_OWNER_PRUNE_AFTER
            });
        }
        let entry = map.entry(key).or_insert_with(|| OwnerEntry {
            manager: TaskManager::new(),
            last_activity: now,
        });
        entry.last_activity = now;
        entry.manager.clone()
    }

    fn manager_for_read(&self, owner: Option<&str>) -> Option<TaskManager> {
        let key = owner.map(str::to_owned);
        let mut map = self
            .owners
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let entry = map.get_mut(&key)?;
        entry.last_activity = Instant::now();
        Some(entry.manager.clone())
    }
}

fn unknown_task(task_id: &str) -> McpError {
    McpError::invalid_params(format!("unknown task: {task_id}"), None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::{
        model::{CallToolResult, ContentBlock, TaskStatus},
        task_manager::TaskExit,
    };
    use serde_json::json;

    #[test]
    fn task_eligibility_covers_only_long_running_tools() {
        for eligible in [
            "airgap_sandbox_run",
            "airgap_verify_pr",
            "airgap_verify_patch",
            "airgap_audit_repo",
        ] {
            assert!(is_task_eligible(eligible), "{eligible}");
        }
        for fast in [
            "airgap_config_check",
            "airgap_configure",
            "airgap_redact_secrets",
            "airgap_audit_supply",
            "airgap_audit_diff",
            "airgap_scan_injection",
            "airgap_sandbox_read",
            "airgap_sandbox_close",
        ] {
            assert!(!is_task_eligible(fast), "{fast}");
        }
    }

    #[test]
    fn task_options_scale_ttl_with_timeout_and_respect_bounds() {
        let default_opts = task_options("airgap_sandbox_run", None, 120);
        assert!(default_opts.ttl_ms.unwrap() > (120 + 600 + 30) * 1000);
        assert_eq!(
            default_opts.poll_interval_ms,
            Some(DEFAULT_POLL_INTERVAL_MS)
        );
        assert_eq!(
            default_opts.status_message.as_deref(),
            Some("Starting sandbox execution")
        );

        let args: JsonObject = serde_json::from_value(json!({"timeout_secs": 600})).unwrap();
        let long_opts = task_options("airgap_verify_pr", Some(&args), 120);
        assert!(long_opts.ttl_ms.unwrap() > (600 + 600 + 30 + 120) * 1000);

        let huge_args: JsonObject = serde_json::from_value(json!({"timeout_secs": 99999})).unwrap();
        let clamped_opts = task_options("airgap_verify_pr", Some(&huge_args), 120);
        assert_eq!(
            clamped_opts.ttl_ms,
            task_options("airgap_verify_pr", None, 1800).ttl_ms
        );
    }

    #[test]
    fn task_deadlines_cover_serial_phases_and_result_retention() {
        for (name, elapsed) in [
            ("airgap_verify_pr", 300 + 600 + 30 + 120 + 20),
            ("airgap_verify_patch", 2 * (120 + 600 + 30)),
            ("airgap_audit_repo", 7 * 120 + 600 + 30),
        ] {
            let ttl = task_options(name, None, 120).ttl_ms.unwrap();
            assert!(ttl > elapsed * 1000, "{name} expired at {ttl}ms");
            let max_ttl = task_options(name, None, 1800).ttl_ms.unwrap();
            assert!(IDLE_OWNER_PRUNE_AFTER.as_millis() >= u128::from(2 * max_ttl));
        }
        let short = serde_json::from_value(json!({"timeout_secs": 10})).unwrap();
        let explicit = task_options("airgap_verify_pr", Some(&short), 120);
        assert!(explicit.ttl_ms < task_options("airgap_verify_pr", None, 120).ttl_ms);
    }

    #[tokio::test]
    async fn registry_isolates_tasks_across_tenants() {
        let registry = TaskRegistry::new();
        let task = registry
            .spawn(Some("tenant-a"), TaskOptions::default(), |_ctx| {
                Box::pin(async {
                    Ok(CallToolResult::success(vec![ContentBlock::text(
                        "secret-a",
                    )]))
                })
            })
            .unwrap();

        // Owner A can observe its task.
        let got = registry.get(Some("tenant-a"), &task.task_id).unwrap();
        assert_eq!(got.task.task.task_id, task.task_id);

        // Owner B and local stdio cannot observe or cancel Owner A's task.
        for foreign in [Some("tenant-b"), None] {
            let err = registry.get(foreign, &task.task_id).unwrap_err();
            assert!(err.message.contains("unknown task"), "{err:?}");
            let cancel_err = registry.cancel(foreign, &task.task_id).unwrap_err();
            assert!(
                cancel_err.message.contains("unknown task"),
                "{cancel_err:?}"
            );
        }

        registry.shutdown();
    }

    #[tokio::test]
    async fn registry_enforces_concurrent_task_cap_and_shutdown() {
        let registry = TaskRegistry::new();
        let mut ids = Vec::new();
        for _ in 0..MAX_CONCURRENT_TASKS_PER_OWNER {
            let task = registry
                .spawn(Some("tenant-cap"), TaskOptions::default(), |ctx| {
                    Box::pin(async move {
                        ctx.cancelled().await;
                        Err(TaskExit::Cancelled)
                    })
                })
                .unwrap();
            ids.push(task.task_id);
        }

        let err = registry
            .spawn(Some("tenant-cap"), TaskOptions::default(), |_ctx| {
                Box::pin(async { Ok(CallToolResult::success(vec![])) })
            })
            .unwrap_err();
        assert!(err.message.contains("too many concurrent tasks"), "{err:?}");

        // Another tenant is unaffected.
        let other = registry
            .spawn(Some("tenant-other"), TaskOptions::default(), |_ctx| {
                Box::pin(async { Ok(CallToolResult::success(vec![])) })
            })
            .unwrap();
        assert_eq!(other.status, TaskStatus::Working);

        registry.shutdown();
        assert!(registry.get(Some("tenant-cap"), &ids[0]).is_err());
    }
}
