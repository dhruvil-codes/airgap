use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use rmcp::{
    model::{ProgressNotificationParam, ProgressToken, RequestMetaObject},
    service::RequestContext,
    task_manager::TaskContext,
    Peer, RoleServer,
};
use tokio::{sync::mpsc, task::JoinHandle};

/// Default interval for long-running command progress heartbeats.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);

/// One progress event captured by [`ProgressReporter::channel`] in tests.
#[derive(Debug, Clone, PartialEq)]
pub struct ProgressUpdate {
    pub progress: f64,
    pub message: String,
}

/// Request extension installed when a tool runs inside a SEP-2663 task so stage updates
/// and elapsed heartbeats stream into `task.statusMessage` for `tasks/get` pollers.
#[derive(Clone)]
pub struct TaskStatusSink(TaskContext);

impl TaskStatusSink {
    pub fn new(context: TaskContext) -> Self {
        Self(context)
    }

    pub fn set_status_message(&self, message: impl Into<String>) {
        self.0.set_status_message(message);
    }
}

#[derive(Clone)]
enum Sink {
    Peer {
        peer: Peer<RoleServer>,
        token: ProgressToken,
    },
    Task(TaskStatusSink),
    Channel(mpsc::UnboundedSender<ProgressUpdate>),
}

#[derive(Clone)]
struct Inner {
    sink: Sink,
    step: Arc<AtomicU64>,
}

/// Optional MCP `notifications/progress` or SEP-2663 task status emitter. Clones cheaply
/// and is a no-op when neither a `progressToken` nor a [`TaskStatusSink`] is active.
#[derive(Clone, Default)]
pub struct ProgressReporter {
    inner: Option<Inner>,
}

/// Aborts the background heartbeat task when dropped.
pub struct HeartbeatGuard {
    handle: JoinHandle<()>,
}

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl ProgressReporter {
    pub fn noop() -> Self {
        Self { inner: None }
    }

    pub fn from_request(context: &RequestContext<RoleServer>) -> Self {
        if let Some(sink) = context.extensions.get::<TaskStatusSink>() {
            return Self::from_task_sink(sink.clone());
        }
        Self::from_context(context.peer.clone(), &context.meta)
    }

    pub fn from_task_sink(sink: TaskStatusSink) -> Self {
        Self {
            inner: Some(Inner {
                sink: Sink::Task(sink),
                step: Arc::new(AtomicU64::new(0)),
            }),
        }
    }

    pub fn from_context(peer: Peer<RoleServer>, meta: &RequestMetaObject) -> Self {
        let Some(token) = meta.get_progress_token() else {
            return Self::noop();
        };
        Self {
            inner: Some(Inner {
                sink: Sink::Peer { peer, token },
                step: Arc::new(AtomicU64::new(0)),
            }),
        }
    }

    pub fn channel() -> (Self, mpsc::UnboundedReceiver<ProgressUpdate>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let reporter = Self {
            inner: Some(Inner {
                sink: Sink::Channel(tx),
                step: Arc::new(AtomicU64::new(0)),
            }),
        };
        (reporter, rx)
    }

    pub fn is_active(&self) -> bool {
        self.inner.is_some()
    }

    pub async fn report(&self, message: impl Into<String>) {
        let Some(inner) = &self.inner else {
            return;
        };
        let step = inner.step.fetch_add(1, Ordering::Relaxed) + 1;
        let message = message.into();
        match &inner.sink {
            Sink::Peer { peer, token } => {
                let param = ProgressNotificationParam::new(token.clone(), step as f64)
                    .with_message(message);
                // Progress delivery is best-effort; never fail a sandbox run if the client closed.
                let _ = peer.notify_progress(param).await;
            }
            Sink::Task(sink) => {
                sink.set_status_message(message);
            }
            Sink::Channel(tx) => {
                let _ = tx.send(ProgressUpdate {
                    progress: step as f64,
                    message,
                });
            }
        }
    }

    /// Emits periodic elapsed-time progress updates until the returned guard is dropped.
    pub fn spawn_heartbeat(
        &self,
        label: impl Into<String>,
        interval: Duration,
    ) -> Option<HeartbeatGuard> {
        if !self.is_active() || interval.is_zero() {
            return None;
        }
        let reporter = self.clone();
        let label = label.into();
        let start = Instant::now();
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            // Skip the immediate zero-delay tick because the caller just reported the stage start.
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let elapsed = start.elapsed().as_secs().max(1);
                reporter
                    .report(format!("{label} ({elapsed}s elapsed)"))
                    .await;
            }
        });
        Some(HeartbeatGuard { handle })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reports_strictly_increasing_progress_and_stops_heartbeat_on_drop() {
        let (reporter, mut rx) = ProgressReporter::channel();
        reporter.report("Provisioning sandbox").await;
        reporter.report("Running command").await;

        let guard = reporter
            .spawn_heartbeat("Running command", Duration::from_millis(20))
            .expect("active reporter spawns heartbeat");
        tokio::time::sleep(Duration::from_millis(55)).await;
        drop(guard);
        let count_after_drop = {
            let mut events = Vec::new();
            while let Ok(event) = rx.try_recv() {
                events.push(event);
            }
            events
        };
        assert!(count_after_drop.len() >= 3, "{count_after_drop:?}");
        assert_eq!(count_after_drop[0].message, "Provisioning sandbox");
        assert_eq!(count_after_drop[1].message, "Running command");
        assert!(count_after_drop[2].message.contains("elapsed"));
        for pair in count_after_drop.windows(2) {
            assert!(pair[1].progress > pair[0].progress);
        }

        // Wait briefly after drop to confirm no more ticks arrive.
        tokio::time::sleep(Duration::from_millis(45)).await;
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn noop_reporter_does_not_spawn_heartbeat() {
        let reporter = ProgressReporter::noop();
        assert!(!reporter.is_active());
        reporter.report("ignored").await;
        assert!(reporter
            .spawn_heartbeat("ignored", Duration::from_millis(10))
            .is_none());
    }

    #[tokio::test]
    async fn task_status_sink_updates_task_status_message() {
        let manager = rmcp::task_manager::TaskManager::new();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = manager.spawn(rmcp::task_manager::TaskOptions::default(), move |ctx| {
            Box::pin(async move {
                let reporter = ProgressReporter::from_task_sink(TaskStatusSink::new(ctx));
                reporter.report("Provisioning sandbox").await;
                let _ = rx.await;
                Ok(rmcp::model::CallToolResult::success(vec![]))
            })
        });

        for _ in 0..50 {
            let detailed = manager.get_task(&task.task_id).unwrap();
            if detailed.task.status_message.as_deref() == Some("Provisioning sandbox") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let detailed = manager.get_task(&task.task_id).unwrap();
        assert_eq!(
            detailed.task.status_message.as_deref(),
            Some("Provisioning sandbox")
        );
        let _ = tx.send(());
        manager.shutdown();
    }
}
