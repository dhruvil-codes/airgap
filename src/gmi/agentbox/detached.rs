use std::time::{Duration, Instant};

use anyhow::{bail, Result};

use crate::honeypot::is_tripwire;

use super::{AgentBox, ExecutionResult};

// GMI's Cloudflare gateway answers HTTP 403 to request bodies such as
// `sh -c 'python -m pytest -q'`, including plain-text file uploads, before they reach the
// sandbox. Commands therefore travel inside a gzip archive and the execution body is fixed.

// GMI ends each execution after about 300 seconds and ignores any timeout field, while
// background processes keep running. Longer runs are detached and polled instead.
pub(super) const GMI_EXECUTION_LIMIT_SECS: u64 = 280;
const CONTROL_EXECUTION_SECS: u64 = 60;
const DETACHED_POLL: Duration = Duration::from_secs(5);
// Keeps the end of large logs, where test runners print their summary.
const DETACHED_OUTPUT_BYTES: u64 = 1_000_000;

/// Exit code of the stop helper when the timed-out command may still be running.
const UNSTOPPED_EXIT: i32 = 125;

/// A detached command that airgap could not confirm has stopped. Its sandbox is deleted
/// rather than reused, so a later command never runs beside it.
#[derive(Debug)]
pub struct Unstopped(pub(crate) String);

impl std::fmt::Display for Unstopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unstopped {}

pub(super) fn is_unstopped(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<Unstopped>())
}

/// Wrap, launch, status, collect and stop helpers for a detached `/tmp/<name>.sh` run.
///
/// Output streams pass through `tail -c LIMIT+1`, which holds at most that many bytes, so
/// a verbose command cannot fill the /tmp tmpfs, and a file longer than LIMIT marks the
/// stream as truncated. The command runs in its own session so the stop helper can signal
/// every descendant without killing the tails that keep its last output.
pub(super) fn detached_scripts(name: &str) -> [(String, String); 5] {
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

impl AgentBox {
    /// Runs a long script in the background and polls for its exit-code file, because
    /// GMI ends every execution after about 300 seconds whatever timeout it is sent.
    pub(super) async fn gmi_detached(
        &self,
        id: &str,
        name: &str,
        seconds: u64,
    ) -> Result<ExecutionResult> {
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
}
