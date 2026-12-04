//! Sandbox providers other than GMI AgentBox. `AgentBox` keeps the job orchestration
//! (slots, kept sandboxes, cancellation, cleanup) and calls these for the provider steps.

pub mod docker;
pub mod e2b;

/// Per-stream output kept from a command; the rest is drained and dropped.
pub const MAX_STREAM_BYTES: usize = 1024 * 1024;

/// A provider sandbox. Do not derive Debug: `token` is a credential.
#[derive(Clone)]
pub struct SandboxHandle {
    pub id: String,
    pub token: Option<String>,
}

/// A finished command before redaction and pass/fail evaluation.
#[derive(Default)]
pub struct RawOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

pub(crate) fn push_capped(buffer: &mut Vec<u8>, truncated: &mut bool, data: &[u8]) {
    let room = MAX_STREAM_BYTES.saturating_sub(buffer.len());
    if data.len() > room {
        *truncated = true;
    }
    buffer.extend_from_slice(&data[..data.len().min(room)]);
}
