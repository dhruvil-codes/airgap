pub mod action;
pub mod audit_log;
pub mod backend;
pub mod config;
pub mod cost;
pub mod doctor;
pub mod exec;
pub mod gmi;
pub mod honeypot;
pub mod hook;
pub mod local;
pub mod network;
pub mod policy;
pub mod receipt;
pub mod replay;
pub mod scan;
pub mod scrub;
pub mod secret_files;
pub mod selftest;
pub mod serve;
pub mod setup;
pub mod tenant;
pub mod tools;

/// One-column brand mark: a plate on a plate, after the stacked layers in `favicon.svg`.
pub const MARK: &str = "◈";

/// Brand accent orange `#ff5714` from `website/src/site.css`, as a 24-bit ANSI foreground.
pub const ACCENT: &str = "\x1b[38;2;255;87;20m";
/// Brand warm off-white `#f3f2ee`.
pub const PAPER: &str = "\x1b[38;2;243;242;238m";
pub const RESET: &str = "\x1b[0m";

/// Terminal-only header for help, setup and doctor; never sent over MCP.
pub fn banner(subtitle: &str) -> String {
    // Two stacked chevrons beside the wordmark: the two layers of the favicon.
    let row0 = format!("{PAPER}▄▀▀▄{RESET}  {ACCENT}▄▀█ █ █▀█ █▀▀ ▄▀█ █▀█{RESET}");
    let row1 = format!("{ACCENT}▄▀▀▄{RESET}  {ACCENT}█▀█ █ █▀▄ █▄█ █▀█ █▀▀{RESET}");

    let desc = match subtitle {
        "doctor" => "doctor",
        "setup" => "setup · client configuration",
        other => other,
    };

    format!(
        "\n  {row0}\n  {row1}\n  {PAPER}\x1b[1mairgap{RESET} \x1b[90mv{} · {desc}{RESET}\n",
        env!("CARGO_PKG_VERSION"),
    )
}

pub const MAX_TEXT_BYTES: usize = 2 * 1024 * 1024;

pub fn check_text(text: &str) -> anyhow::Result<()> {
    anyhow::ensure!(text.len() <= MAX_TEXT_BYTES, "text exceeds 2 MiB limit");
    Ok(())
}
