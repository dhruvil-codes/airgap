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

pub const LOGO: [&str; 6] = [
    "    ▄▄██▄▄",
    "▄████████████▄",
    "  ▀▀██████▀▀",
    "▄▄    ▀▀    ▄▄",
    " ▀▀██▄  ▄██▀▀",
    "     ▀██▀",
];

pub fn terminal_styles() -> bool {
    std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
        && std::env::var_os("TERM").is_none_or(|value| value != "dumb")
}

/// Header for human-readable commands only. Keep escape sequences out of pipes.
pub fn banner(subtitle: &str) -> String {
    use std::io::IsTerminal;

    let version = env!("CARGO_PKG_VERSION");
    if !std::io::stdout().is_terminal() || !terminal_styles() {
        return format!("airgap v{version} · {subtitle}\n");
    }

    let mut header = String::from("\n");
    for (i, row) in LOGO.iter().enumerate() {
        let color = if i < 3 {
            ACCENT
        } else {
            "\x1b[38;2;215;68;16m"
        };
        header.push_str(&format!("  {color}{row:<14}{RESET}"));
        match i {
            1 => header.push_str(&format!("   \x1b[1mairgap{RESET}  v{version}")),
            3 => header.push_str(&format!("   {subtitle}")),
            _ => {}
        }
        header.push('\n');
    }
    header
}

pub const MAX_TEXT_BYTES: usize = 2 * 1024 * 1024;

pub fn check_text(text: &str) -> anyhow::Result<()> {
    anyhow::ensure!(text.len() <= MAX_TEXT_BYTES, "text exceeds 2 MiB limit");
    Ok(())
}
