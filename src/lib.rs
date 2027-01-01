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
mod json_edit;
pub mod local;
pub mod neon;
pub mod network;
pub mod policy;
pub mod provider;
pub mod receipt;
pub mod replay;
pub mod report;
pub mod scan;
pub mod scrub;
pub mod secret_files;
pub mod selftest;
pub mod serve;
pub mod setup;
mod shell;
pub mod tenant;
pub mod tools;
pub mod uninstall;

/// One-column brand mark: a plate on a plate, after the stacked layers in `favicon.svg`.
pub const MARK: &str = "◈";

/// Brand accent orange `#ff5714` from `website/src/site.css`, as a 24-bit ANSI foreground.
pub const ACCENT: &str = "\x1b[38;2;255;87;20m";
/// Brand warm off-white `#f3f2ee`.
pub const PAPER: &str = "\x1b[38;2;243;242;238m";
pub const RESET: &str = "\x1b[0m";

pub const LOGO: [&str; 7] = [
    "    ▄▄███▄▄",
    "▄▄███████████▄▄",
    "  ▀▀███████▀▀",
    "      ▀▀▀",
    "█▄▄         ▄▄█",
    "▀▀███▄▄ ▄▄███▀▀",
    "    ▀▀███▀▀",
];

pub const LOGO_COLORS: [u32; LOGO.len()] = [
    0xff702e, 0xff611d, 0xff5714, 0xff5714, 0xf54b0b, 0xeb4609, 0xe34208,
];

pub fn terminal_styles() -> bool {
    std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
        && std::env::var_os("TERM").is_none_or(|value| value != "dumb")
}

/// Header for human-readable commands only. Keep escape sequences out of pipes.
pub fn banner(subtitle: &str) -> String {
    use tools::card::{clean_line, wrap};

    let version = env!("CARGO_PKG_VERSION");
    let subtitle = clean_line(subtitle);
    let Some(width) = report::width() else {
        return format!("airgap v{version} · {subtitle}\n");
    };
    if width < 42 {
        let subtitle = report::paragraph(&subtitle, Some(width));
        return format!("  airgap v{version}\n  {subtitle}\n");
    }

    let mut lines = wrap(&subtitle, width - 18).into_iter();
    let mut header = String::from("\n");
    for (i, (row, color)) in LOGO.iter().zip(LOGO_COLORS).enumerate() {
        let [_, r, g, b] = color.to_be_bytes();
        header.push_str(&format!("  \x1b[38;2;{r};{g};{b}m{row:<15}{RESET}"));
        if i == 2 {
            header.push_str(&format!("   \x1b[1mairgap{RESET}  v{version}"));
        } else if i >= 4 {
            if let Some(line) = lines.next() {
                header.push_str(&format!("   {line}"));
            }
        }
        header.push('\n');
    }
    for line in lines {
        header.push_str(&format!("{:20}{line}\n", ""));
    }
    header
}

pub const MAX_TEXT_BYTES: usize = 2 * 1024 * 1024;

pub fn check_text(text: &str) -> anyhow::Result<()> {
    anyhow::ensure!(text.len() <= MAX_TEXT_BYTES, "text exceeds 2 MiB limit");
    Ok(())
}
