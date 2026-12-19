#[cfg(feature = "tui")]
mod menu;

const ABOUT: &str = "Isolated sandboxes for AI coding agents";
const QUICK: &[(&str, &str)] = &[
    ("selftest", "Try the detectors on bundled samples"),
    ("scan .", "Scan agent rules, dependencies and secrets"),
    ("setup --local", "Use Docker sandboxes with your editors"),
    ("setup", "Configure editors and agent hooks"),
    ("doctor", "Check credentials, clients and connectivity"),
    ("usage", "Show this month's runs and estimated cost"),
    ("--help", "See all commands"),
];

pub fn choose() -> anyhow::Result<Option<&'static str>> {
    #[cfg(feature = "tui")]
    if airgap::terminal_styles() {
        return menu::run();
    }
    Ok(Some("--help"))
}

pub fn help() {
    println!("{}", airgap::banner(ABOUT));
    println!("Usage: airgap <command>");
    let section = |heading: &str, commands: &[(&str, &str)]| {
        anstream::println!("\n  \x1b[1m{heading}\x1b[0m");
        for (name, description) in commands {
            anstream::println!(
                "  {}{name:<19}{} {description}",
                airgap::ACCENT,
                airgap::RESET
            );
        }
    };
    section("Start here · no API key needed", &QUICK[..3]);
    section("Setup and diagnostics", &QUICK[3..6]);
    section(
        "Sandboxes",
        &[
            ("exec", "Run a command or start a warm session"),
            ("replay", "Rerun a replay token in a fresh VM"),
            ("verify-pr", "Verify a GitHub pull request and post results"),
        ],
    );
    section(
        "Security",
        &[
            ("honeypot", "Show or rotate honeytokens"),
            ("scrub-transcripts", "Redact secrets in agent sessions"),
            ("verify-receipt", "Check a receipt's digest and signature"),
            ("audit-log", "Verify or export the local audit log"),
        ],
    );
    section(
        "Server and options",
        &[
            ("serve", "Serve MCP over Streamable HTTP"),
            ("--mcp", "Serve MCP over stdio (default with a pipe)"),
            ("--version", "Print the installed version"),
            #[cfg(feature = "tui")]
            ("--licenses", "Show OpenTUI and bundled library notices"),
        ],
    );
    println!("\n  Run airgap <command> --help for options.");
}
