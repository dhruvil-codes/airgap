#[cfg(feature = "tui")]
mod menu;

const ABOUT: &str = "Isolated sandboxes for AI coding agents";
const QUICK: &[(&str, &str)] = &[
    ("selftest", "Try the detectors on bundled samples"),
    ("scan .", "Scan agent rules, dependencies and secrets"),
    ("setup --local", "Use Docker sandboxes with your editors"),
    ("setup", "Choose a provider and connect your editors"),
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
    let width = airgap::report::width();
    let indent = if width.is_some() { "  " } else { "" };
    println!("{indent}Usage: airgap <command>");
    let mut table =
        width.map(|w| airgap::report::Table::new(w, ["Group", "Command", "Description"], [12, 17]));
    let mut section = |heading: &str, short: &str, commands: &[(&str, &str)]| {
        if let Some(table) = &mut table {
            for (i, (name, description)) in commands.iter().enumerate() {
                table.row(
                    [if i == 0 { short } else { "" }, name, description],
                    airgap::ACCENT,
                );
            }
            return;
        }
        anstream::println!("\n  \x1b[1m{heading}\x1b[0m");
        for (name, description) in commands {
            anstream::println!(
                "  {}{name:<19}{} {description}",
                airgap::ACCENT,
                airgap::RESET
            );
        }
    };
    section("Start here · no API key needed", "No key", &QUICK[..3]);
    section(
        "Setup and diagnostics",
        "Setup",
        &[
            QUICK[3],
            QUICK[4],
            QUICK[5],
            ("uninstall", "Remove airgap from this computer"),
        ],
    );
    section(
        "Sandboxes",
        "Sandboxes",
        &[
            ("run", "Run a command on the current folder"),
            ("exec", "Run a command on only the files you name"),
            ("replay", "Rerun a replay token in a fresh VM"),
            ("verify-pr", "Verify a GitHub pull request and post results"),
        ],
    );
    section(
        "Security",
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
        "Server / CLI",
        &[
            ("serve", "Serve MCP over Streamable HTTP"),
            ("--mcp", "Serve MCP over stdio (default with a pipe)"),
            ("--version", "Print the installed version"),
            #[cfg(feature = "tui")]
            ("--licenses", "Show OpenTUI and bundled library notices"),
        ],
    );
    if let Some(table) = table {
        anstream::print!("\n{}", table.finish());
    }
    let hint = airgap::report::paragraph("Run airgap <command> --help for options.", width);
    println!("\n  {hint}");
}
