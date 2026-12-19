use airgap::{config::Config, doctor, exec, hook, setup, tools::Airgap};
use rmcp::{transport::io::stdio_pipes, ServiceExt};

const HELP: &str = "Usage: airgap <command>

Start here, no API key needed:
  selftest   Show the local detectors firing on bundled malicious samples
  scan       Check a repo's agent rules, manifests and secrets
  setup --local  Register airgap with local Docker sandboxes

Commands:
  setup      Register airgap with Claude Code, Cursor, VS Code and Droid
  doctor     Check version, backend, keys, honeytokens and clients
  exec       Run a command or a warm session in a fresh sandbox
  replay     Decode a sandbox replay token and rerun it in a fresh VM
  verify-pr  Verify a GitHub pull request and comment the result card
  honeypot   Show or rotate the honeytoken tripwire
  scrub-transcripts  Redact secrets in Claude Code and Droid session transcripts
  verify-receipt  Check a receipt file's digest and ed25519 signature
  audit-log  Verify or export the local audit log (jsonl or SARIF)
  usage      Show this month's runs and estimated sandbox cost
  serve      Serve MCP over Streamable HTTP for remote hosting
  --mcp      Serve MCP over stdio (the default with no command)

Run airgap <command> --help for options.";

fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("init" | "setup") => return setup::run(&args[1..]),
        Some("hook") => return hook::run(&args[1..]),
        Some("honeypot") => return airgap::honeypot::run(&args[1..]),
        Some("scrub-transcripts") => return airgap::scrub::run(&args[1..]),
        Some("verify-receipt") => return airgap::receipt::run(&args[1..]),
        Some("audit-log") => return airgap::audit_log::run(&args[1..]),
        Some("usage") => return airgap::audit_log::usage(&args[1..]),
        Some("exec") => std::process::exit(exec::run(&args[1..])?),
        Some("replay") => std::process::exit(airgap::replay::run(&args[1..])?),
        Some("scan") => std::process::exit(airgap::scan::run(&args[1..])?),
        Some("selftest") => std::process::exit(airgap::selftest::run(&args[1..])?),
        Some("verify-pr") => {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            std::process::exit(runtime.block_on(airgap::action::run(&args[1..]))?);
        }
        Some("serve") => {
            if matches!(
                args.get(1).map(String::as_str),
                Some("--help" | "-h" | "help")
            ) && args.len() == 2
            {
                airgap::serve::print_help();
                return Ok(());
            }
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            return runtime.block_on(airgap::serve::run(&args[1..], shutdown_signal()));
        }
        Some("doctor")
            if matches!(args.get(1).map(String::as_str), Some("--help" | "-h"))
                && args.len() == 2 =>
        {
            print!("{}", doctor::HELP);
            return Ok(());
        }
        Some("doctor")
            if args[1..]
                .iter()
                .all(|arg| matches!(arg.as_str(), "--verbose" | "-v" | "--offline")) =>
        {
            let has = |flag: &[&str]| args[1..].iter().any(|arg| flag.contains(&arg.as_str()));
            return doctor::run(has(&["--verbose", "-v"]), has(&["--offline"]));
        }
        Some("--help" | "-h" | "help") if args.len() == 1 => {
            let banner = airgap::banner("security boundary for AI coding agents");
            println!("{banner}\n{HELP}");
            return Ok(());
        }
        Some("--version" | "-v" | "-V") if args.len() == 1 => {
            println!("airgap {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        None => {}
        Some("--mcp") if args.len() == 1 => {}
        _ => anyhow::bail!("unknown command or arguments; run airgap --help"),
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let result = runtime.block_on(run());
    // Blocking stdin reads on Windows cannot be cancelled by Tokio.
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
    result
}

async fn run() -> anyhow::Result<()> {
    // stdout belongs exclusively to MCP JSON-RPC.
    let server = Airgap::new(Config::discover()?)?;
    let service = server.clone().serve(stdio_pipes()).await?;
    let result = tokio::select! {
        result = service.waiting() => result.map(|_| ()),
        _ = shutdown_signal() => Ok(()),
    };
    server.shutdown().await;
    result?;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut terminate) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = terminate.recv() => {},
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
