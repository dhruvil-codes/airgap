use airgap::{config::Config, doctor, exec, hook, setup, tools::Airgap};
use rmcp::{transport::io::stdio_pipes, ServiceExt};

fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("init" | "setup") => return setup::run(&args[1..]),
        Some("hook") => return hook::run(&args[1..]),
        Some("honeypot") => return airgap::honeypot::run(&args[1..]),
        Some("exec") => std::process::exit(exec::run(&args[1..])?),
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
            if args[1..]
                .iter()
                .all(|arg| arg == "--verbose" || arg == "-v") =>
        {
            return doctor::run(
                args[1..]
                    .iter()
                    .any(|arg| arg == "--verbose" || arg == "-v"),
            );
        }
        Some("--help" | "-h" | "help") if args.len() == 1 => {
            let banner = airgap::banner("security boundary for AI coding agents");
            println!("{banner}\nUsage: airgap [--mcp]\n       airgap serve [options]\n       airgap init|setup [options]\n       airgap doctor [--verbose|-v]\n       airgap exec [options] -- COMMAND\n       airgap hook claude [--only-with-key]\n       airgap honeypot status|rotate|add|init\n       airgap --version\n\nNo arguments or --mcp: serve MCP JSON-RPC over stdio.\nserve: run native Streamable HTTP / SSE MCP server for remote/cloud hosting.\ninit/setup: configure editors and agent routing rules.\ndoctor: check credentials, gateways, model access and editor registration.\nexec: run one command in a fresh microVM from the terminal.\nhook: Claude Code hook that blocks host installs, builds, tests and canary reads, and redacts honeytokens.\nhoneypot: manage the honeytokens that stop any upload or sandbox output carrying them.\n\nRun airgap setup --help, airgap serve --help or airgap exec --help for options.");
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
