use std::{sync::Arc, time::Duration};

use anstream::println;
use anyhow::{bail, ensure, Result};
use reqwest::Client;
use serde_json::Value;

use crate::{
    backend,
    config::{Backend, Config},
    gmi::{
        self,
        agentbox::{AgentBox, Files},
    },
    report::{self, Table, GREEN, RED},
    setup,
};

#[derive(Debug)]
pub struct Report {
    pub maas_ok: bool,
    pub compute_ok: bool,
    pub model_available: bool,
}

/// True when the selected provider accepts the configured credentials.
async fn compute_ok(config: &Config, client: &Client) -> bool {
    if config.backend != Backend::AgentBox {
        return backend::reachable(client, config).await;
    }
    let eligible = async {
        let key = config.agentbox_key.as_deref()?;
        let response = client
            .get(format!("{}/eligibility", config.agentbox_base_url))
            .bearer_auth(key)
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .ok()?;
        gmi::response_json(response, "GMI AgentBox GET /eligibility")
            .await
            .ok()?
            .get("eligible")?
            .as_bool()
    };
    eligible.await == Some(true)
}

fn client() -> Result<Client> {
    Ok(Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent(concat!("airgap/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(3))
        .build()?)
}

/// Checks the selected provider alone, for setup to run before it saves a key.
pub fn provider_connects(config: &Config) -> Result<bool> {
    let client = client()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    Ok(runtime.block_on(with_spinner(
        "Checking the connection",
        compute_ok(config, &client),
    )))
}

pub async fn check(config: &Config, client: &Client) -> Report {
    let models = async {
        let key = config.maas_key.as_deref()?;
        let response = client
            .get(format!("{}/models", config.maas_base_url))
            .bearer_auth(key)
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .ok()?;
        gmi::response_json(response, "GMI MaaS GET /models")
            .await
            .ok()
    };
    let (models, compute) = tokio::join!(models, compute_ok(config, client));
    let model_available = models
        .as_ref()
        .and_then(|data| data.get("data"))
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items
                .iter()
                .any(|item| item.get("id").and_then(Value::as_str) == Some(&config.model))
        });
    Report {
        maas_ok: models
            .as_ref()
            .and_then(|data| data.get("data"))
            .and_then(Value::as_array)
            .is_some(),
        compute_ok: compute,
        model_available,
    }
}

/// Runs one command through the same launch, upload and execute path as
/// `airgap_sandbox_run`, so a gateway that rejects executions fails here first.
pub async fn execution_probe(config: Arc<Config>) -> Result<()> {
    let agent = AgentBox::new(gmi::http_client()?, config);
    let outcome = agent
        .run(
            r#"sh -c 'python3 -c "print(6 * 7)"' && echo airgap-exec-ok"#.into(),
            Files::from([("airgap-doctor.txt".into(), "probe\n".into())]),
            None,
            60,
        )
        .await;
    agent.shutdown().await;
    let execution = outcome?;
    ensure!(
        execution.exit_code == 0 && execution.stdout.contains("airgap-exec-ok"),
        "probe command exited with code {}",
        execution.exit_code
    );
    if let Some(warning) = execution.cleanup_warning {
        bail!("probe command ran, but {warning}");
    }
    Ok(())
}

struct Check {
    ok: bool,
    label: String,
    detail: String,
    remedy: &'static str,
}

fn check_line(check: &Check) {
    if check.ok {
        println!(
            "  \x1b[32m✓\x1b[0m \x1b[1m{:<24}\x1b[0m \x1b[90m{}\x1b[0m",
            check.label, check.detail
        );
    } else {
        println!(
            "  \x1b[31m✗\x1b[0m \x1b[1;31m{:<24}\x1b[0m \x1b[31m{}\x1b[0m",
            check.label, check.detail
        );
        println!("    \x1b[33m→ {}\x1b[0m", check.remedy);
    }
}

const SPINNER: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

pub const HELP: &str = "Usage: airgap doctor [--verbose|-v] [--offline]

Checks the version, sandbox backend, keys, gateways, honeytokens, hooks and connected clients.
  --verbose, -v  list every check, not only the summary and failures
  --offline      skip the update check and the live AgentBox execution probe
";

const NPM_LATEST: &str = "https://registry.npmjs.org/airgap-mcp/latest";
const GITHUB_LATEST: &str = "https://api.github.com/repos/dhruvil-codes/airgap/releases/latest";

/// Result of the update check.
#[derive(Debug, PartialEq, Eq)]
pub enum Update {
    UpToDate,
    Available(String),
    Skipped,
    Unknown,
}

/// Latest published version: npm first, then the latest GitHub release. Two seconds per source.
pub async fn latest_version(client: &Client, npm_url: &str, github_url: &str) -> Option<String> {
    let fetch = |url: String, field: &'static str| async move {
        let response = client
            .get(url)
            .header("Accept", "application/json")
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        let value: Value = response.json().await.ok()?;
        let version = value.get(field)?.as_str()?.trim().trim_start_matches('v');
        parse_version(version).map(|_| version.to_owned())
    };
    match fetch(npm_url.to_owned(), "version").await {
        Some(version) => Some(version),
        None => fetch(github_url.to_owned(), "tag_name").await,
    }
}

fn parse_version(version: &str) -> Option<(u64, u64, u64)> {
    let core = version.split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|part| part.parse::<u64>().ok());
    let parsed = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(parsed)
}

/// True when `latest` is a strictly higher release than `current`.
pub fn is_newer(latest: &str, current: &str) -> bool {
    matches!((parse_version(latest), parse_version(current)), (Some(l), Some(c)) if l > c)
}

pub async fn update_status(client: &Client, offline: bool) -> Update {
    if offline {
        return Update::Skipped;
    }
    let current = env!("CARGO_PKG_VERSION");
    match latest_version(client, NPM_LATEST, GITHUB_LATEST).await {
        Some(latest) if is_newer(&latest, current) => Update::Available(latest),
        Some(_) => Update::UpToDate,
        None => Update::Unknown,
    }
}

async fn with_spinner<F: std::future::Future>(label: &str, work: F) -> F::Output {
    use std::io::{IsTerminal, Write};

    let mut stderr = std::io::stderr();
    if !stderr.is_terminal() || !crate::terminal_styles() {
        return work.await;
    }
    tokio::pin!(work);
    let mut tick = tokio::time::interval(Duration::from_millis(80));
    let mut frame = 0;
    let output = loop {
        tokio::select! {
            output = &mut work => break output,
            _ = tick.tick() => {
                let _ = write!(
                    stderr,
                    "\r\x1b[2K  {}{}{} {label}...",
                    crate::ACCENT,
                    SPINNER[frame % SPINNER.len()],
                    crate::RESET,
                );
                let _ = stderr.flush();
                frame += 1;
            }
        }
    };
    let _ = write!(stderr, "\r\x1b[2K");
    let _ = stderr.flush();
    output
}

fn client_names(paths: &[(&'static str, std::path::PathBuf)]) -> Vec<&'static str> {
    let mut names = Vec::new();
    for (label, _) in paths {
        let name = label.split(" (").next().unwrap_or(label);
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

const OK: &str = "\x1b[32m✓\x1b[0m";
const BAD: &str = "\x1b[31m✗\x1b[0m";
const DIM: &str = "\x1b[90m";
const RESET: &str = crate::RESET;

pub fn run(verbose: bool, offline: bool) -> Result<()> {
    println!("{}", crate::banner("doctor"));
    let (config, saved_in) = setup::discover_for_cli()?;
    let client = client()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let probe_execution =
        !offline && config.backend == Backend::AgentBox && config.agentbox_key.is_some();
    let probe_config = Arc::new(config.clone());
    let (report, update, execution) =
        runtime.block_on(with_spinner("Checking gateways, keys and updates", async {
            tokio::join!(
                check(&config, &client),
                update_status(&client, offline),
                async {
                    if probe_execution {
                        Some(execution_probe(probe_config).await)
                    } else {
                        None
                    }
                }
            )
        }));
    let home = setup::home_dir();
    let workspace = std::env::current_dir()?;
    let paths = setup::configured_paths(&workspace, home.as_deref());
    let model = config.model.rsplit('/').next().unwrap_or(&config.model);

    let (compute_label, compute_detail, compute_remedy) = backend::doctor_labels(&config);
    let key = |label: &str, present: bool, required: bool, remedy: &'static str| Check {
        ok: present || !required,
        label: format!("{label} key"),
        detail: match (present, required) {
            (true, _) => "present",
            (false, true) => "missing",
            (false, false) => "not set (optional)",
        }
        .into(),
        remedy,
    };
    let maas = config.maas_key.is_some();
    let mut checks = vec![
        key(
            "AgentBox",
            config.agentbox_key.is_some(),
            config.backend == Backend::AgentBox,
            "run airgap setup --provider agentbox",
        ),
        key(
            "MaaS",
            config.maas_key.is_some(),
            false,
            "set GMI_MAAS_API_KEY, then run airgap setup --yes",
        ),
        key(
            "E2B",
            config.e2b_key.is_some(),
            config.backend == Backend::E2b,
            "run airgap setup --provider e2b",
        ),
        key(
            "Daytona",
            config.daytona_key.is_some(),
            config.backend == Backend::Daytona,
            "run airgap setup --provider daytona",
        ),
        key(
            "Runloop",
            config.runloop_key.is_some(),
            config.backend == Backend::Runloop,
            "run airgap setup --provider runloop",
        ),
        key(
            "Blaxel",
            config.blaxel_key.is_some(),
            config.backend == Backend::Blaxel,
            "run airgap setup --provider blaxel",
        ),
        key(
            "Vercel",
            config.vercel_token.is_some(),
            config.backend == Backend::Vercel,
            "run airgap setup --provider vercel",
        ),
        key(
            "InstaBox",
            config.instabox_key.is_some(),
            config.backend == Backend::InstaBox,
            "run airgap setup --provider instabox",
        ),
        key(
            "GitHub",
            config.github_token.is_some(),
            false,
            "set GITHUB_TOKEN or GH_TOKEN to raise GitHub API rate limits",
        ),
        Check {
            ok: report.maas_ok || !maas,
            label: "MaaS gateway".into(),
            detail: if !maas {
                "not used without a MaaS key (optional)"
            } else if report.maas_ok {
                "connected; credential accepted"
            } else {
                "unreachable, rejected, or invalid response"
            }
            .into(),
            remedy: "check GMI_MAAS_API_KEY and network access to the MaaS gateway",
        },
        Check {
            ok: report.compute_ok,
            label: compute_label.into(),
            detail: if report.compute_ok {
                compute_detail.as_str()
            } else if config.backend == Backend::Unset {
                "none selected"
            } else {
                "compute access not confirmed"
            }
            .into(),
            remedy: compute_remedy,
        },
        Check {
            ok: report.model_available || !maas,
            label: "Configured model".into(),
            detail: if !maas {
                "not used without a MaaS key (optional)".into()
            } else if report.model_available {
                format!("{} available", config.model)
            } else {
                format!("{} not confirmed in model catalog", config.model)
            },
            remedy: "set GMI_MODEL to a model in your catalog, or use airgap_configure",
        },
    ];
    if let Some(execution) = &execution {
        checks.push(Check {
            ok: execution.is_ok(),
            label: "AgentBox execution".into(),
            detail: match execution {
                Ok(()) => "ran a command in a fresh microVM".into(),
                Err(error) => format!("{error:#}"),
            },
            remedy: "if the error names Cloudflare, send GMI support the cf-ray; otherwise check AgentBox credit and quota",
        });
    }
    checks.extend(paths.iter().map(|(label, path)| Check {
        ok: true,
        label: (*label).into(),
        detail: path.display().to_string(),
        remedy: "",
    }));
    if paths.is_empty() {
        checks.push(Check {
            ok: false,
            label: "Editor config".into(),
            detail: "no airgap registration found".into(),
            remedy: "run airgap setup",
        });
    }
    let failed = checks.iter().filter(|check| !check.ok).count();

    let width = report::width();
    let mut summary = width.map(|w| Table::new(w, ["Group", "Setting", "Details"], [10, 12]));
    let mut row = |group: &str, label: &str, value: &str| {
        if let Some(table) = &mut summary {
            table.row([group, label, value], "");
        } else {
            println!("  \x1b[1m{label:<12}\x1b[0m {value}");
        }
    };
    let version = format!("v{}", env!("CARGO_PKG_VERSION"));
    row(
        "Runtime",
        "Version",
        &match &update {
            Update::UpToDate => format!("{version} · {OK} Up to date"),
            Update::Available(latest) => format!(
                "{version} · \x1b[33mUpdate available: v{latest} — run npx -y airgap-mcp@latest{RESET}"
            ),
            Update::Skipped => format!("{version} {DIM}· update check skipped (--offline){RESET}"),
            Update::Unknown => format!("{version} {DIM}· update check unavailable{RESET}"),
        },
    );
    let supported: Vec<_> = Backend::ALL.iter().map(|b| b.name()).collect();
    row(
        "",
        "Backend",
        &if config.backend == Backend::Unset {
            format!(
                "{BAD} none selected {DIM}· supported: {}{RESET}",
                supported.join(", ")
            )
        } else {
            format!(
                "{} {DIM}({}) · supported: {}{RESET}",
                config.backend.name(),
                saved_in.map_or("active".into(), |editor| format!(
                    "saved in {editor} settings"
                )),
                supported.join(", ")
            )
        },
    );
    let keys: Vec<String> = checks
        .iter()
        .filter(|check| {
            check.label.ends_with(" key")
                && (check.detail == "present"
                    || !check.ok
                    || matches!(check.label.as_str(), "MaaS key" | "GitHub key"))
        })
        .map(|check| {
            let name = check.label.trim_end_matches(" key");
            match (check.ok, check.detail.as_str()) {
                (_, "present") => format!("{OK} {name}"),
                (true, _) => format!("{DIM}– {name} (optional){RESET}"),
                (false, _) => format!("{BAD} {name} missing"),
            }
        })
        .collect();
    row("Access", "Keys", &keys.join("  "));
    let gateways_ok = report.compute_ok
        && (!maas || (report.maas_ok && report.model_available))
        && execution.as_ref().is_none_or(Result::is_ok);
    row(
        "",
        "Gateways",
        &if gateways_ok && maas {
            format!("{OK} {compute_label} & MaaS model access confirmed {DIM}({model}){RESET}")
        } else if gateways_ok {
            format!("{OK} {compute_label} confirmed")
        } else {
            format!("{BAD} not confirmed (see below)")
        },
    );
    let tokens = crate::honeypot::Honeytokens::load().len();
    let honeypot = crate::honeypot::state_label(tokens);
    row(
        "Protection",
        "Honeytokens",
        &if tokens == 0 {
            format!("\x1b[33m{honeypot}{RESET}")
        } else {
            format!("{OK} {honeypot}")
        },
    );
    let hooks = setup::installed_hooks(home.as_deref());
    row(
        "",
        "Hooks",
        &if hooks.is_empty() {
            format!("\x1b[33mnone -> run airgap setup{RESET}")
        } else {
            format!("{OK} {}", hooks.join(", "))
        },
    );
    row(
        "Editors",
        "Clients",
        &if paths.is_empty() {
            format!("{BAD} none -> run airgap setup")
        } else {
            format!(
                "{OK} {} {DIM}({}){RESET}",
                paths.len(),
                client_names(&paths).join(", ")
            )
        },
    );
    if let Some(table) = summary {
        anstream::print!("{}", table.finish());
    }
    println!();
    if verbose || failed > 0 {
        let mut details =
            width.map(|w| Table::new(w, ["Check", "Result", "Details and next steps"], [16, 6]));
        for check in checks.iter().filter(|check| verbose || !check.ok) {
            if let Some(table) = &mut details {
                if check.ok {
                    table.row([&check.label, "OK", &check.detail], GREEN);
                } else {
                    let message = format!("{}\n→ {}", check.detail, check.remedy);
                    table.row([&check.label, "FAIL", &message], RED);
                }
            } else {
                check_line(check);
            }
        }
        if let Some(table) = details {
            anstream::print!("{}", table.finish());
        }
        println!();
    }
    println!("  {}\n", report::paragraph(setup::STAR_LINE, width));
    let hint = if verbose {
        ""
    } else if width.is_some_and(|w| w < 64) {
        "\n  Run airgap doctor --verbose\n  for all checks"
    } else {
        "; run airgap doctor --verbose for all checks"
    };
    ensure!(
        failed == 0,
        "{failed} check{} failed{hint}",
        if failed == 1 { "" } else { "s" },
    );
    Ok(())
}
