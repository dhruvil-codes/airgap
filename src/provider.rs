//! `airgap setup --provider <name>`: what each provider needs, where its key comes from, and
//! the prompts that collect it.

use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::Path,
};

use anstream::println;
use anyhow::{bail, ensure, Context, Result};

use crate::{
    backend,
    config::{is_set, Backend, Config},
};

pub struct Field {
    pub env: &'static str,
    pub label: &'static str,
    pub secret: bool,
}

pub struct Provider {
    pub backend: Backend,
    pub title: &'static str,
    pub about: &'static str,
    pub cloud: bool,
    /// Where to create the credentials; empty when the provider needs none.
    pub key_url: &'static str,
    pub hint: &'static str,
    pub fields: &'static [Field],
}

const fn key(env: &'static str) -> Field {
    Field {
        env,
        label: "API key",
        secret: true,
    }
}

const fn text(env: &'static str, label: &'static str) -> Field {
    Field {
        env,
        label,
        secret: false,
    }
}

pub const PROVIDERS: [Provider; 11] = [
    Provider {
        backend: Backend::Apple,
        title: "Apple container",
        about: "Free, macOS only. One small VM per container.",
        cloud: false,
        key_url: "",
        hint: "",
        fields: &[],
    },
    Provider {
        backend: Backend::Docker,
        title: "Docker",
        about: "Free. Docker must be running.",
        cloud: false,
        key_url: "",
        hint: "",
        fields: &[],
    },
    Provider {
        backend: Backend::Podman,
        title: "Podman",
        about: "Free. Podman must be running.",
        cloud: false,
        key_url: "",
        hint: "",
        fields: &[],
    },
    Provider {
        backend: Backend::Ssh,
        title: "Your own server",
        about: "A Linux server with Docker, over SSH.",
        cloud: false,
        key_url: "",
        hint: "SSH must already log in with a key, without asking for a password.",
        fields: &[text("AIRGAP_SSH_HOST", "Server (user@host)")],
    },
    Provider {
        backend: Backend::Blaxel,
        title: "Blaxel",
        about: "Cloud microVMs.",
        cloud: true,
        key_url: "https://app.blaxel.ai",
        hint: "If the key isn't tied to a workspace, also set BL_WORKSPACE before you run setup.",
        fields: &[key("BL_API_KEY")],
    },
    Provider {
        backend: Backend::Daytona,
        title: "Daytona",
        about: "Cloud sandboxes.",
        cloud: true,
        key_url: "https://app.daytona.io/dashboard/keys",
        hint: "",
        fields: &[key("DAYTONA_API_KEY")],
    },
    Provider {
        backend: Backend::E2b,
        title: "E2B",
        about: "Cloud microVMs.",
        cloud: true,
        key_url: "https://e2b.dev/dashboard?tab=keys",
        hint: "",
        fields: &[key("E2B_API_KEY")],
    },
    Provider {
        backend: Backend::AgentBox,
        title: "GMI AgentBox",
        about: "Cloud microVMs from any container image.",
        cloud: true,
        key_url: "https://console.gmicloud.ai",
        hint: "Create a compute key. A key made only for model calls may not work.",
        fields: &[key("GMI_AGENTBOX_API_KEY")],
    },
    Provider {
        backend: Backend::InstaBox,
        title: "InstaBox",
        about: "Cloud microVMs.",
        cloud: true,
        key_url: "https://instabox.sh",
        hint: "Open API Keys in the dashboard and give the key the machines:write and machines:delete scopes. Signing in to the instabox CLI is not enough.",
        fields: &[key("INSTABOX_API_KEY")],
    },
    Provider {
        backend: Backend::Runloop,
        title: "Runloop",
        about: "Cloud devboxes.",
        cloud: true,
        key_url: "https://platform.runloop.ai",
        hint: "",
        fields: &[key("RUNLOOP_API_KEY")],
    },
    Provider {
        backend: Backend::Vercel,
        title: "Vercel Sandbox",
        about: "Cloud microVMs.",
        cloud: true,
        key_url: "https://vercel.com/account/tokens",
        hint: "The team and project IDs are on their settings pages.",
        fields: &[
            Field {
                env: "VERCEL_TOKEN",
                label: "access token",
                secret: true,
            },
            text("VERCEL_TEAM_ID", "Team ID"),
            text("VERCEL_PROJECT_ID", "Project ID"),
        ],
    },
];

pub fn find(backend: Backend) -> Option<&'static Provider> {
    PROVIDERS
        .iter()
        .find(|provider| provider.backend == backend)
}

fn names() -> String {
    PROVIDERS
        .iter()
        .map(|provider| provider.backend.name())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The provider named on the command line.
pub fn parse(name: &str) -> Result<Backend> {
    match Backend::parse(name) {
        Ok(backend) if backend != Backend::Unset => Ok(backend),
        _ => bail!("--provider must be one of: {}", names()),
    }
}

fn configured(config: &Config, name: &str) -> bool {
    match name {
        "GMI_AGENTBOX_API_KEY" => config.agentbox_key.is_some(),
        "E2B_API_KEY" => config.e2b_key.is_some(),
        "DAYTONA_API_KEY" => config.daytona_key.is_some(),
        "RUNLOOP_API_KEY" => config.runloop_key.is_some(),
        "BL_API_KEY" => config.blaxel_key.is_some(),
        "BL_WORKSPACE" => config.blaxel_workspace.is_some(),
        "VERCEL_TOKEN" => config.vercel_token.is_some(),
        "VERCEL_TEAM_ID" => config.vercel_team_id.is_some(),
        "VERCEL_PROJECT_ID" => config.vercel_project_id.is_some(),
        "INSTABOX_API_KEY" => config.instabox_key.is_some(),
        "AIRGAP_SSH_HOST" => config.ssh_host.is_some(),
        "AIRGAP_SSH_PORT" => config.ssh_port.is_some(),
        "AIRGAP_SSH_KEY" => config.ssh_key.is_some(),
        "AIRGAP_DOCKER_RUNTIME" => config.docker_runtime.is_some(),
        _ => false,
    }
}

/// Settings that belong with a saved key or server. Setup writes most of them back, so losing
/// one here would replace the saved value with a default.
const SAVED_OPTIONS: [&str; 18] = [
    "AIRGAP_BLAXEL_IMAGE",
    "AIRGAP_BLAXEL_REGION",
    "AIRGAP_DOCKER_RUNTIME",
    "AIRGAP_E2B_TEMPLATE",
    "AIRGAP_INSTABOX_TEMPLATE",
    "AIRGAP_SSH_KEY",
    "AIRGAP_SSH_MODE",
    "AIRGAP_SSH_PORT",
    "BLAXEL_API_URL",
    "BL_WORKSPACE",
    "DAYTONA_API_URL",
    "E2B_API_URL",
    "GMI_AGENTBOX_BASE_URL",
    "GMI_AGENTBOX_INSTANCE_TYPE",
    "GMI_DEFAULT_IDC",
    "INSTABOX_API_URL",
    "RUNLOOP_API_URL",
    "VERCEL_SANDBOX_API_URL",
];

/// Where the credentials came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Environment,
    Saved,
    Entered,
}

/// Builds the config for `provider`. Each value comes from the environment first, then from
/// `saved` (when `reuse` is set), then from `ask`.
pub fn resolve(
    provider: &Provider,
    workspace: &Path,
    environment: &BTreeMap<String, String>,
    saved: &BTreeMap<String, String>,
    reuse: bool,
    mut ask: impl FnMut(&Field) -> Result<String>,
) -> Result<(Config, Origin)> {
    let mut environment = environment.clone();
    environment.insert(
        "AIRGAP_SANDBOX_BACKEND".into(),
        provider.backend.name().into(),
    );
    let mut config = Config::load(workspace, environment.clone())?;
    let mut origin = Origin::Environment;
    if config.compute_ready().is_err() {
        // These describe the saved account or server, so they only apply when its key or host
        // is not already in the environment.
        for name in SAVED_OPTIONS {
            let given = configured(&config, name) || is_set(&environment, name);
            if let Some(value) = saved.get(name).filter(|_| !given) {
                environment.insert(name.into(), value.clone());
            }
        }
    }
    for field in provider.fields {
        if config.compute_ready().is_ok() {
            break;
        }
        if configured(&config, field.env) {
            continue;
        }
        let value = match saved.get(field.env).filter(|_| reuse) {
            Some(value) => {
                if origin == Origin::Environment {
                    origin = Origin::Saved;
                }
                value.clone()
            }
            None => {
                origin = Origin::Entered;
                clean(&ask(field)?)?
            }
        };
        environment.insert(field.env.into(), value);
        config = Config::load(workspace, environment.clone())?;
    }
    config.compute_ready()?;
    Ok((config, origin))
}

fn clean(value: &str) -> Result<String> {
    let value = value.trim();
    ensure!(
        !value.is_empty(),
        "nothing was entered. No files were changed."
    );
    ensure!(
        !value.chars().any(|c| c.is_whitespace() || c.is_control()),
        "the value contains a space or control character; copy it again. No files were changed."
    );
    Ok(value.to_owned())
}

fn missing(provider: &Provider, retry: &str) -> anyhow::Error {
    let names: Vec<_> = provider.fields.iter().map(|field| field.env).collect();
    let source = if provider.key_url.is_empty() {
        String::new()
    } else {
        format!("Create the key: {}\n", provider.key_url)
    };
    let hint = if provider.hint.is_empty() {
        String::new()
    } else {
        format!("{}\n", provider.hint)
    };
    anyhow::anyhow!(
        "{} needs {}. No files were changed.\n{source}{hint}Then run this in your own terminal. It asks for what is missing and hides keys as you type:\n\n  {retry}\n\nIf you are an AI agent, give the user this command. Do not ask for a key in the chat.",
        provider.title,
        names.join(", "),
    )
}

fn prompt(provider: &Provider, field: &Field) -> Result<String> {
    if field.secret {
        println!("\n  Create a key: {}", provider.key_url);
    }
    if !provider.hint.is_empty() && field.env == provider.fields[0].env {
        println!("  {}", provider.hint);
    }
    if field.secret {
        let config = rpassword::ConfigBuilder::new()
            .password_feedback_mask('*')
            .build();
        return rpassword::prompt_password_with_config(
            format!("  Paste your {} {}: ", provider.title, field.label),
            config,
        )
        .context("cannot read the key from this terminal. No files were changed.");
    }
    read_line(&format!("  {}: ", field.label))?.context("setup cancelled. No files were changed.")
}

fn read_line(label: &str) -> Result<Option<String>> {
    print!("{label}");
    io::stdout().flush()?;
    let mut answer = String::new();
    Ok((io::stdin().read_line(&mut answer)? > 0).then(|| answer.trim().to_owned()))
}

/// Collects what `provider` needs and checks that it accepts the connection, before setup
/// writes any file. `interactive` is false with `--yes`, where nothing may prompt.
pub fn connect(
    provider: &Provider,
    workspace: &Path,
    environment: &BTreeMap<String, String>,
    saved: &BTreeMap<String, String>,
    interactive: bool,
    skip_check: bool,
    retry: &str,
) -> Result<Config> {
    let mut reuse = true;
    for attempt in 1.. {
        let (config, origin) =
            resolve(
                provider,
                workspace,
                environment,
                saved,
                reuse,
                |field| match interactive {
                    true => prompt(provider, field),
                    false => Err(missing(provider, retry)),
                },
            )?;
        if origin == Origin::Saved {
            println!("  Using the {} settings you saved before.", provider.title);
        }
        if skip_check {
            println!("  Provider: {} (not checked)", provider.title);
            return Ok(config);
        }
        if crate::doctor::provider_connects(&config)? {
            println!("  Provider: {} (connected)", provider.title);
            return Ok(config);
        }
        let (_, _, remedy) = backend::doctor_labels(&config);
        let failure = format!("could not connect to {}: {remedy}.", provider.title);
        if !interactive || origin == Origin::Environment || attempt == 3 {
            let source = if provider.key_url.is_empty() {
                String::new()
            } else {
                format!(" Manage keys: {}", provider.key_url)
            };
            let again = if interactive {
                String::new()
            } else {
                format!("\nTo try again, run this in your own terminal:\n\n  {retry}")
            };
            bail!("{failure}{source}\nNo files were changed. To save the settings anyway, add --skip-check.{again}");
        }
        println!("\n  \x1b[33m[!]\x1b[0m {failure} Try again, or press Ctrl+C to stop.");
        reuse = false;
    }
    unreachable!("the loop returns by the third attempt")
}

fn menu() -> Vec<&'static Provider> {
    PROVIDERS
        .iter()
        .filter(|provider| provider.backend != Backend::Apple || cfg!(target_os = "macos"))
        .collect()
}

fn pick(menu: &[&'static Provider], answer: &str) -> Option<Backend> {
    match answer.parse::<usize>() {
        Ok(number) => menu
            .get(number.checked_sub(1)?)
            .map(|provider| provider.backend),
        Err(_) => parse(answer).ok(),
    }
}

/// Asks where commands should run. `current` is kept when the user presses Enter.
pub fn choose(current: Backend) -> Result<Option<Backend>> {
    let menu = menu();
    println!("\n  Where should your agent's commands run?");
    for cloud in [false, true] {
        println!(
            "\n  \x1b[1m{}\x1b[0m",
            if cloud {
                "In the cloud, with your own account and API key"
            } else {
                "On your computer or server, no API key"
            }
        );
        for (index, provider) in menu.iter().enumerate() {
            if provider.cloud == cloud {
                println!(
                    "  {}{:>2}{}  {:<16} {}",
                    crate::ACCENT,
                    index + 1,
                    crate::RESET,
                    provider.title,
                    provider.about
                );
            }
        }
    }
    let enter = match find(current) {
        Some(provider) => format!("Enter keeps {}", provider.title),
        None => "Enter skips this".into(),
    };
    println!();
    for _ in 0..3 {
        let Some(answer) = read_line(&format!("  Number or name ({enter}): "))? else {
            bail!("setup cancelled. No files were changed.");
        };
        if answer.is_empty() {
            return Ok((current != Backend::Unset).then_some(current));
        }
        if let Some(backend) = pick(&menu, &answer) {
            return Ok(Some(backend));
        }
        println!("  Choose a number from 1 to {}, or a name.", menu.len());
    }
    bail!("no provider was chosen. No files were changed.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn no_prompt(field: &Field) -> Result<String> {
        bail!("asked for {}", field.env)
    }

    #[test]
    fn every_backend_has_a_provider_with_what_setup_needs() {
        for backend in Backend::ALL {
            let provider = find(backend).unwrap();
            assert_eq!(parse(backend.name()).unwrap(), backend);
            assert_eq!(provider.cloud, !backend.keyless(), "{}", backend.name());
            assert_eq!(provider.cloud, provider.key_url.starts_with("https://"));
            assert_eq!(provider.cloud, provider.fields.iter().any(|f| f.secret));
        }
        for bad in ["", " ", "none", "aws"] {
            let error = parse(bad).unwrap_err().to_string();
            assert!(error.contains("docker") && error.contains("e2b"), "{error}");
        }
    }

    #[test]
    fn asks_only_for_values_that_are_missing() {
        let workspace = tempfile::tempdir().unwrap();
        for provider in PROVIDERS.iter().filter(|p| !p.fields.is_empty()) {
            let mut asked = Vec::new();
            let (config, origin) = resolve(
                provider,
                workspace.path(),
                &values(&[]),
                &values(&[]),
                true,
                |field| {
                    asked.push(field.env);
                    Ok(" value-1 ".into())
                },
            )
            .unwrap();
            let expected: Vec<_> = provider.fields.iter().map(|field| field.env).collect();
            assert_eq!(asked, expected, "{}", provider.title);
            assert_eq!(origin, Origin::Entered);
            assert_eq!(config.backend, provider.backend);

            let given: Vec<_> = expected.iter().map(|name| (*name, "value-1")).collect();
            let (_, origin) = resolve(
                provider,
                workspace.path(),
                &values(&given),
                &values(&[]),
                true,
                no_prompt,
            )
            .unwrap();
            assert_eq!(origin, Origin::Environment);
        }
    }

    #[test]
    fn a_saved_key_is_reused_until_it_is_rejected_and_never_beats_the_environment() {
        let workspace = tempfile::tempdir().unwrap();
        let provider = find(Backend::Blaxel).unwrap();
        let saved = values(&[("BL_API_KEY", "saved"), ("BL_WORKSPACE", "team")]);
        let run = |environment: &[(&str, &str)], reuse| {
            resolve(
                provider,
                workspace.path(),
                &values(environment),
                &saved,
                reuse,
                |_| Ok("typed".into()),
            )
            .unwrap()
        };
        let (config, origin) = run(&[], true);
        assert_eq!(config.blaxel_key.as_deref(), Some("saved"));
        assert_eq!(config.blaxel_workspace.as_deref(), Some("team"));
        assert_eq!(origin, Origin::Saved);
        let (config, origin) = run(&[], false);
        assert_eq!(config.blaxel_key.as_deref(), Some("typed"));
        assert_eq!(origin, Origin::Entered);
        let (config, origin) = run(&[("BLAXEL_API_KEY", "new")], true);
        assert_eq!(config.blaxel_key.as_deref(), Some("new"));
        assert_eq!(config.blaxel_workspace, None);
        assert_eq!(origin, Origin::Environment);
    }

    #[test]
    fn saved_options_come_back_with_the_saved_key() {
        let workspace = tempfile::tempdir().unwrap();
        let run = |backend, environment: &[(&str, &str)], saved: &[(&str, &str)]| {
            resolve(
                find(backend).unwrap(),
                workspace.path(),
                &values(environment),
                &values(saved),
                true,
                no_prompt,
            )
            .unwrap()
            .0
        };
        let instabox = [
            ("INSTABOX_API_KEY", "saved"),
            ("AIRGAP_INSTABOX_TEMPLATE", "sn_custom"),
        ];
        let config = run(Backend::InstaBox, &[], &instabox);
        assert_eq!(config.instabox_template, "sn_custom");
        let mine = [("AIRGAP_INSTABOX_TEMPLATE", "sn_mine")];
        let config = run(Backend::InstaBox, &mine, &instabox);
        assert_eq!(config.instabox_template, "sn_mine");

        let ssh = [
            ("AIRGAP_SSH_HOST", "box"),
            ("AIRGAP_SSH_MODE", "direct"),
            ("AIRGAP_DOCKER_RUNTIME", "runsc"),
        ];
        let config = run(Backend::Ssh, &[], &ssh);
        assert_eq!(config.ssh_mode, crate::backend::ssh::SshMode::Direct);
        assert_eq!(config.docker_runtime.as_deref(), Some("runsc"));
        let config = run(Backend::Ssh, &[("AIRGAP_DOCKER_RUNTIME", "kata")], &ssh);
        assert_eq!(config.docker_runtime.as_deref(), Some("kata"));
    }

    #[test]
    fn rejects_values_that_cannot_be_a_key() {
        assert_eq!(clean("  abc\n").unwrap(), "abc");
        for bad in ["", "  ", "two words", "a\u{1b}[200~b"] {
            assert!(clean(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn missing_key_guidance_keeps_keys_out_of_the_chat() {
        let error = missing(
            find(Backend::InstaBox).unwrap(),
            "npx -y airgap-mcp setup --provider instabox",
        )
        .to_string();
        for expected in [
            "INSTABOX_API_KEY",
            "https://instabox.sh",
            "machines:write",
            "No files were changed",
            "npx -y airgap-mcp setup --provider instabox",
            "Do not ask for a key in the chat",
        ] {
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }

    #[test]
    fn the_menu_accepts_numbers_and_names() {
        let menu = menu();
        assert_eq!(pick(&menu, "1"), Some(menu[0].backend));
        assert_eq!(pick(&menu, "E2B"), Some(Backend::E2b));
        assert_eq!(
            pick(&menu, &menu.len().to_string()),
            Some(menu[menu.len() - 1].backend)
        );
        for bad in ["0", "99", "nope", ""] {
            assert_eq!(pick(&menu, bad), None, "{bad}");
        }
    }
}
