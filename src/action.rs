//! `airgap verify-pr` for CI, including the GitHub Action entry point.

use std::sync::Arc;

use anyhow::{bail, ensure, Context, Result};
use reqwest::{Client, Method};
use serde_json::{json, Value};

use crate::{
    config::{validate_timeout, Config},
    gmi::{http_client, maas::Maas, response_json},
    tools::pr::{self, parse_pr_target, PrTarget, PrVerifyRequest},
};

pub const HELP: &str = "Usage: airgap verify-pr --repo OWNER/REPO --pr NUMBER [options]\n\nVerifies one GitHub pull request in a microVM and prints the result card.\n\n  --test-command CMD   Run CMD instead of the detected test suite\n  --build-command CMD  Run CMD before the tests\n  --image IMAGE        Container image override\n  --timeout SECS       Execution timeout (1..=1800)\n  --receipt-out PATH   Write the evidence receipt JSON to PATH\n  --no-comment         Do not post or update the PR comment\n  --no-fail            Exit 0 even when the PR is not verified\n\nKeys come from GMI_AGENTBOX_API_KEY (or GMI_API_KEY), GMI_MAAS_API_KEY, and\nGITHUB_TOKEN (or GH_TOKEN) for the comment. The command exits 1 when the PR is\nnot verified, or 2 when the call itself fails.";

const GITHUB_API_BASE: &str = "https://api.github.com";
const COMMENT_MARKER: &str = "<!-- airgap-verify -->";
/// GitHub caps comment bodies at 65536 characters.
const MAX_COMMENT_BYTES: usize = 60_000;
const MAX_COMMENT_PAGES: usize = 3;

struct Options {
    repo: String,
    pr: u64,
    test_command: Option<String>,
    build_command: Option<String>,
    image: Option<String>,
    timeout: Option<u64>,
    receipt_out: Option<String>,
    comment: bool,
    fail: bool,
}

pub async fn run(args: &[String]) -> Result<i32> {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{HELP}");
        return Ok(0);
    }
    let options = parse(args)?;
    let config = Config::discover()?;
    config.compute_ready()?;
    let client = http_client()?;
    let config = Arc::new(config);
    let agentbox = crate::gmi::agentbox::AgentBox::new(client.clone(), config.clone());
    let maas = Maas::new(client.clone(), config.clone());
    let request = PrVerifyRequest {
        repo: Some(options.repo),
        pr_number: Some(options.pr),
        test_command: options.test_command,
        build_command: options.build_command,
        image: options.image,
        timeout_secs: options.timeout,
        ..Default::default()
    };
    let target = parse_pr_target(&request)?;
    let audit = crate::audit_log::Run::sandbox(
        "verify-pr",
        request.test_command.as_deref(),
        None,
        request.network.as_ref(),
    )
    .cli();
    let started = std::time::Instant::now();
    let verified = tokio::select! {
        result = pr::verify_pr(
            &client,
            config.github_token.as_deref(),
            &agentbox,
            &maas,
            &config.model,
            config.timeout_seconds,
            request,
        ) => result,
        _ = interrupted() => {
            Err(anyhow::anyhow!("interrupted; the sandbox was deleted"))
        }
    };
    // Waits for the remote VM to be deleted, including after Ctrl-C or a cancelled job.
    agentbox.shutdown().await;
    let value = verified
        .as_ref()
        .map(|result| serde_json::to_value(result).unwrap_or_default());
    crate::audit_log::record(
        &audit,
        &config,
        value.as_ref().map_err(|error| *error),
        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    );
    let result = verified?;
    if let Some(path) = options.receipt_out.as_deref() {
        let json = serde_json::to_string_pretty(&result.evidence_receipt)
            .context("cannot serialize evidence receipt")?;
        std::fs::write(path, format!("{json}\n"))
            .with_context(|| format!("cannot write evidence receipt to {path}"))?;
    }
    println!("{}", result.pr_comment_markdown);
    if options.comment {
        let token = config.github_token.as_deref().context(
            "set GITHUB_TOKEN (the action's github-token input) to comment, or rerun with --no-comment",
        )?;
        upsert_comment(
            &client,
            GITHUB_API_BASE,
            token,
            &target,
            &result.pr_comment_markdown,
        )
        .await?;
    }
    Ok(if options.fail && !result.verified {
        1
    } else {
        0
    })
}

fn parse(args: &[String]) -> Result<Options> {
    let mut repo = None;
    let mut pr = None;
    let mut test_command = None;
    let mut build_command = None;
    let mut image = None;
    let mut timeout = None;
    let mut receipt_out = None;
    let mut comment = true;
    let mut fail = true;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--repo" => {
                repo = Some(next(args, index)?);
                index += 2;
            }
            "--pr" => {
                pr = Some(
                    next(args, index)?
                        .parse()
                        .context("--pr must be a positive number")?,
                );
                index += 2;
            }
            "--test-command" => {
                test_command = Some(next(args, index)?);
                index += 2;
            }
            "--build-command" => {
                build_command = Some(next(args, index)?);
                index += 2;
            }
            "--image" => {
                image = Some(next(args, index)?);
                index += 2;
            }
            "--timeout" => {
                let seconds: u64 = next(args, index)?
                    .parse()
                    .context("--timeout must be a number")?;
                validate_timeout(seconds)?;
                timeout = Some(seconds);
                index += 2;
            }
            "--comment" => {
                comment = true;
                index += 1;
            }
            "--no-comment" => {
                comment = false;
                index += 1;
            }
            "--receipt-out" => {
                receipt_out = Some(next(args, index)?);
                index += 2;
            }
            "--no-fail" => {
                fail = false;
                index += 1;
            }
            other => bail!("unknown argument '{other}'; run airgap verify-pr --help"),
        }
    }
    Ok(Options {
        repo: repo.context("--repo is required")?,
        pr: pr.context("--pr is required")?,
        test_command,
        build_command,
        image,
        timeout,
        receipt_out,
        comment,
        fail,
    })
}

fn next(args: &[String], index: usize) -> Result<String> {
    args.get(index + 1)
        .cloned()
        .with_context(|| format!("{} needs a value", args[index]))
}

/// Creates the marker comment or updates the one an earlier run left behind.
pub async fn upsert_comment(
    client: &Client,
    api_base: &str,
    token: &str,
    target: &PrTarget,
    markdown: &str,
) -> Result<()> {
    let body = comment_body(markdown);
    let login = authenticated_login(client, api_base, token).await?;
    let mut existing = None;
    for page in 1..=MAX_COMMENT_PAGES {
        let url = api_url(
            api_base,
            &format!(
                "repos/{}/{}/issues/{}/comments?per_page=100&page={page}",
                target.owner, target.repo, target.number
            ),
        );
        let comments = github_json(client, &url, token, "GitHub GET issue comments").await?;
        let comments = comments
            .as_array()
            .context("GitHub GET issue comments: response is not a list")?;
        existing = comments
            .iter()
            .find(|comment| {
                comment["body"]
                    .as_str()
                    .is_some_and(|text| text.contains(COMMENT_MARKER))
                    && owns(comment, login.as_deref())
            })
            .and_then(|comment| comment["id"].as_u64());
        if existing.is_some() || comments.len() < 100 {
            break;
        }
    }
    match existing {
        Some(id) => {
            let url = api_url(
                api_base,
                &format!(
                    "repos/{}/{}/issues/comments/{id}",
                    target.owner, target.repo
                ),
            );
            github_write(client, Method::PATCH, &url, token, &body).await
        }
        None => {
            let url = api_url(
                api_base,
                &format!(
                    "repos/{}/{}/issues/{}/comments",
                    target.owner, target.repo, target.number
                ),
            );
            github_write(client, Method::POST, &url, token, &body).await
        }
    }
}

/// Resolves on Ctrl-C, or on SIGTERM, which is what a cancelled Actions job sends.
async fn interrupted() {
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

/// True when the comment belongs to the token's own actor, so a marker another
/// participant copied into their comment is never overwritten.
fn owns(comment: &Value, login: Option<&str>) -> bool {
    match login {
        Some(login) => comment["user"]["login"].as_str() == Some(login),
        // Installation tokens cannot read `/user`; their comments are bot-authored.
        None => comment["user"]["type"].as_str() == Some("Bot"),
    }
}

/// Login of the token's actor, or `None` for an installation token, which gets
/// 403 from `/user`.
async fn authenticated_login(
    client: &Client,
    api_base: &str,
    token: &str,
) -> Result<Option<String>> {
    let url = api_url(api_base, "user");
    let response = client
        .get(&url)
        .bearer_auth(token)
        .header("accept", "application/vnd.github+json")
        .header("x-github-api-version", "2022-11-28")
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("GitHub GET user: network request failed"))?;
    if response.status() == reqwest::StatusCode::FORBIDDEN {
        return Ok(None);
    }
    let actor = response_json(response, "GitHub GET user").await?;
    Ok(actor["login"].as_str().map(str::to_owned))
}

fn comment_body(markdown: &str) -> String {
    let mut body = format!("{COMMENT_MARKER}\n{markdown}");
    if body.len() > MAX_COMMENT_BYTES {
        let mut cut = MAX_COMMENT_BYTES;
        while !body.is_char_boundary(cut) {
            cut -= 1;
        }
        body.truncate(cut);
        body.push_str("\n\n_Comment truncated; see the workflow log for the full result._");
    }
    body
}

fn api_url(base: &str, path: &str) -> String {
    format!("{}/{path}", base.trim_end_matches('/'))
}

async fn github_json(client: &Client, url: &str, token: &str, operation: &str) -> Result<Value> {
    let response = client
        .get(url)
        .bearer_auth(token)
        .header("accept", "application/vnd.github+json")
        .header("x-github-api-version", "2022-11-28")
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("{operation}: network request failed"))?;
    response_json(response, operation).await
}

async fn github_write(
    client: &Client,
    method: Method,
    url: &str,
    token: &str,
    body: &str,
) -> Result<()> {
    let operation = if method == Method::POST {
        "GitHub POST issue comment"
    } else {
        "GitHub PATCH issue comment"
    };
    let response = client
        .request(method, url)
        .bearer_auth(token)
        .header("accept", "application/vnd.github+json")
        .header("x-github-api-version", "2022-11-28")
        .json(&json!({ "body": body }))
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("{operation}: network request failed"))?;
    ensure!(
        response.status().is_success(),
        "{operation} returned HTTP {}",
        response.status().as_u16()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_required_and_optional_arguments() {
        let args = vec![
            "--repo".into(),
            "owner/repo".into(),
            "--pr".into(),
            "7".into(),
            "--test-command".into(),
            "cargo test".into(),
            "--no-comment".into(),
            "--no-fail".into(),
        ];
        let options = parse(&args).unwrap();
        assert_eq!(options.repo, "owner/repo");
        assert_eq!(options.pr, 7);
        assert_eq!(options.test_command.as_deref(), Some("cargo test"));
        assert!(!options.comment);
        assert!(!options.fail);
        assert_eq!(options.receipt_out, None);
        let with_receipt = parse(&[
            "--repo".into(),
            "owner/repo".into(),
            "--pr".into(),
            "7".into(),
            "--receipt-out".into(),
            "receipt.json".into(),
        ])
        .unwrap();
        assert_eq!(with_receipt.receipt_out.as_deref(), Some("receipt.json"));
        assert!(parse(&["--repo".into()]).is_err());
        assert!(parse(&["--repo".into(), "owner/repo".into()]).is_err());
        assert!(parse(&["--bogus".into()]).is_err());
    }

    #[test]
    fn comment_body_is_marked_and_bounded() {
        let body = comment_body("CARD");
        assert!(body.starts_with(COMMENT_MARKER));
        assert!(body.ends_with("CARD"));
        let body = comment_body(&"x".repeat(MAX_COMMENT_BYTES + 10));
        assert!(body.len() <= MAX_COMMENT_BYTES + 100);
        assert!(body.ends_with("_Comment truncated; see the workflow log for the full result._"));
    }
}
