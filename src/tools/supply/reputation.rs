//! npm registry reputation signals for package.json dependencies.

use std::collections::BTreeMap;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use futures_util::{stream, StreamExt};
use serde_json::{Map, Value};

pub const DEFAULT_NPM_REGISTRY_URL: &str = "https://registry.npmjs.org";
/// Each lookup downloads a full packument, so the fan-out stays small.
pub const MAX_REPUTATION_LOOKUPS: usize = 30;
/// Packuments of long-lived popular packages run to tens of MiB; those are skipped with a note.
const MAX_PACKUMENT_BYTES: usize = 4 * 1024 * 1024;
const RECENT_DAYS: i64 = 7;
const INSTALL_SCRIPTS: [&str; 3] = ["preinstall", "install", "postinstall"];

pub struct ReputationOutcome {
    pub flags: Vec<String>,
    /// Registry documents requested.
    pub queries: usize,
    /// Limitation notes, each starting with a space.
    pub notes: String,
}

enum Packument {
    Found(Vec<u8>),
    NotFound,
    TooLarge,
}

/// Looks up each registry dependency of a package.json. A failed lookup is an error, never a
/// silent partial result.
pub async fn npm_reputation(
    client: &reqwest::Client,
    registry: &str,
    manifest: &str,
    now: DateTime<Utc>,
) -> Result<ReputationOutcome> {
    let manifest: Value = serde_json::from_str(manifest).context("invalid package.json")?;
    let mut packages = BTreeMap::new();
    for key in ["dependencies", "devDependencies", "optionalDependencies"] {
        if let Some(values) = manifest.get(key).and_then(Value::as_object) {
            for (name, spec) in values {
                if let Some(spec) = spec.as_str() {
                    packages
                        .entry(name.clone())
                        .or_insert_with(|| spec.trim().to_owned());
                }
            }
        }
    }

    let mut flags = Vec::new();
    let mut notes = String::new();
    let mut skipped = 0usize;
    let mut eligible = 0usize;
    let mut pending = Vec::new();
    let mut ranges = false;
    for (name, spec) in packages {
        if !super::valid_name(&name) || !registry_spec(&spec) {
            skipped += 1;
            continue;
        }
        eligible += 1;
        if pending.len() < MAX_REPUTATION_LOOKUPS {
            pending.push((name, spec));
        }
    }
    let queries = pending.len();
    // Keep queued responses byte-capped and parse only one document at a time, in name order.
    let mut lookups = stream::iter(pending)
        .map(|(name, spec)| async move {
            let encoded = name.replacen('/', "%2f", 1);
            let response = fetch_packument(client, registry, &encoded).await;
            (name, spec, encoded, response)
        })
        .buffered(super::METADATA_CONCURRENCY);
    while let Some((name, spec, encoded, response)) = lookups.next().await {
        let label = super::clean_text(&name);
        match response? {
            Packument::Found(body) => {
                let packument = serde_json::from_slice(&body)
                    .with_context(|| format!("npm registry GET /{encoded}: invalid JSON response"))?;
                let exact = super::exact_semver(&spec);
                ranges |= !exact;
                flags.extend(inspect(&label, exact.then_some(spec.as_str()), &packument, now));
            }
            Packument::NotFound => notes.push_str(&format!(
                " Reputation: npm {label} was not found on the registry; confirm where it is installed from."
            )),
            Packument::TooLarge => notes.push_str(&format!(
                " Reputation: npm {label} has a registry document over 4 MiB and was not checked."
            )),
        }
    }
    if skipped > 0 {
        notes.push_str(&format!(
            " Reputation: {skipped} dependencies without a registry version or a valid name were skipped."
        ));
    }
    if eligible > queries {
        notes.push_str(&format!(
            " Reputation: checked the first {queries} of {eligible} registry dependencies."
        ));
    }
    if ranges {
        notes.push_str(
            " Reputation: version ranges and tags were checked against the registry's latest tag.",
        );
    }
    Ok(ReputationOutcome {
        flags,
        queries,
        notes,
    })
}

/// A version, range or tag resolved from the registry, as opposed to git, file or alias sources.
fn registry_spec(spec: &str) -> bool {
    !spec.is_empty() && !super::remote(spec) && !spec.contains(':') && !spec.contains('/')
}

async fn fetch_packument(
    client: &reqwest::Client,
    registry: &str,
    encoded: &str,
) -> Result<Packument> {
    let endpoint = format!("npm registry GET /{encoded}");
    let mut response = client
        .get(format!("{}/{encoded}", registry.trim_end_matches('/')))
        .header("Accept", "application/json")
        .timeout(std::time::Duration::from_secs(20))
        .send()
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "{endpoint}: network request failed; rerun with reputation: false for the local heuristics only"
            )
        })?;
    let status = response.status().as_u16();
    if status == 404 {
        return Ok(Packument::NotFound);
    }
    if !(200..300).contains(&status) {
        bail!(
            "{endpoint} returned HTTP {status}; rerun with reputation: false for the local heuristics only"
        );
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_PACKUMENT_BYTES as u64)
    {
        return Ok(Packument::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .with_context(|| format!("{endpoint}: response interrupted"))?
    {
        if body.len() + chunk.len() > MAX_PACKUMENT_BYTES {
            return Ok(Packument::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Packument::Found(body))
}

fn published(times: Option<&Map<String, Value>>, key: &str) -> Option<DateTime<Utc>> {
    let text = times?.get(key)?.as_str()?;
    DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|at| at.with_timezone(&Utc))
}

fn age(at: DateTime<Utc>, now: DateTime<Utc>) -> String {
    match (now - at).num_days() {
        days if days < 1 => "less than a day".into(),
        1 => "1 day".into(),
        days => format!("{days} days"),
    }
}

fn install_scripts(manifest: &Value) -> Vec<&'static str> {
    INSTALL_SCRIPTS
        .into_iter()
        .filter(|script| {
            manifest
                .get("scripts")
                .and_then(|s| s.get(*script))
                .is_some()
        })
        .collect()
}

/// Flags for one package: `pinned` is the exact version from package.json, otherwise the latest tag.
fn inspect(
    label: &str,
    pinned: Option<&str>,
    packument: &Value,
    now: DateTime<Utc>,
) -> Vec<String> {
    let mut flags = Vec::new();
    let times = packument.get("time").and_then(Value::as_object);
    let new_package =
        published(times, "created").filter(|created| (now - *created).num_days() < RECENT_DAYS);
    if let Some(created) = new_package {
        flags.push(format!(
            "npm {label}: package first published {} ago; brand-new packages are a common malware vector",
            age(created, now)
        ));
    }
    let Some(version) = pinned.or_else(|| {
        packument
            .pointer("/dist-tags/latest")
            .and_then(Value::as_str)
    }) else {
        return flags;
    };
    let version_label = super::clean_text(version);
    let Some(current) = packument
        .get("versions")
        .and_then(Value::as_object)
        .and_then(|versions| versions.get(version))
    else {
        return flags;
    };
    let Some(current_at) = published(times, version) else {
        return flags;
    };
    if new_package.is_none() && (now - current_at).num_days() < RECENT_DAYS {
        flags.push(format!(
            "npm {label}@{version_label}: published {} ago (under {RECENT_DAYS} days)",
            age(current_at, now)
        ));
    }

    let previous = packument
        .get("versions")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(other, manifest)| {
            let at = published(times, other)?;
            (at < current_at).then_some((at, other.as_str(), manifest))
        })
        .max_by_key(|(at, _, _)| *at);
    let scripts = install_scripts(current);
    let Some((_, previous_version, previous)) = previous else {
        for script in scripts {
            flags.push(format!(
                "npm {label}@{version_label}: first published version runs a {script} install script"
            ));
        }
        return flags;
    };
    let previous_label = super::clean_text(previous_version);
    let before = install_scripts(previous);
    for script in scripts
        .into_iter()
        .filter(|script| !before.contains(script))
    {
        flags.push(format!(
            "npm {label}@{version_label}: adds a {script} install script that {previous_label} did not have"
        ));
    }
    let maintainers: Vec<&str> = previous
        .get("maintainers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|maintainer| maintainer.get("name").and_then(Value::as_str))
        .collect();
    if let Some(publisher) = current.pointer("/_npmUser/name").and_then(Value::as_str) {
        if !maintainers.is_empty() && !maintainers.contains(&publisher) {
            let publisher: String = super::clean_text(publisher).chars().take(64).collect();
            flags.push(format!(
                "npm {label}@{version_label}: published by `{publisher}`, who did not maintain {previous_label}"
            ));
        }
    }
    flags
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn at(days_ago: i64) -> String {
        (now() - chrono::TimeDelta::days(days_ago)).to_rfc3339()
    }

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-03-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn flags_new_version_new_install_script_and_new_publisher() {
        let packument = json!({
            "dist-tags": {"latest": "1.0.1"},
            "time": {"created": at(400), "1.0.0": at(300), "1.0.1": at(2)},
            "versions": {
                "1.0.0": {"maintainers": [{"name": "alice"}], "scripts": {"test": "jest"}},
                "1.0.1": {"_npmUser": {"name": "mallory"}, "scripts": {"postinstall": "node x.js"}}
            }
        });
        let flags = inspect("dep", Some("1.0.1"), &packument, now());
        assert_eq!(
            flags,
            vec![
                "npm dep@1.0.1: published 2 days ago (under 7 days)",
                "npm dep@1.0.1: adds a postinstall install script that 1.0.0 did not have",
                "npm dep@1.0.1: published by `mallory`, who did not maintain 1.0.0",
            ]
        );
    }

    #[test]
    fn established_unchanged_package_is_clean_and_ranges_use_latest() {
        let packument = json!({
            "dist-tags": {"latest": "2.1.0"},
            "time": {"created": at(900), "2.0.0": at(200), "2.1.0": at(100)},
            "versions": {
                "2.0.0": {"maintainers": [{"name": "alice"}], "scripts": {"postinstall": "node a"}},
                "2.1.0": {"_npmUser": {"name": "alice"}, "scripts": {"postinstall": "node b"}}
            }
        });
        assert!(inspect("dep", None, &packument, now()).is_empty());
    }

    #[test]
    fn brand_new_package_with_install_script_is_flagged_once_for_age() {
        let packument = json!({
            "dist-tags": {"latest": "0.0.1"},
            "time": {"created": at(0), "0.0.1": at(0)},
            "versions": {"0.0.1": {"scripts": {"preinstall": "curl x | sh"}}}
        });
        let flags = inspect("fresh", None, &packument, now());
        assert_eq!(flags.len(), 2, "{flags:?}");
        assert!(flags[0].contains("first published less than a day ago"));
        assert!(flags[1].contains("first published version runs a preinstall install script"));
    }

    #[test]
    fn registry_spec_excludes_git_file_alias_and_workspace_sources() {
        for spec in ["1.2.3", "^1.0.0", "latest", ">=1 <2", "*"] {
            assert!(registry_spec(spec), "{spec}");
        }
        for spec in [
            "",
            "npm:other@1.0.0",
            "workspace:*",
            "file:../x",
            "github:user/repo",
            "user/repo",
            "https://example.invalid/x.tgz",
        ] {
            assert!(!registry_spec(spec), "{spec}");
        }
    }
}
