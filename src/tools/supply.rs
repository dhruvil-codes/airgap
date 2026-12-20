mod formats;
mod reputation;

use std::sync::LazyLock;

pub use reputation::{DEFAULT_NPM_REGISTRY_URL, MAX_REPUTATION_LOOKUPS};

use anyhow::{Context, Result};
use futures_util::{stream, StreamExt};
use rmcp::schemars;
use serde::{Deserialize, Serialize};

/// Upper bound on dependencies sent in one OSV batch query.
pub const MAX_OSV_QUERIES: usize = 200;
/// Querybatch returns IDs only, so severity needs one lookup per advisory.
pub const MAX_ADVISORY_LOOKUPS: usize = 50;
pub(super) const METADATA_CONCURRENCY: usize = 4;

#[derive(Clone, Copy, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(inline)]
pub enum ManifestType {
    Npm,
    Python,
    Cargo,
    #[serde(rename = "package-lock")]
    NpmLock,
    #[serde(rename = "pnpm-lock")]
    PnpmLock,
    #[serde(rename = "yarn-lock")]
    YarnLock,
    Pyproject,
    #[serde(rename = "uv-lock")]
    UvLock,
    Makefile,
    #[serde(rename = "github-workflow")]
    GithubWorkflow,
}

#[derive(Clone, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SupplyRequest {
    /// Manifest format: "npm" (package.json), "python" (requirements.txt), "cargo" (Cargo.toml),
    /// "package-lock" (package-lock.json or npm-shrinkwrap.json), "pnpm-lock" (pnpm-lock.yaml),
    /// "yarn-lock" (yarn.lock), "pyproject" (pyproject.toml), "uv-lock" (uv.lock), "makefile"
    /// (Makefile) or "github-workflow" (.github/workflows/*.yml).
    pub manifest_type: ManifestType,
    /// Full raw text of the manifest file (not a path). Parsed locally; nothing is sent unless `osv` is true.
    pub manifest_content: String,
    /// Also query OSV.dev for published advisories on exact pinned versions (default: false). Sends only
    /// package names, ecosystems and versions.
    #[serde(default)]
    pub osv: bool,
    /// For Cargo, whether a build.rs file exists beside this Cargo.toml. Omit if unknown.
    #[serde(default)]
    pub cargo_build_rs: Option<bool>,
    /// For npm package.json, also check the npm registry (default: false): versions or packages
    /// published in the last 7 days, install scripts the previous version lacked, and publishers
    /// who did not maintain the previous version. Sends only package names to the registry.
    #[serde(default)]
    pub reputation: bool,
}

#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RiskScore {
    Low,
    High,
}

#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SupplyResult {
    pub risk_score: RiskScore,
    pub flagged_scripts: Vec<String>,
    pub limitations: String,
    /// Published advisories for exact pinned versions; empty unless `osv` was requested.
    #[serde(default)]
    pub advisories: Vec<Advisory>,
    /// True when OSV.dev was queried, or when there was nothing to query.
    #[serde(default)]
    pub osv_scanned: bool,
    /// Pinned dependencies sent to OSV.dev.
    #[serde(default)]
    pub osv_queries: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Advisory {
    pub ecosystem: String,
    pub package: String,
    pub version: String,
    pub id: String,
    pub severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Dependency {
    ecosystem: &'static str,
    name: String,
    version: String,
}

pub fn audit(request: SupplyRequest) -> Result<SupplyResult> {
    let cargo_build_rs = request.cargo_build_rs;
    audit_with_context(request, cargo_build_rs)
}

pub fn audit_with_context(
    request: SupplyRequest,
    cargo_build_rs: Option<bool>,
) -> Result<SupplyResult> {
    let cargo_build_rs = cargo_build_rs.or(request.cargo_build_rs);
    crate::check_text(&request.manifest_content)?;
    let mut flagged = Vec::new();
    match request.manifest_type {
        ManifestType::Npm => {
            let manifest: serde_json::Value =
                serde_json::from_str(&request.manifest_content).context("invalid package.json")?;
            anyhow::ensure!(manifest.is_object(), "package.json must be an object");
            if let Some(scripts) = manifest.get("scripts") {
                let scripts = scripts
                    .as_object()
                    .context("npm scripts must be an object")?;
                for (name, value) in scripts {
                    let script = value.as_str().context("npm script must be a string")?;
                    if matches!(
                        name.as_str(),
                        "preinstall" | "install" | "postinstall" | "prepare"
                    ) || dangerous(script)
                    {
                        flagged.push(format!(
                            "npm script {name}: {}",
                            super::secrets::redact(script).sanitized_text
                        ));
                    }
                }
            }
            if let Some(dependencies) = manifest.as_object() {
                for key in [
                    "dependencies",
                    "devDependencies",
                    "optionalDependencies",
                    "peerDependencies",
                ] {
                    if let Some(values) = dependencies.get(key).and_then(|v| v.as_object()) {
                        for (name, value) in values {
                            if value.as_str().is_some_and(remote) {
                                flagged.push(format!(
                                    "{key}/{name}: remote or local dependency requires review"
                                ));
                            }
                            if let Some(target) = typosquat(&ManifestType::Npm, name) {
                                flagged.push(format!(
                                    "{key}/{name}: possible typosquat of popular package `{target}`; confirm the name"
                                ));
                            }
                        }
                    }
                }
            }
        }
        ManifestType::Python => {
            for (index, line) in request.manifest_content.lines().enumerate() {
                let line = line.trim();
                if !line.is_empty()
                    && !line.starts_with('#')
                    && (remote(line)
                        || line.contains("--extra-index-url")
                        || line.contains("--index-url")
                        || line.starts_with("-r")
                        || line.starts_with("--requirement")
                        || line.starts_with("-c")
                        || line.starts_with("--constraint")
                        || line.contains("--trusted-host"))
                {
                    flagged.push(format!("requirements.txt line {}: external source, include, or index requires review", index + 1));
                }
                if line.starts_with('-') || line.starts_with('#') {
                    continue;
                }
                if let Some(name) = python_requirement_name(line) {
                    if let Some(target) = typosquat(&ManifestType::Python, name) {
                        flagged.push(format!(
                            "requirements.txt line {}: `{name}` is a possible typosquat of popular package `{target}`; confirm the name",
                            index + 1
                        ));
                    }
                }
            }
        }
        ManifestType::Cargo => {
            let manifest: toml::Value =
                toml::from_str(&request.manifest_content).context("invalid Cargo.toml")?;
            if let Some(build) = manifest.get("package").and_then(|v| v.get("build")) {
                if build.as_bool() != Some(false) {
                    flagged.push("package.build: build script executes code".into());
                }
            } else if cargo_build_rs == Some(true) && manifest.get("package").is_some() {
                flagged.push("implicit Cargo build.rs beside Cargo.toml executes code".into());
            }
            for key in [
                "dependencies",
                "dev-dependencies",
                "build-dependencies",
                "patch",
                "replace",
                "target",
                "workspace",
            ] {
                if let Some(value) = manifest.get(key) {
                    inspect_cargo(key, value, &mut flagged);
                }
            }
            for (path, name) in cargo_dependencies(&manifest) {
                if let Some(target) = typosquat(&ManifestType::Cargo, &name) {
                    flagged.push(format!(
                        "{path}: `{name}` is a possible typosquat of popular crate `{target}`; confirm the name"
                    ));
                }
            }
        }
        ManifestType::NpmLock => formats::package_lock(&request.manifest_content, &mut flagged)?,
        ManifestType::PnpmLock => formats::pnpm_lock(&request.manifest_content, &mut flagged)?,
        ManifestType::YarnLock => formats::yarn_lock(&request.manifest_content, &mut flagged)?,
        ManifestType::Pyproject => formats::pyproject(&request.manifest_content, &mut flagged)?,
        ManifestType::UvLock => formats::uv_lock(&request.manifest_content, &mut flagged)?,
        ManifestType::Makefile => formats::makefile(&request.manifest_content, &mut flagged),
        ManifestType::GithubWorkflow => {
            formats::github_workflow(&request.manifest_content, &mut flagged)
        }
    }
    Ok(SupplyResult {
        risk_score: if flagged.is_empty() { RiskScore::Low } else { RiskScore::High },
        flagged_scripts: flagged,
        limitations: format!("Manifest heuristics only; low does not mean safe. No package source, transitive dependency or Python build backend inspection. OSV requires osv: true.{}", match (request.manifest_type, cargo_build_rs) {
            (ManifestType::Cargo,None) => " No sibling file context: implicit Cargo build.rs not checked.",
            (ManifestType::Cargo,Some(_)) => " Cargo build.rs presence supplied by the caller.",
            _ => "",
        }),
        advisories: Vec::new(),
        osv_scanned: false,
        osv_queries: 0,
    })
}

/// Runs the local heuristics, then optionally queries OSV.dev for exact pinned versions.
pub async fn audit_with_osv(
    client: &reqwest::Client,
    api_base: &str,
    request: SupplyRequest,
) -> Result<SupplyResult> {
    audit_online(client, api_base, DEFAULT_NPM_REGISTRY_URL, request).await
}

/// Local heuristics plus the OSV.dev and npm registry lookups the request opts into.
pub async fn audit_online(
    client: &reqwest::Client,
    api_base: &str,
    npm_registry: &str,
    request: SupplyRequest,
) -> Result<SupplyResult> {
    let mut result = audit(request.clone())?;
    if request.reputation {
        match request.manifest_type {
            ManifestType::Npm => {
                let outcome = reputation::npm_reputation(
                    client,
                    npm_registry,
                    &request.manifest_content,
                    chrono::Utc::now(),
                )
                .await?;
                if !outcome.flags.is_empty() {
                    result.risk_score = RiskScore::High;
                    result.flagged_scripts.extend(outcome.flags);
                }
                result.limitations.push_str(&format!(
                    " Reputation: {} npm registry lookups.{}",
                    outcome.queries, outcome.notes
                ));
            }
            _ => result
                .limitations
                .push_str(" Reputation checks support npm package.json only, so none were run."),
        }
    }
    if !request.osv {
        return Ok(result);
    }
    let outcome = osv_lookup(client, api_base, &request).await?;
    result.osv_scanned = true;
    result.osv_queries = outcome.queries;
    result.limitations.push_str(&outcome.notes);
    if !outcome.advisories.is_empty() {
        result.risk_score = RiskScore::High;
        for advisory in &outcome.advisories {
            result.flagged_scripts.push(advisory.flag());
        }
        result.limitations.push_str(
            " OSV advisories cover exact pinned versions only and are reported, not resolved.",
        );
    }
    result.advisories = outcome.advisories;
    Ok(result)
}

impl Advisory {
    pub fn flag(&self) -> String {
        format!(
            "osv {} {} {}: {} ({})",
            self.ecosystem, self.package, self.version, self.id, self.severity
        )
    }

    /// OpenSSF malicious-package reports, as opposed to vulnerabilities.
    pub fn is_malicious_package(&self) -> bool {
        self.id.starts_with("MAL-")
    }
}

/// Advisories for the manifest's exact pinned versions, without the local heuristics.
pub struct OsvOutcome {
    pub advisories: Vec<Advisory>,
    /// Pinned dependencies sent to OSV.dev.
    pub queries: usize,
    /// Limitation notes, each starting with a space.
    pub notes: String,
}

/// Queries OSV.dev for exact pinned versions. A failed query is an error, never a silent partial
/// result.
pub async fn osv_lookup(
    client: &reqwest::Client,
    api_base: &str,
    request: &SupplyRequest,
) -> Result<OsvOutcome> {
    let slots = tokio::sync::Semaphore::new(METADATA_CONCURRENCY);
    let mut outcome = osv_batch(client, api_base, request, &slots).await?;
    osv_details(client, api_base, &mut outcome, &slots).await?;
    Ok(outcome)
}

pub(super) async fn osv_batch(
    client: &reqwest::Client,
    api_base: &str,
    request: &SupplyRequest,
    slots: &tokio::sync::Semaphore,
) -> Result<OsvOutcome> {
    let (dependencies, skipped) = pinned_dependencies(request)?;
    let mut notes = String::new();
    let queries = dependencies.len().min(MAX_OSV_QUERIES);
    if skipped > 0 {
        notes.push_str(&format!(
            " OSV: {skipped} dependencies without an exact pinned version or a valid name were skipped."
        ));
    }
    if dependencies.is_empty() {
        notes.push_str(" OSV: no exact pinned versions were found, so no advisories were queried.");
        return Ok(OsvOutcome {
            advisories: Vec::new(),
            queries,
            notes,
        });
    }
    let limit = queries;
    if dependencies.len() > limit {
        notes.push_str(&format!(
            " OSV: queried the first {limit} of {} pinned dependencies.",
            dependencies.len()
        ));
    }
    let dependencies = &dependencies[..limit];
    let ids = {
        let _slot = slots.acquire().await?;
        query_batch(client, api_base, dependencies).await?
    };
    let mut advisories = Vec::new();
    for (dependency, ids) in dependencies.iter().zip(ids) {
        for id in ids {
            validate_advisory_id(&id)?;
            advisories.push(Advisory {
                ecosystem: dependency.ecosystem.into(),
                package: dependency.name.clone(),
                version: dependency.version.clone(),
                id,
                severity: "unknown".into(),
                summary: None,
            });
        }
    }
    advisories
        .sort_by(|a, b| (&a.package, &a.version, &a.id).cmp(&(&b.package, &b.version, &b.id)));
    advisories.dedup_by(|a, b| a.package == b.package && a.version == b.version && a.id == b.id);
    Ok(OsvOutcome {
        advisories,
        queries,
        notes,
    })
}

pub(super) async fn osv_details(
    client: &reqwest::Client,
    api_base: &str,
    outcome: &mut OsvOutcome,
    slots: &tokio::sync::Semaphore,
) -> Result<()> {
    let unique: std::collections::BTreeSet<_> =
        outcome.advisories.iter().map(|a| a.id.as_str()).collect();
    let mut details = std::collections::BTreeMap::new();
    let unique_count = unique.len();
    // Bound the detail fan-out in both count and time.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let pending: Vec<_> = unique
        .into_iter()
        .take(MAX_ADVISORY_LOOKUPS)
        .map(str::to_owned)
        .collect();
    let pending = pending
        .into_iter()
        .take_while(|_| std::time::Instant::now() < deadline);
    let mut lookups = stream::iter(pending)
        .map(|id| async move {
            let _slot = slots.acquire().await?;
            let detail = advisory_detail(client, api_base, &id).await?;
            Ok::<_, anyhow::Error>((id, detail))
        })
        .buffered(METADATA_CONCURRENCY);
    while let Some(result) = lookups.next().await {
        let (id, detail) = result?;
        details.insert(id, detail);
    }
    let unresolved = unique_count - details.len();
    for advisory in &mut outcome.advisories {
        if let Some(detail) = details.get(&advisory.id) {
            (advisory.severity, advisory.summary) = detail.clone();
        }
    }
    if unresolved > 0 {
        outcome.notes.push_str(&format!(
            " OSV: {unresolved} advisory IDs were not looked up within the {MAX_ADVISORY_LOOKUPS}-lookup or 30-second limit; their severity is unknown."
        ));
    }
    Ok(())
}

async fn query_batch(
    client: &reqwest::Client,
    api_base: &str,
    dependencies: &[Dependency],
) -> Result<Vec<Vec<String>>> {
    let queries: Vec<serde_json::Value> = dependencies
        .iter()
        .map(|dependency| {
            serde_json::json!({
                "package": {
                    "name": dependency.name,
                    "ecosystem": dependency.ecosystem,
                },
                "version": dependency.version,
            })
        })
        .collect();
    let response = client
        .post(format!("{api_base}/v1/querybatch"))
        .json(&serde_json::json!({ "queries": queries }))
        .timeout(std::time::Duration::from_secs(20))
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("OSV POST /v1/querybatch: network request failed"))?;
    let value = crate::gmi::response_json(response, "OSV POST /v1/querybatch")
        .await
        .map_err(osv_error)?;
    let results = value
        .get("results")
        .and_then(serde_json::Value::as_array)
        .context("OSV POST /v1/querybatch: response missing results")?;
    anyhow::ensure!(
        results.len() == dependencies.len(),
        "OSV POST /v1/querybatch: response does not match the query count"
    );
    Ok(results
        .iter()
        .map(|result| {
            result
                .get("vulns")
                .and_then(serde_json::Value::as_array)
                .map(|vulns| {
                    vulns
                        .iter()
                        .filter_map(|vuln| {
                            vuln.get("id")
                                .and_then(serde_json::Value::as_str)
                                .map(str::to_owned)
                        })
                        .collect()
                })
                .unwrap_or_default()
        })
        .collect())
}

fn validate_advisory_id(id: &str) -> Result<()> {
    anyhow::ensure!(
        !id.is_empty()
            && id.len() <= 64
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "OSV returned an invalid advisory id"
    );
    Ok(())
}

async fn advisory_detail(
    client: &reqwest::Client,
    api_base: &str,
    id: &str,
) -> Result<(String, Option<String>)> {
    let response = client
        .get(format!("{api_base}/v1/vulns/{id}"))
        .timeout(std::time::Duration::from_secs(20))
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("OSV GET /v1/vulns/{id}: network request failed"))?;
    let value = crate::gmi::response_json(response, "OSV GET /v1/vulns")
        .await
        .map_err(osv_error)?;
    let severity = value
        .pointer("/database_specific/severity")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            value
                .get("severity")
                .and_then(serde_json::Value::as_array)
                .and_then(|list| list.first())
                .and_then(|entry| entry.get("score"))
                .and_then(serde_json::Value::as_str)
        })
        .map(clean_text)
        .unwrap_or_else(|| "unknown".into());
    let summary = value
        .get("summary")
        .and_then(serde_json::Value::as_str)
        .map(clean_text);
    Ok((severity, summary))
}

fn osv_error(error: anyhow::Error) -> anyhow::Error {
    anyhow::anyhow!("{error}; rerun with osv: false for the local heuristics only")
}

fn clean_text(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(160)
        .collect()
}

/// Exact pinned dependencies in the manifest, plus a count of entries that could not be pinned.
fn pinned_dependencies(request: &SupplyRequest) -> Result<(Vec<Dependency>, usize)> {
    let mut dependencies = Vec::new();
    let mut skipped = 0usize;
    match request.manifest_type {
        ManifestType::Npm => {
            let manifest: serde_json::Value =
                serde_json::from_str(&request.manifest_content).context("invalid package.json")?;
            for key in [
                "dependencies",
                "devDependencies",
                "optionalDependencies",
                "peerDependencies",
            ] {
                let Some(entries) = manifest.get(key).and_then(serde_json::Value::as_object) else {
                    continue;
                };
                for (name, value) in entries {
                    match value.as_str() {
                        Some(version) if exact_semver(version) && valid_name(name) => {
                            dependencies.push(Dependency {
                                ecosystem: "npm",
                                name: name.clone(),
                                version: version.into(),
                            });
                        }
                        _ => skipped += 1,
                    }
                }
            }
        }
        ManifestType::Python => python_pins(
            request.manifest_content.lines(),
            &mut dependencies,
            &mut skipped,
        ),
        ManifestType::Cargo => {
            let manifest: toml::Value =
                toml::from_str(&request.manifest_content).context("invalid Cargo.toml")?;
            collect_cargo_dependencies(&manifest, &mut dependencies, &mut skipped);
            if let Some(workspace) = manifest.get("workspace") {
                collect_cargo_dependencies(workspace, &mut dependencies, &mut skipped);
            }
        }
        ManifestType::NpmLock => {
            formats::package_lock_pins(&request.manifest_content, &mut dependencies, &mut skipped)?
        }
        ManifestType::Pyproject => {
            formats::pyproject_pins(&request.manifest_content, &mut dependencies, &mut skipped)?
        }
        ManifestType::UvLock => {
            formats::uv_lock_pins(&request.manifest_content, &mut dependencies, &mut skipped)?
        }
        ManifestType::PnpmLock
        | ManifestType::YarnLock
        | ManifestType::Makefile
        | ManifestType::GithubWorkflow => {}
    }
    dependencies.sort();
    dependencies.dedup();
    Ok((dependencies, skipped))
}

/// Exact `==` pins from PEP 508 requirement lines.
fn python_pins<'a>(
    lines: impl IntoIterator<Item = &'a str>,
    dependencies: &mut Vec<Dependency>,
    skipped: &mut usize,
) {
    for line in lines {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('-') {
            continue;
        }
        let line = line.split(';').next().unwrap_or(line).trim();
        let Some((name, version)) = line.split_once("==") else {
            *skipped += 1;
            continue;
        };
        let Some(name) = python_requirement_name(name.trim()) else {
            *skipped += 1;
            continue;
        };
        let version = version.trim();
        if pinned_version(version) && valid_name(name) {
            dependencies.push(Dependency {
                ecosystem: "PyPI",
                name: normalize(&ManifestType::Python, name),
                version: version.into(),
            });
        } else {
            *skipped += 1;
        }
    }
}

fn collect_cargo_dependencies(
    table: &toml::Value,
    dependencies: &mut Vec<Dependency>,
    skipped: &mut usize,
) {
    let Some(table) = table.as_table() else {
        return;
    };
    for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
        let Some(entries) = table.get(key).and_then(toml::Value::as_table) else {
            continue;
        };
        for (alias, value) in entries {
            let (identity, version) = match value {
                toml::Value::String(version) => (alias.as_str(), Some(version.as_str())),
                toml::Value::Table(details) => {
                    // Local, forked and alternate-registry sources are not the registry release.
                    if ["path", "git", "registry"]
                        .iter()
                        .any(|key| details.contains_key(*key))
                    {
                        *skipped += 1;
                        continue;
                    }
                    let identity = details
                        .get("package")
                        .and_then(toml::Value::as_str)
                        .unwrap_or(alias);
                    (
                        identity,
                        details.get("version").and_then(toml::Value::as_str),
                    )
                }
                _ => {
                    *skipped += 1;
                    continue;
                }
            };
            let pinned = version
                .and_then(|version| version.trim().strip_prefix('='))
                .map(str::trim)
                .filter(|version| exact_semver(version));
            match pinned {
                Some(version) if valid_name(identity) => {
                    dependencies.push(Dependency {
                        ecosystem: "crates.io",
                        name: normalize(&ManifestType::Cargo, identity),
                        version: version.into(),
                    });
                }
                _ => *skipped += 1,
            }
        }
    }
    if let Some(targets) = table.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            collect_cargo_dependencies(target, dependencies, skipped);
        }
    }
}

/// A complete npm or Cargo version, not a partial range or wildcard.
fn exact_semver(version: &str) -> bool {
    let version = version.trim();
    if version.is_empty() || version.len() > 64 {
        return false;
    }
    let (core, suffix) = match version.find(['-', '+']) {
        Some(index) => (&version[..index], &version[index + 1..]),
        None => (version, ""),
    };
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

/// A complete Python `==` version; PEP 440 allows one or two numeric segments.
fn pinned_version(version: &str) -> bool {
    let version = version.trim();
    !version.is_empty()
        && version.len() <= 64
        && version.contains('.')
        && version.chars().next().is_some_and(|c| c.is_ascii_digit())
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 214
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b'@' | b'+')
        })
}

fn inspect_cargo(path: &str, value: &toml::Value, flags: &mut Vec<String>) {
    if path == "build-dependencies" || path.ends_with("/build-dependencies") {
        flags.push(format!("{path}: dependencies execute at build time"));
    }
    if let Some(table) = value.as_table() {
        for (key, value) in table {
            let path = format!("{path}/{key}");
            if matches!(key.as_str(), "git" | "path" | "registry") {
                flags.push(format!(
                    "{path}: alternate dependency source requires review"
                ));
            }
            inspect_cargo(&path, value, flags);
        }
    }
}

fn remote(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    [
        "http://",
        "https://",
        "git+",
        "git://",
        "github:",
        "file:",
        "../",
        "./",
        " @ ",
        "-e ",
        "--editable",
    ]
    .iter()
    .any(|needle| value.contains(needle))
}

fn dangerous(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    [
        "curl ",
        "wget ",
        "powershell",
        "invoke-webrequest",
        "eval(",
        "base64",
        "chmod +x",
        "child_process",
        "/dev/tcp",
    ]
    .iter()
    .any(|needle| value.contains(needle))
}

fn normalize(manifest_type: &ManifestType, name: &str) -> String {
    let name = name.trim().to_ascii_lowercase();
    match manifest_type {
        ManifestType::Npm
        | ManifestType::NpmLock
        | ManifestType::PnpmLock
        | ManifestType::YarnLock
        | ManifestType::Makefile
        | ManifestType::GithubWorkflow => name,
        ManifestType::Cargo => name.replace('_', "-"),
        ManifestType::Python | ManifestType::Pyproject | ManifestType::UvLock => name
            .split(['-', '_', '.'])
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("-"),
    }
}

type Catalog = Vec<(&'static str, Vec<char>)>;

fn catalog(kind: ManifestType, names: &[&'static str]) -> Catalog {
    names
        .iter()
        .map(|&name| (name, normalize(&kind, name).chars().collect::<Vec<_>>()))
        .filter(|(_, chars)| chars.len() >= 5)
        .collect()
}

/// Short names are skipped on both sides: at four characters or fewer, one edit lands on
/// too many unrelated real packages (`qs`/`ms`, `http`/`https`).
fn typosquat(manifest_type: &ManifestType, name: &str) -> Option<&'static str> {
    static NPM: LazyLock<Catalog> = LazyLock::new(|| catalog(ManifestType::Npm, POPULAR_NPM));
    static PYPI: LazyLock<Catalog> = LazyLock::new(|| catalog(ManifestType::Python, POPULAR_PYPI));
    static CRATES: LazyLock<Catalog> =
        LazyLock::new(|| catalog(ManifestType::Cargo, POPULAR_CRATES));
    let popular = match manifest_type {
        ManifestType::Npm => &*NPM,
        ManifestType::Python => &*PYPI,
        ManifestType::Cargo => &*CRATES,
        _ => return None,
    };
    let name = normalize(manifest_type, name);
    let len = name.chars().count();
    if len < 5 || !popular.iter().any(|(_, s)| s.len().abs_diff(len) <= 1) {
        return None;
    }
    let name: Vec<_> = name.chars().collect();
    // An exact match anywhere outranks even the first near match in catalog order.
    let mut candidate = None;
    for (original, known) in popular {
        if *known == name {
            return None;
        }
        if candidate.is_none() && one_edit_apart(&name, known) {
            candidate = Some(*original);
        }
    }
    candidate
}

/// One substitution, insertion, deletion, or adjacent transposition.
fn one_edit_apart(a: &[char], b: &[char]) -> bool {
    if a.len() == b.len() {
        let mut diff = (0..a.len()).filter(|&i| a[i] != b[i]);
        return match (diff.next(), diff.next(), diff.next()) {
            (Some(_), None, _) => true,
            (Some(i), Some(j), None) => j == i + 1 && a[i] == b[j] && a[j] == b[i],
            _ => false,
        };
    }
    let (long, short) = if a.len() > b.len() { (a, b) } else { (b, a) };
    if long.len() - short.len() != 1 {
        return false;
    }
    let i = (0..short.len())
        .find(|&i| long[i] != short[i])
        .unwrap_or(short.len());
    long[i + 1..] == short[i..]
}

fn cargo_dependencies(manifest: &toml::Value) -> Vec<(String, String)> {
    const KINDS: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];
    let mut tables: Vec<(String, &toml::Value)> = KINDS
        .iter()
        .filter_map(|kind| manifest.get(*kind).map(|t| (kind.to_string(), t)))
        .collect();
    if let Some(t) = manifest
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
    {
        tables.push(("workspace/dependencies".into(), t));
    }
    if let Some(targets) = manifest.get("target").and_then(|t| t.as_table()) {
        for (cfg, target) in targets {
            for kind in KINDS {
                if let Some(t) = target.get(kind) {
                    tables.push((format!("target/{cfg}/{kind}"), t));
                }
            }
        }
    }
    let mut names = Vec::new();
    for (path, table) in tables {
        for (key, value) in table.as_table().into_iter().flatten() {
            // `package = "..."` renames a dependency; the registry fetches that crate.
            let name = value.get("package").and_then(|p| p.as_str()).unwrap_or(key);
            names.push((format!("{path}/{key}"), name.to_string()));
        }
    }
    names
}

fn python_requirement_name(line: &str) -> Option<&str> {
    let end = line
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .unwrap_or(line.len());
    (end > 0).then(|| &line[..end])
}

const POPULAR_NPM: &[&str] = &[
    "lodash",
    "react",
    "react-dom",
    "react-is",
    "preact",
    "express",
    "axios",
    "chalk",
    "commander",
    "debug",
    "moment",
    "request",
    "async",
    "bluebird",
    "underscore",
    "classnames",
    "prop-types",
    "webpack",
    "webpack-cli",
    "typescript",
    "babel-core",
    "@babel/core",
    "eslint",
    "tslint",
    "prettier",
    "jest",
    "mocha",
    "chai",
    "angular",
    "jquery",
    "rxjs",
    "tslib",
    "yargs",
    "minimist",
    "rimraf",
    "mkdirp",
    "fs-extra",
    "body-parser",
    "dotenv",
    "jsonwebtoken",
    "bcrypt",
    "bcryptjs",
    "mongoose",
    "mongodb",
    "mysql",
    "mysql2",
    "redis",
    "ioredis",
    "socket.io",
    "node-fetch",
    "cross-env",
    "cross-spawn",
    "nodemon",
    "colors",
    "color",
    "semver",
    "inquirer",
    "eventemitter3",
    "core-js",
    "regenerator-runtime",
    "svelte",
    "rollup",
    "esbuild",
    "parcel",
    "gulp",
    "grunt",
    "karma",
    "sinon",
    "supertest",
    "cheerio",
    "puppeteer",
    "playwright",
    "electron",
    "ramda",
    "immutable",
    "redux",
    "react-redux",
    "react-router",
    "react-router-dom",
    "styled-components",
    "tailwindcss",
    "postcss",
    "autoprefixer",
    "chart.js",
    "dayjs",
    "date-fns",
    "luxon",
    "validator",
    "handlebars",
    "mustache",
    "marked",
    "highlight.js",
    "nanoid",
    "shortid",
    "crypto-js",
    "js-yaml",
    "xml2js",
    "form-data",
    "multer",
    "morgan",
    "winston",
    "helmet",
    "passport",
    "sequelize",
    "typeorm",
    "prisma",
    "graphql",
    "apollo-server",
    "firebase",
    "aws-sdk",
    "stripe",
    "twilio",
    "discord.js",
    "openai",
    "react-native",
    "expo",
    "ts-node",
    "@types/node",
    "@types/react",
    "vitest",
    "cypress",
    "husky",
    "lint-staged",
    "concurrently",
    "npm-run-all",
    "http-proxy",
    "http-server",
    "execa",
    "shelljs",
    "chokidar",
    "through2",
    "readable-stream",
    "safe-buffer",
    "string-width",
    "strip-ansi",
    "ansi-regex",
    "ansi-styles",
    "supports-color",
    "escape-string-regexp",
    "picocolors",
    "kleur",
    "archiver",
    "sharp",
    "canvas",
    "event-stream",
    "ua-parser-js",
    "node-ipc",
    "faker",
    "@faker-js/faker",
    "left-pad",
    "is-number",
    "lerna",
    "turbo",
    "next",
    "nuxt",
    "vite",
    "uuid",
    "glob",
    "cors",
    "zod",
    "three",
    "d3",
];

const POPULAR_PYPI: &[&str] = &[
    "requests",
    "numpy",
    "pandas",
    "scipy",
    "matplotlib",
    "seaborn",
    "scikit-learn",
    "tensorflow",
    "torch",
    "torchvision",
    "keras",
    "flask",
    "django",
    "fastapi",
    "uvicorn",
    "gunicorn",
    "celery",
    "redis",
    "boto3",
    "botocore",
    "s3transfer",
    "urllib3",
    "certifi",
    "charset-normalizer",
    "chardet",
    "setuptools",
    "wheel",
    "packaging",
    "pyparsing",
    "attrs",
    "click",
    "jinja2",
    "markupsafe",
    "werkzeug",
    "itsdangerous",
    "pyyaml",
    "pyaml",
    "python-dateutil",
    "tzdata",
    "typing-extensions",
    "pydantic",
    "sqlalchemy",
    "alembic",
    "psycopg",
    "psycopg2",
    "psycopg2-binary",
    "pymysql",
    "pymssql",
    "mysqlclient",
    "pymongo",
    "beautifulsoup4",
    "html5lib",
    "selenium",
    "scrapy",
    "pillow",
    "opencv-python",
    "pytest",
    "pytest-cov",
    "coverage",
    "black",
    "flake8",
    "pylint",
    "isort",
    "pre-commit",
    "virtualenv",
    "poetry",
    "aiohttp",
    "httplib2",
    "requests-oauthlib",
    "oauthlib",
    "cryptography",
    "pyjwt",
    "paramiko",
    "bcrypt",
    "pynacl",
    "pycparser",
    "protobuf",
    "grpcio",
    "google-auth",
    "google-api-core",
    "openai",
    "anthropic",
    "langchain",
    "transformers",
    "tokenizers",
    "huggingface-hub",
    "datasets",
    "colorama",
    "termcolor",
    "tabulate",
    "docker",
    "kubernetes",
    "ansible",
    "fabric",
    "invoke",
    "jsonschema",
    "simplejson",
    "orjson",
    "msgpack",
    "tomli",
    "tomlkit",
    "python-dotenv",
    "marshmallow",
    "arrow",
    "pendulum",
    "networkx",
    "sympy",
    "nltk",
    "spacy",
    "gensim",
    "xgboost",
    "lightgbm",
    "catboost",
    "plotly",
    "streamlit",
    "gradio",
    "jupyter",
    "notebook",
    "ipython",
    "ipykernel",
    "tornado",
    "twisted",
    "gevent",
    "greenlet",
    "eventlet",
    "websocket-client",
    "websockets",
    "pyserial",
    "psutil",
    "filelock",
    "platformdirs",
    "distlib",
    "pyarrow",
    "polars",
    "numba",
    "statsmodels",
    "openpyxl",
    "xlsxwriter",
    "reportlab",
    "pypdf",
    "pypdf2",
    "markdown",
    "mistune",
    "pygments",
    "sphinx",
    "docutils",
    "babel",
    "faker",
    "factory-boy",
    "responses",
    "freezegun",
    "hypothesis",
    "decorator",
    "deprecated",
    "tenacity",
    "backoff",
    "cachetools",
    "more-itertools",
    "pluggy",
    "iniconfig",
    "exceptiongroup",
    "importlib-metadata",
    "jmespath",
    "pyasn1",
    "loguru",
    "structlog",
    "sentry-sdk",
    "httpx",
    "httpcore",
    "anyio",
    "sniffio",
    "starlette",
    "ruff",
    "mypy",
    "six",
    "idna",
    "rich",
    "tqdm",
    "toml",
    "mock",
    "lxml",
];

const POPULAR_CRATES: &[&str] = &[
    "serde",
    "serde_json",
    "serde_derive",
    "serde_yaml",
    "serde_with",
    "tokio",
    "tokio-util",
    "tokio-stream",
    "tokio-tungstenite",
    "tungstenite",
    "regex",
    "clap",
    "anyhow",
    "thiserror",
    "env_logger",
    "tracing",
    "tracing-subscriber",
    "futures",
    "futures-util",
    "futures-core",
    "async-trait",
    "async-std",
    "async-stream",
    "reqwest",
    "hyper",
    "axum",
    "actix-web",
    "warp",
    "rocket",
    "tower",
    "tower-http",
    "bytes",
    "chrono",
    "lazy_static",
    "once_cell",
    "itertools",
    "rayon",
    "crossbeam",
    "parking_lot",
    "cfg-if",
    "bitflags",
    "quote",
    "proc-macro2",
    "base64",
    "rustls",
    "openssl",
    "native-tls",
    "percent-encoding",
    "bincode",
    "prost",
    "tonic",
    "diesel",
    "rusqlite",
    "mongodb",
    "tempfile",
    "walkdir",
    "directories",
    "indicatif",
    "colored",
    "termcolor",
    "crossterm",
    "ratatui",
    "structopt",
    "num-traits",
    "ndarray",
    "image",
    "flate2",
    "memchr",
    "smallvec",
    "indexmap",
    "hashbrown",
    "dashmap",
    "arc-swap",
    "socket2",
    "pin-project",
    "pin-project-lite",
    "semver",
    "wasm-bindgen",
    "web-sys",
    "getrandom",
    "criterion",
    "proptest",
    "quickcheck",
    "mockall",
    "assert_cmd",
    "predicates",
    "color-eyre",
    "miette",
    "schemars",
    "strum",
    "derive_more",
    "humantime",
    "sysinfo",
    "notify",
    "signal-hook",
    "ctrlc",
    "jsonwebtoken",
    "argon2",
    "bcrypt",
    "aes-gcm",
    "ed25519-dalek",
    "curve25519-dalek",
    "wiremock",
    "rust_decimal",
    "which",
    "shlex",
    "sqlx",
    "redis",
    "rand",
    "time",
    "uuid",
    "log",
    "syn",
    "http",
    "url",
    "toml",
    "sha2",
    "hex",
    "ring",
    "libc",
    "nom",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(manifest_type: ManifestType, manifest_content: &str) -> Vec<String> {
        audit(SupplyRequest {
            manifest_type,
            manifest_content: manifest_content.into(),
            osv: false,
            cargo_build_rs: None,
            reputation: false,
        })
        .unwrap()
        .flagged_scripts
    }

    #[test]
    fn lookup_matches_catalog_order_and_unicode_edit_rules() {
        for (kind, popular) in [
            (ManifestType::Npm, POPULAR_NPM),
            (ManifestType::Python, POPULAR_PYPI),
            (ManifestType::Cargo, POPULAR_CRATES),
        ] {
            for name in popular {
                assert_eq!(typosquat(&kind, name), None);
                let canonical = normalize(&kind, name);
                if canonical.chars().count() >= 5 {
                    let expected = popular
                        .iter()
                        .copied()
                        .find(|known| normalize(&kind, known) == canonical);
                    assert_eq!(typosquat(&kind, &format!("é{name}")), expected);
                }
            }
        }
        assert_eq!(
            typosquat(&ManifestType::Python, "REQ_..UESTS"),
            Some("requests")
        );
        assert_eq!(typosquat(&ManifestType::Npm, "éodash"), Some("lodash"));
        assert_eq!(typosquat(&ManifestType::Npm, &"x".repeat(100_000)), None);
    }

    #[test]
    fn flags_one_edit_typosquats() {
        for (kind, name, target) in [
            (ManifestType::Npm, "lodahs", "lodash"),
            (ManifestType::Npm, "crossenv", "cross-env"),
            (ManifestType::Npm, "electorn", "electron"),
            (ManifestType::Npm, "axois", "axios"),
            (ManifestType::Python, "reqeusts", "requests"),
            (ManifestType::Python, "python3-dateutil", "python-dateutil"),
            (ManifestType::Python, "djanga", "django"),
            (ManifestType::Cargo, "serde_jsom", "serde_json"),
            (ManifestType::Cargo, "rustdecimal", "rust_decimal"),
            (ManifestType::Cargo, "tokoi", "tokio"),
        ] {
            assert_eq!(typosquat(&kind, name), Some(target), "{name}");
        }
        let npm = flags(
            ManifestType::Npm,
            r#"{"dependencies":{"lodahs":"^4.17.21"}}"#,
        );
        assert_eq!(
            npm,
            ["dependencies/lodahs: possible typosquat of popular package `lodash`; confirm the name"]
        );
        let python = flags(ManifestType::Python, "# deps\nreqeusts==2.31.0\nflask>=3\n");
        assert_eq!(
            python,
            ["requirements.txt line 2: `reqeusts` is a possible typosquat of popular package `requests`; confirm the name"]
        );
        let cargo = flags(
            ManifestType::Cargo,
            "[dependencies]\njson = { package = \"serde_jsom\", version = \"1\" }\n",
        );
        assert_eq!(
            cargo,
            ["dependencies/json: `serde_jsom` is a possible typosquat of popular crate `serde_json`; confirm the name"]
        );
    }

    #[test]
    fn legitimate_look_alikes_and_short_names_are_not_flagged() {
        for (kind, name) in [
            (ManifestType::Npm, "preact"),
            (ManifestType::Npm, "tslint"),
            (ManifestType::Npm, "colors"),
            (ManifestType::Npm, "react-dom"),
            (ManifestType::Npm, "globs"),
            (ManifestType::Npm, "my-internal-tool"),
            (ManifestType::Python, "pyaml"),
            (ManifestType::Python, "psycopg"),
            (ManifestType::Python, "pymssql"),
            (ManifestType::Python, "pypdf"),
            (ManifestType::Python, "Jinja2"),
            (ManifestType::Python, "python_dateutil"),
            (ManifestType::Python, "typing.extensions"),
            (ManifestType::Cargo, "serde-json"),
            (ManifestType::Cargo, "tower_http"),
            (ManifestType::Cargo, "https"),
            (ManifestType::Cargo, "tokio-util"),
        ] {
            assert_eq!(typosquat(&kind, name), None, "{name}");
        }
        assert!(flags(
            ManifestType::Npm,
            r#"{"dependencies":{"react":"18","preact":"10","qs":"6"},"devDependencies":{"tslint":"6"}}"#
        )
        .is_empty());
        assert!(flags(ManifestType::Python, "requests==2.31\nnumpy>=1.26\npyaml\n").is_empty());
        assert!(flags(
            ManifestType::Cargo,
            "[dependencies]\nserde = \"1\"\ntokio = { version = \"1\" }\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n"
        )
        .is_empty());
    }

    #[test]
    fn pinned_dependencies_collect_exact_versions_only() {
        let request = |kind, content: &str| SupplyRequest {
            manifest_type: kind,
            manifest_content: content.into(),
            osv: true,
            cargo_build_rs: None,
            reputation: false,
        };
        let (npm, skipped) = pinned_dependencies(&request(
            ManifestType::Npm,
            r#"{"dependencies":{"lodash":"4.17.20","react":"^18.2.0","x":"latest",
                    "partial":"4.17","wildcard":"4.17.x"},
                "devDependencies":{"@types/node":"20.1.0","local":"file:../local"}}"#,
        ))
        .unwrap();
        assert_eq!(
            npm,
            [
                Dependency {
                    ecosystem: "npm",
                    name: "@types/node".into(),
                    version: "20.1.0".into()
                },
                Dependency {
                    ecosystem: "npm",
                    name: "lodash".into(),
                    version: "4.17.20".into()
                }
            ]
        );
        assert_eq!(skipped, 5);

        let (python, skipped) = pinned_dependencies(&request(
            ManifestType::Python,
            "# comment\nrequests[socks]==2.32.0\nflask>=3.0.0\nnumpy==1.26.*\n-r other.txt\npytz==2024.1 ; python_version > '3.8'\n",
        ))
        .unwrap();
        assert_eq!(
            python,
            [
                Dependency {
                    ecosystem: "PyPI",
                    name: "pytz".into(),
                    version: "2024.1".into()
                },
                Dependency {
                    ecosystem: "PyPI",
                    name: "requests".into(),
                    version: "2.32.0".into()
                }
            ]
        );
        assert_eq!(skipped, 2);

        let (cargo, skipped) = pinned_dependencies(&request(
            ManifestType::Cargo,
            "[dependencies]\nserde = \"=1.0.200\"\ntokio = { version = \"=1.38.0\" }\nlog = \"1\"\ninline = { path = \"../inline\" }\nlegacy = { package = \"time\", version = \"=0.1.44\" }\nforked = { git = \"https://example.invalid/forked\", version = \"=1.0.0\" }\nlocal = { path = \"../local\", version = \"=2.0.0\" }\ncustom = { registry = \"internal\", version = \"=3.0.0\" }\n[target.'cfg(unix)'.dependencies]\nlibc = \"=0.2.155\"\n[workspace.dependencies]\nanyhow = \"=1.0.86\"\n",
        ))
        .unwrap();
        assert_eq!(
            cargo,
            [
                Dependency {
                    ecosystem: "crates.io",
                    name: "anyhow".into(),
                    version: "1.0.86".into()
                },
                Dependency {
                    ecosystem: "crates.io",
                    name: "libc".into(),
                    version: "0.2.155".into()
                },
                Dependency {
                    ecosystem: "crates.io",
                    name: "serde".into(),
                    version: "1.0.200".into()
                },
                Dependency {
                    ecosystem: "crates.io",
                    name: "time".into(),
                    version: "0.1.44".into()
                },
                Dependency {
                    ecosystem: "crates.io",
                    name: "tokio".into(),
                    version: "1.38.0".into()
                }
            ]
        );
        assert_eq!(skipped, 5);
    }

    #[test]
    fn version_filters_match_each_ecosystem() {
        for version in ["1.2.3", "0.27.0", "1.2.3-rc.1", "1.2.3+build.5"] {
            assert!(exact_semver(version), "{version}");
        }
        for version in [
            "4.17",
            "4.17.x",
            "^1.2.3",
            "~1.2",
            ">=1.0",
            "1.*",
            "",
            "latest",
            "1.2.3 || 2.0.0",
        ] {
            assert!(!exact_semver(version), "{version}");
        }
        for version in ["2024.1", "1.0", "2.32.0"] {
            assert!(pinned_version(version), "{version}");
        }
        for version in ["^1.2.3", "1.2.*", ">=1.0", "", "latest"] {
            assert!(!pinned_version(version), "{version}");
        }
    }

    #[test]
    fn edit_distance_rules() {
        let one_edit_apart = |a: &str, b: &str| {
            super::one_edit_apart(
                &a.chars().collect::<Vec<_>>(),
                &b.chars().collect::<Vec<_>>(),
            )
        };
        assert!(one_edit_apart("lodash", "lodahs"));
        assert!(one_edit_apart("express", "expres"));
        assert!(one_edit_apart("express", "expresss"));
        assert!(one_edit_apart("chalk", "chalc"));
        assert!(!one_edit_apart("lodash", "lodash"));
        assert!(!one_edit_apart("lodash", "ldoahs"));
        assert!(!one_edit_apart("react", "redux"));
    }

    #[test]
    fn supply_request_rejects_unknown_fields_and_accepts_cargo_build_rs() {
        let unknown = r#"{"manifest_type":"npm","manifest_content":"{}","osvv":true}"#;
        assert!(serde_json::from_str::<SupplyRequest>(unknown).is_err());

        let with_ctx: SupplyRequest = serde_json::from_str(
            r#"{"manifest_type":"cargo","manifest_content":"[package]\nname=\"demo\"\n","cargo_build_rs":true}"#,
        )
        .unwrap();
        let res = audit(with_ctx).unwrap();
        assert!(matches!(res.risk_score, RiskScore::High));
        assert!(res
            .flagged_scripts
            .iter()
            .any(|flag| flag.contains("implicit Cargo build.rs")));
    }
}
