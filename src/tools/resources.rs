//! Read-only MCP resources exposing airgap server status, active kept sandboxes, effective
//! security policy and recent local audit log entries. None of these resources ever expose raw
//! credentials or other tenants' state.

use rmcp::{
    model::{
        ListResourcesResult, ReadResourceResponse, ReadResourceResult, Resource, ResourceContents,
    },
    ErrorData as McpError,
};
use serde_json::{json, Value};

use crate::{
    audit_log,
    gmi::agentbox::MAX_KEPT_PER_OWNER,
    tools::{config_tool, RequestScope},
};

pub const URI_STATUS: &str = "airgap://status";
pub const URI_SANDBOXES: &str = "airgap://sandboxes";
pub const URI_POLICY: &str = "airgap://policy";
pub const URI_AUDIT_RECENT: &str = "airgap://audit/recent";
const RECENT_AUDIT_LIMIT: usize = 20;

/// Returns the static catalog of read-only airgap resources available to this caller.
///
/// `airgap://audit/recent` reads `~/.airgap/audit.jsonl` from the local host, so it is only
/// exposed to local stdio callers (`allow_local == true`) and hidden from remote HTTP tenants.
pub(super) fn list(allow_local: bool) -> ListResourcesResult {
    let mut items = vec![
        Resource::new(URI_STATUS, "status")
            .with_title("Airgap server status")
            .with_description(
                "Current airgap version, active backend, readiness, honeypot status, key presence booleans (no secret values), active model and timeout.",
            )
            .with_mime_type("application/json"),
        Resource::new(URI_SANDBOXES, "sandboxes")
            .with_title("Active kept sandboxes")
            .with_description(
                "Kept sandboxes currently open for this caller, with image, egress policy, idle/lifetime countdowns and busy state.",
            )
            .with_mime_type("application/json"),
        Resource::new(URI_POLICY, "policy")
            .with_title("Effective security policy")
            .with_description(
                "Merged system and repository airgap policy: allowed backends, default/max network level, signed-receipt requirement, supply-severity gate, max timeout and monthly budget cap.",
            )
            .with_mime_type("application/json"),
    ];
    if allow_local {
        items.push(
            Resource::new(URI_AUDIT_RECENT, "audit_recent")
                .with_title("Recent audit log entries")
                .with_description(
                    "Up to 20 most recent redacted entries from the local hash-chained audit log (~/.airgap/audit.jsonl). Local stdio callers only.",
                )
                .with_mime_type("application/json"),
        );
    }
    ListResourcesResult::with_all_items(items)
}

pub(super) fn read(uri: &str, scope: &RequestScope) -> Result<ReadResourceResponse, McpError> {
    let payload = match uri {
        URI_STATUS => {
            let check = config_tool::check(
                &scope.config,
                scope.agentbox.honeytokens(),
                &scope.settings(),
            );
            serde_json::to_value(check)
                .map_err(|err| McpError::internal_error(err.to_string(), None))?
        }
        URI_SANDBOXES => {
            let sandboxes = scope.agentbox.list_kept();
            json!({
                "count": sandboxes.len(),
                "max_per_owner": MAX_KEPT_PER_OWNER,
                "sandboxes": sandboxes,
            })
        }
        URI_POLICY => policy_json(scope),
        URI_AUDIT_RECENT => {
            if !scope.allow_local_snapshots {
                return Err(McpError::invalid_params(
                    "airgap://audit/recent is available only to local stdio callers",
                    None,
                ));
            }
            let recent = audit_log::recent_entries(RECENT_AUDIT_LIMIT)
                .map_err(|err| McpError::internal_error(err.to_string(), None))?;
            serde_json::to_value(recent)
                .map_err(|err| McpError::internal_error(err.to_string(), None))?
        }
        _ => {
            return Err(McpError::resource_not_found(
                format!("unknown resource URI: {uri}"),
                None,
            ));
        }
    };

    let text = serde_json::to_string_pretty(&payload)
        .map_err(|err| McpError::internal_error(err.to_string(), None))?;
    let contents = ResourceContents::text(text, uri).with_mime_type("application/json");
    Ok(ReadResourceResult::new(vec![contents]).into())
}

fn policy_json(scope: &RequestScope) -> Value {
    let policy = &scope.config.policy;
    let allowed_backends: Option<Vec<&str>> = policy
        .allowed_backends
        .as_ref()
        .map(|list| list.iter().map(|b| b.name()).collect());
    let network_default = policy.network_default.map(|mode| match mode {
        crate::network::NetworkMode::Open => "open",
        crate::network::NetworkMode::None => "none",
    });
    let mut obj = json!({
        "allowed_backends": allowed_backends,
        "network_default": network_default,
        "network_max": policy.network_max.map(|level| level.name()),
        "require_signed_receipts": policy.require_signed_receipts,
        "block_on_supply_severity": policy.block_on_supply_severity.map(|sev| sev.name()),
        "max_timeout_seconds": policy.max_timeout_seconds,
        "monthly_budget_usd": scope.config.monthly_budget_usd,
        "allow_private_egress": crate::network::private_egress_allowed(),
    });
    if scope.allow_local_snapshots {
        let sources: Vec<String> = policy
            .sources
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        obj["sources"] = json!(sources);
    }
    obj
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        path::PathBuf,
        sync::{Arc, RwLock},
    };

    use rmcp::model::ReadResourceResponse;

    use super::*;
    use crate::{
        config::Config,
        gmi::{agentbox::AgentBox, http_client, maas::Maas},
        network::NetworkMode,
        policy::{NetworkLevel, Policy, Severity},
        tools::config_tool::RuntimeConfig,
    };

    fn test_scope(allow_local_snapshots: bool) -> RequestScope {
        let mut config = Config::from_values(BTreeMap::new()).unwrap();
        config.policy = Policy {
            allowed_backends: Some(vec![crate::config::Backend::E2b]),
            network_default: Some(NetworkMode::None),
            network_max: Some(NetworkLevel::Allowlist),
            require_signed_receipts: true,
            block_on_supply_severity: Some(Severity::High),
            max_timeout_seconds: Some(300),
            monthly_budget_usd: Some(25.0),
            sources: vec![PathBuf::from("/etc/airgap/policy.toml")],
        };
        config.monthly_budget_usd = Some(25.0);
        let config = Arc::new(config);
        let client = http_client().unwrap();
        RequestScope {
            config: config.clone(),
            agentbox: AgentBox::new(client.clone(), config.clone()),
            maas: Maas::new(client, config.clone()),
            github_token: None,
            runtime: Arc::new(RwLock::new(RuntimeConfig {
                model: config.model.clone(),
                timeout_seconds: config.timeout_seconds,
            })),
            allow_local_snapshots,
        }
    }

    fn read_json(uri: &str, scope: &RequestScope) -> Value {
        let ReadResourceResponse::Complete(res) = read(uri, scope).unwrap() else {
            panic!("expected complete resource response");
        };
        assert_eq!(res.contents.len(), 1);
        match &res.contents[0] {
            ResourceContents::TextResourceContents {
                uri: out_uri,
                mime_type,
                text,
                ..
            } => {
                assert_eq!(out_uri, uri);
                assert_eq!(mime_type.as_deref(), Some("application/json"));
                serde_json::from_str(text).unwrap()
            }
            _ => panic!("expected text resource contents"),
        }
    }

    #[test]
    fn resource_catalog_hides_local_audit_log_over_remote_http() {
        let local = list(true);
        let uris: Vec<&str> = local.resources.iter().map(|r| r.uri.as_str()).collect();
        assert_eq!(
            uris,
            vec![URI_STATUS, URI_SANDBOXES, URI_POLICY, URI_AUDIT_RECENT]
        );

        let remote = list(false);
        let remote_uris: Vec<&str> = remote.resources.iter().map(|r| r.uri.as_str()).collect();
        assert_eq!(remote_uris, vec![URI_STATUS, URI_SANDBOXES, URI_POLICY]);
    }

    #[test]
    fn policy_and_status_and_sandboxes_render_without_leaking_local_paths_remotely() {
        let local_scope = test_scope(true);
        let status = read_json(URI_STATUS, &local_scope);
        assert_eq!(status["active_backend"], "agentbox");

        let sandboxes = read_json(URI_SANDBOXES, &local_scope);
        assert_eq!(sandboxes["count"], 0);
        assert_eq!(sandboxes["max_per_owner"], MAX_KEPT_PER_OWNER);

        let local_policy = read_json(URI_POLICY, &local_scope);
        assert_eq!(local_policy["allowed_backends"], json!(["e2b"]));
        assert_eq!(local_policy["network_default"], "none");
        assert_eq!(local_policy["network_max"], "allowlist");
        assert_eq!(local_policy["require_signed_receipts"], true);
        assert_eq!(local_policy["block_on_supply_severity"], "high");
        assert_eq!(local_policy["max_timeout_seconds"], 300);
        assert_eq!(local_policy["monthly_budget_usd"], 25.0);
        assert_eq!(local_policy["sources"], json!(["/etc/airgap/policy.toml"]));

        let remote_scope = test_scope(false);
        let remote_policy = read_json(URI_POLICY, &remote_scope);
        assert!(remote_policy.get("sources").is_none());

        assert!(read(URI_AUDIT_RECENT, &remote_scope).is_err());
        assert!(read("airgap://does-not-exist", &local_scope).is_err());
    }
}
