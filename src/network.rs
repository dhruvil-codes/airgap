//! Per-run egress policy for sandbox backends.

use anyhow::{ensure, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};

/// Network access for one sandbox run: `"open"` (default), `"none"`, or
/// `{"allow": ["registry.npmjs.org", "*.github.com"]}`. A backend that cannot enforce the
/// requested policy fails the call instead of running with open network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum NetworkPolicy {
    Mode(NetworkMode),
    Allow(NetworkAllowlist),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    Open,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkAllowlist {
    /// Destinations the sandbox may reach: hostnames, `*.` wildcard domains, IP addresses or
    /// CIDR blocks. At most 64 entries.
    pub allow: Vec<String>,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self::Mode(NetworkMode::Open)
    }
}

impl NetworkPolicy {
    pub fn is_open(&self) -> bool {
        matches!(self, Self::Mode(NetworkMode::Open))
    }

    pub fn describe(&self) -> String {
        match self {
            Self::Mode(NetworkMode::Open) => "open".into(),
            Self::Mode(NetworkMode::None) => "none".into(),
            Self::Allow(list) => format!("allowlist of {} destination(s)", list.allow.len()),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if let Self::Allow(list) = self {
            ensure!(
                !list.allow.is_empty() && list.allow.len() <= 64,
                "network.allow must contain 1 to 64 destinations"
            );
            for entry in &list.allow {
                ensure!(
                    valid_destination(entry),
                    "network.allow entries must be hostnames, wildcard domains, IP addresses or CIDR blocks"
                );
            }
        }
        Ok(())
    }
}

fn valid_destination(entry: &str) -> bool {
    !entry.is_empty()
        && entry.len() <= 253
        && !entry.starts_with('-')
        && !entry.starts_with('.')
        && !entry.ends_with('.')
        && !entry.contains("..")
        && !entry.contains("://")
        && entry
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'/' | b'*' | b':'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(value: &str) -> NetworkPolicy {
        serde_json::from_str(value).unwrap()
    }

    #[test]
    fn parses_modes_and_allowlists() {
        assert_eq!(parse("\"open\""), NetworkPolicy::default());
        assert_eq!(parse("\"none\""), NetworkPolicy::Mode(NetworkMode::None));
        assert_eq!(
            parse(r#"{"allow":["registry.npmjs.org","*.github.com","10.0.0.0/8"]}"#),
            NetworkPolicy::Allow(NetworkAllowlist {
                allow: vec![
                    "registry.npmjs.org".into(),
                    "*.github.com".into(),
                    "10.0.0.0/8".into()
                ]
            })
        );
        assert!(serde_json::from_str::<NetworkPolicy>("\"blocked\"").is_err());
        assert!(serde_json::from_str::<NetworkPolicy>(r#"{"allow":[],"deny":[]}"#).is_err());
    }

    #[test]
    fn rejects_unsafe_or_unbounded_destinations() {
        for entry in [
            "",
            "-oops",
            ".example.com",
            "example..com",
            "https://example.com",
        ] {
            assert!(!valid_destination(entry), "{entry}");
        }
        assert!(NetworkPolicy::Allow(NetworkAllowlist { allow: vec![] })
            .validate()
            .is_err());
        assert!(NetworkPolicy::Allow(NetworkAllowlist {
            allow: (0..65)
                .map(|index| format!("host{index}.example"))
                .collect()
        })
        .validate()
        .is_err());
        assert!(parse(r#"{"allow":["registry.npmjs.org"]}"#)
            .validate()
            .is_ok());
    }

    #[test]
    fn describes_each_policy() {
        assert_eq!(parse("\"open\"").describe(), "open");
        assert_eq!(parse("\"none\"").describe(), "none");
        assert_eq!(
            parse(r#"{"allow":["a.example","b.example"]}"#).describe(),
            "allowlist of 2 destination(s)"
        );
    }
}
