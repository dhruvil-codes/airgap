//! Per-run egress policy for sandbox backends.

use anyhow::{ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};

/// Network access for one sandbox run: `"open"` (default), `"none"`, or
/// `{"allow": ["preset:npm", "*.github.com"]}`. A backend that cannot enforce the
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
    /// Destinations the sandbox may reach: hostnames, `*.` wildcard domains, IP addresses, CIDR
    /// blocks, or registry presets (preset:npm, preset:pypi, preset:cargo, preset:github,
    /// preset:go, preset:rubygems). At most 64 entries, also after presets expand.
    pub allow: Vec<String>,
}

/// `preset:<name>` allowlist entries and the registry hostnames each one expands to.
pub const PRESETS: [(&str, &[&str]); 6] = [
    ("npm", &["registry.npmjs.org", "registry.yarnpkg.com"]),
    ("pypi", &["pypi.org", "files.pythonhosted.org"]),
    (
        "cargo",
        &["crates.io", "index.crates.io", "static.crates.io"],
    ),
    (
        "github",
        &[
            "github.com",
            "api.github.com",
            "codeload.github.com",
            "objects.githubusercontent.com",
            "raw.githubusercontent.com",
            "release-assets.githubusercontent.com",
        ],
    ),
    ("go", &["proxy.golang.org", "sum.golang.org"]),
    ("rubygems", &["rubygems.org", "index.rubygems.org"]),
];

const MAX_DESTINATIONS: usize = 64;

impl NetworkAllowlist {
    /// The validated destinations with presets expanded and duplicates removed.
    pub fn destinations(&self) -> Result<Vec<String>> {
        ensure!(
            !self.allow.is_empty() && self.allow.len() <= MAX_DESTINATIONS,
            "network.allow must contain 1 to {MAX_DESTINATIONS} destinations"
        );
        let mut destinations: Vec<String> = Vec::new();
        for (index, entry) in self.allow.iter().enumerate() {
            let single = [entry.as_str()];
            let expanded: &[&str] = match entry.strip_prefix("preset:") {
                Some(name) => preset(name).with_context(|| {
                    format!(
                        "network.allow[{index}] names an unknown preset; use one of {}",
                        preset_names()
                    )
                })?,
                None => {
                    ensure!(
                        valid_destination(entry),
                        "network.allow[{index}] must be a hostname, wildcard domain, IP address, CIDR block or preset:<name>"
                    );
                    &single
                }
            };
            for destination in expanded {
                if !destinations
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(destination))
                {
                    destinations.push((*destination).to_owned());
                }
            }
        }
        ensure!(
            destinations.len() <= MAX_DESTINATIONS,
            "network.allow expands to {} destinations after presets; the limit is {MAX_DESTINATIONS}",
            destinations.len()
        );
        Ok(destinations)
    }
}

fn preset(name: &str) -> Option<&'static [&'static str]> {
    PRESETS
        .iter()
        .find(|(preset, _)| preset.eq_ignore_ascii_case(name))
        .map(|(_, hosts)| *hosts)
}

fn preset_names() -> String {
    PRESETS
        .iter()
        .map(|(name, _)| format!("preset:{name}"))
        .collect::<Vec<_>>()
        .join(", ")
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
            list.destinations()?;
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

    fn allow(entries: &[&str]) -> NetworkAllowlist {
        NetworkAllowlist {
            allow: entries.iter().map(|entry| (*entry).to_owned()).collect(),
        }
    }

    #[test]
    fn presets_expand_to_registry_hosts_without_duplicates() {
        assert_eq!(
            allow(&["preset:pypi", "pypi.org", "example.com"])
                .destinations()
                .unwrap(),
            ["pypi.org", "files.pythonhosted.org", "example.com"]
        );
        for (name, hosts) in PRESETS {
            let expanded = allow(&[format!("preset:{name}").as_str()])
                .destinations()
                .unwrap();
            assert_eq!(expanded, hosts, "{name}");
            for host in hosts {
                assert!(valid_destination(host), "{host}");
            }
        }
        assert!(allow(&["preset:NPM"])
            .destinations()
            .unwrap()
            .contains(&"registry.npmjs.org".to_owned()));
        let error = allow(&["example.com", "preset:maven"])
            .destinations()
            .unwrap_err()
            .to_string();
        assert!(error.contains("network.allow[1]"), "{error}");
        assert!(error.contains("preset:rubygems"), "{error}");
        assert!(allow(&["preset:"]).destinations().is_err());
    }

    #[test]
    fn expanded_presets_count_toward_the_limit() {
        let mut entries: Vec<String> = (0..60)
            .map(|index| format!("host{index}.example"))
            .collect();
        entries.push("preset:github".into());
        let error = NetworkAllowlist { allow: entries }
            .destinations()
            .unwrap_err()
            .to_string();
        assert!(error.contains("expands to 66 destinations"), "{error}");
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
