//! Per-run egress policy for sandbox backends.

use std::net::IpAddr;

use anyhow::{bail, ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};

use crate::config::Backend;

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
    /// preset:go, preset:rubygems). At most 64 entries, also after presets expand. Entries that
    /// are or contain private, loopback or cloud metadata addresses are rejected unless the
    /// server runs with AIRGAP_ALLOW_PRIVATE_EGRESS=1.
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

/// Set to `1` in the server's process environment to let allowlists name private, loopback
/// or cloud metadata destinations, and to stop E2B open mode from denying them.
pub const ALLOW_PRIVATE_ENV: &str = "AIRGAP_ALLOW_PRIVATE_EGRESS";

/// IPv4 ranges sandboxes should not reach: "this host", RFC 1918 private networks, loopback,
/// link-local (AWS, GCP and Azure metadata at 169.254.169.254) and Alibaba Cloud metadata.
pub const PRIVATE_IPV4: [&str; 7] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.100.100.200/32",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

/// IPv6 counterparts. IPv4-mapped addresses (::ffff:a.b.c.d) are checked against
/// `PRIVATE_IPV4`; NAT64 (64:ff9b::/96) can embed any IPv4 address, so it is blocked whole.
const PRIVATE_IPV6: [&str; 6] = [
    "::/128",
    "::1/128",
    "64:ff9b::/96",
    "fc00::/7",
    "fd00:ec2::254/128",
    "fe80::/10",
];

/// Names that resolve to loopback or a metadata service, including their subdomains.
const PRIVATE_HOSTS: [&str; 3] = ["localhost", "metadata", "metadata.google.internal"];

/// True when `AIRGAP_ALLOW_PRIVATE_EGRESS=1` is set in the process environment.
pub fn private_egress_allowed() -> bool {
    std::env::var(ALLOW_PRIVATE_ENV).is_ok_and(|value| value.trim() == "1")
}

impl NetworkAllowlist {
    /// The validated destinations with presets expanded and duplicates removed.
    pub fn destinations(&self) -> Result<Vec<String>> {
        self.destinations_with(private_egress_allowed())
    }

    fn destinations_with(&self, allow_private: bool) -> Result<Vec<String>> {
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
                    let destination = parse_destination(entry).with_context(|| {
                        format!("network.allow[{index}] must be a hostname, wildcard domain, IP address, CIDR block or preset:<name>")
                    })?;
                    ensure!(
                        allow_private || !destination.is_private(),
                        "network.allow[{index}] ({entry}) is or contains a private, loopback or cloud metadata destination; set {ALLOW_PRIVATE_ENV}=1 in the airgap server's environment to allow it"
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

    /// Fails unless `backend` can enforce this policy, naming the backends that can.
    pub fn ensure_enforceable(&self, backend: Backend) -> Result<()> {
        let enforced = match self {
            Self::Mode(NetworkMode::Open) => true,
            Self::Mode(NetworkMode::None) => matches!(
                backend,
                Backend::E2b
                    | Backend::Daytona
                    | Backend::Runloop
                    | Backend::Blaxel
                    | Backend::Vercel
                    | Backend::InstaBox
                    | Backend::Docker
                    | Backend::Podman
                    | Backend::Ssh
            ),
            Self::Allow(_) => matches!(
                backend,
                Backend::E2b
                    | Backend::Daytona
                    | Backend::Runloop
                    | Backend::Blaxel
                    | Backend::Vercel
                    | Backend::InstaBox
            ),
        };
        if enforced {
            return Ok(());
        }
        let reason = match backend {
            Backend::Unset => "no sandbox backend is selected",
            Backend::AgentBox => "GMI AgentBox does not expose egress control",
            Backend::Docker => "the Docker backend cannot enforce an egress allowlist",
            Backend::Podman => "the Podman backend cannot enforce an egress allowlist",
            Backend::Apple => "the apple backend cannot enforce a network policy",
            Backend::Ssh => "the ssh backend cannot enforce an egress allowlist",
            Backend::E2b => "the E2B backend cannot enforce this policy",
            Backend::Daytona => "the Daytona backend cannot enforce this policy",
            Backend::Runloop => "the Runloop backend cannot enforce this policy",
            Backend::Blaxel => "the Blaxel backend cannot enforce this policy",
            Backend::Vercel => "the Vercel backend cannot enforce this policy",
            Backend::InstaBox => "the InstaBox backend cannot enforce this policy",
        };
        bail!(
            "{reason}, so network {} was refused (backend {}). Backends that enforce each mode: \"open\" all backends; \"none\" e2b, daytona, runloop, blaxel, vercel, instabox, docker, podman, ssh; allowlist e2b, daytona, runloop, blaxel, vercel, instabox. Set AIRGAP_SANDBOX_BACKEND to one of them, or omit network to run with open egress.",
            self.describe(),
            backend.name()
        )
    }
}

enum Destination {
    /// An IPv6 network; IPv4 addresses are stored IPv4-mapped (::ffff:0:0/96).
    Network {
        bits: u128,
        prefix: u8,
    },
    Host {
        name: String,
        wildcard: bool,
    },
}

impl Destination {
    fn is_private(&self) -> bool {
        match self {
            Self::Network { bits, prefix } => {
                PRIVATE_IPV4.iter().chain(&PRIVATE_IPV6).any(|range| {
                    match parse_destination(range) {
                        Some(Self::Network {
                            bits: range_bits,
                            prefix: range_prefix,
                        }) => overlaps(*bits, *prefix, range_bits, range_prefix),
                        // Unreachable for the constant lists; fail closed if one ever stops parsing.
                        _ => true,
                    }
                })
            }
            Self::Host { name, wildcard } => PRIVATE_HOSTS.iter().any(|zone| {
                name == zone
                    || name.ends_with(&format!(".{zone}"))
                    || (*wildcard && zone.ends_with(&format!(".{name}")))
            }),
        }
    }
}

fn overlaps(a: u128, a_prefix: u8, b: u128, b_prefix: u8) -> bool {
    let prefix = a_prefix.min(b_prefix);
    let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
    a & mask == b & mask
}

fn parse_destination(entry: &str) -> Option<Destination> {
    if !valid_destination(entry) {
        return None;
    }
    if let Some((address, prefix)) = entry.split_once('/') {
        return network(address.parse().ok()?, prefix.parse().ok()?);
    }
    if let Ok(address) = entry.parse::<IpAddr>() {
        let prefix = if address.is_ipv4() { 32 } else { 128 };
        return network(address, prefix);
    }
    let lower = entry.to_ascii_lowercase();
    let (wildcard, name) = match lower.strip_prefix("*.") {
        Some(name) => (true, name.to_owned()),
        None => (false, lower),
    };
    let labels_valid = name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    // A numeric last label means an IPv4 address in a form `IpAddr` rejects (octal, hex or
    // shortened, such as 0xa9fea9fe or 2852039166), which resolvers may still accept.
    let tld = name.rsplit('.').next().unwrap_or_default();
    let tld_valid = tld.bytes().all(|b| b.is_ascii_alphabetic()) || tld.starts_with("xn--");
    (labels_valid && tld_valid).then_some(Destination::Host { name, wildcard })
}

fn network(address: IpAddr, prefix: u8) -> Option<Destination> {
    let (bits, prefix) = match address {
        IpAddr::V4(address) if prefix <= 32 => (u128::from(address.to_ipv6_mapped()), prefix + 96),
        IpAddr::V6(address) if prefix <= 128 => (u128::from(address), prefix),
        _ => return None,
    };
    Some(Destination::Network { bits, prefix })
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
            parse(r#"{"allow":["registry.npmjs.org","*.github.com","203.0.113.0/24"]}"#),
            NetworkPolicy::Allow(NetworkAllowlist {
                allow: vec![
                    "registry.npmjs.org".into(),
                    "*.github.com".into(),
                    "203.0.113.0/24".into()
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
    fn rejects_private_loopback_and_metadata_destinations() {
        for entry in [
            "10.0.0.0/8",
            "10.1.2.3",
            "10.0.0.0/16",
            "172.16.0.1",
            "172.31.255.255",
            "172.0.0.0/8",
            "192.168.1.1",
            "127.0.0.1",
            "127.8.0.0/16",
            "169.254.169.254",
            "169.254.0.0/16",
            "169.0.0.0/8",
            "100.100.100.200",
            "100.100.0.0/16",
            "0.0.0.0",
            "0.0.0.0/0",
            "::1",
            "::",
            "::/0",
            "fd00:ec2::254",
            "fd12:3456::1",
            "fc00::/7",
            "fe80::1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:0:0/96",
            "64:ff9b::a9fe:a9fe",
            "localhost",
            "LOCALHOST",
            "*.localhost",
            "app.localhost",
            "metadata",
            "metadata.google.internal",
            "*.google.internal",
            "*.internal",
        ] {
            let error = allow(&[entry])
                .destinations_with(false)
                .expect_err(entry)
                .to_string();
            assert!(
                error.contains("AIRGAP_ALLOW_PRIVATE_EGRESS=1"),
                "{entry}: {error}"
            );
            assert!(error.contains("network.allow[0]"), "{entry}: {error}");
            assert!(
                allow(&[entry]).destinations_with(true).is_ok(),
                "{entry} should pass with the override"
            );
        }
        for entry in [
            "203.0.113.7",
            "8.8.8.0/24",
            "172.32.0.1",
            "172.15.255.255",
            "169.255.0.1",
            "100.100.100.201",
            "11.0.0.0/8",
            "2001:db8::1",
            "2606:4700::/32",
            "::ffff:8.8.8.8",
            "google.internal",
            "metadata.example.com",
            "localhost.example.com",
            "*.github.com",
            "xn--80ak6aa92e.xn--p1ai",
        ] {
            assert!(
                allow(&[entry]).destinations_with(false).is_ok(),
                "{entry} should be allowed"
            );
        }
    }

    #[test]
    fn rejects_malformed_addresses_that_could_hide_private_targets() {
        for entry in [
            "*",
            "*.*.example.com",
            "api.*.example.com",
            "2852039166",
            "0xa9fea9fe",
            "0251.0376.0251.0376",
            "169.254.169.254.",
            "10.1",
            "1.2.3.4/33",
            "::1/129",
            "203.0.113.0/",
            "example.com:443",
            "-host.example.com",
            "host-.example.com",
        ] {
            let error = allow(&[entry])
                .destinations_with(true)
                .expect_err(entry)
                .to_string();
            assert!(error.contains("must be a hostname"), "{entry}: {error}");
        }
    }

    #[test]
    fn private_range_constants_parse() {
        for range in PRIVATE_IPV4.iter().chain(&PRIVATE_IPV6) {
            assert!(
                matches!(parse_destination(range), Some(Destination::Network { .. })),
                "{range}"
            );
        }
    }

    #[test]
    fn each_backend_enforces_only_the_modes_it_can() {
        let none = NetworkPolicy::Mode(NetworkMode::None);
        let list = NetworkPolicy::Allow(allow(&["preset:npm"]));
        for backend in Backend::ALL {
            assert!(NetworkPolicy::default().ensure_enforceable(backend).is_ok());
        }
        assert!(none.ensure_enforceable(Backend::E2b).is_ok());
        assert!(none.ensure_enforceable(Backend::Daytona).is_ok());
        assert!(none.ensure_enforceable(Backend::Runloop).is_ok());
        assert!(none.ensure_enforceable(Backend::Blaxel).is_ok());
        assert!(none.ensure_enforceable(Backend::Vercel).is_ok());
        assert!(none.ensure_enforceable(Backend::InstaBox).is_ok());
        assert!(none.ensure_enforceable(Backend::Docker).is_ok());
        assert!(list.ensure_enforceable(Backend::E2b).is_ok());
        assert!(list.ensure_enforceable(Backend::Daytona).is_ok());
        assert!(list.ensure_enforceable(Backend::Runloop).is_ok());
        assert!(list.ensure_enforceable(Backend::Blaxel).is_ok());
        assert!(list.ensure_enforceable(Backend::Vercel).is_ok());
        assert!(list.ensure_enforceable(Backend::InstaBox).is_ok());
        for (policy, backend, reason) in [
            (
                &none,
                Backend::AgentBox,
                "GMI AgentBox does not expose egress control",
            ),
            (
                &list,
                Backend::AgentBox,
                "GMI AgentBox does not expose egress control",
            ),
            (&list, Backend::Docker, "cannot enforce an egress allowlist"),
        ] {
            let error = policy.ensure_enforceable(backend).unwrap_err().to_string();
            assert!(error.contains(reason), "{error}");
            assert!(
                error.contains(&format!("(backend {})", backend.name())),
                "{error}"
            );
            assert!(
                error
                    .contains(
                        "\"none\" e2b, daytona, runloop, blaxel, vercel, instabox, docker, podman, ssh; allowlist e2b, daytona, runloop, blaxel, vercel, instabox"
                    ),
                "{error}"
            );
        }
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
