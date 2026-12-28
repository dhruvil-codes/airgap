//! Estimated sandbox spend per run, from backend, instance size and run time.

use crate::config::Backend;

// GMI Cloud AgentBox v2 list prices in USD per hour, billed per started minute, from
// https://www.gmicloud.ai/en/models/agentbox as recorded in docs/free-tier-and-cost.md
// (checked 2026-12). Unknown instance types use the largest rate so estimates err high.
const AGENTBOX_HOURLY_USD: [(&str, f64); 3] = [
    ("gmi.sandbox.small", 0.0861),
    ("gmi.sandbox.medium", 0.17),
    ("gmi.sandbox.large", 0.34),
];
// E2B per-second compute for the default 2 vCPU / 4 GiB sandbox, from https://e2b.dev/pricing
// as recorded in docs/free-tier-and-cost.md (checked 2026-12).
const E2B_HOURLY_USD: f64 = 0.166;
// Daytona per-second compute for the default 1 vCPU / 1 GiB sandbox ($0.0504/vCPU-hr +
// $0.0162/GiB-hr = $0.0666/hr, checked 2026-12).
const DAYTONA_HOURLY_USD: f64 = 0.0666;
// Runloop per-second compute for the default 1 vCPU / 2 GB devbox ($0.108/vCPU-hr +
// $0.0252/GB-hr * 2 = $0.1584/hr, checked 2026-12).
const RUNLOOP_HOURLY_USD: f64 = 0.1584;
// Blaxel per-second compute for the default 4 GiB sandbox ($0.0414/GiB-hr * 4 = $0.1656/hr,
// checked 2026-12).
const BLAXEL_HOURLY_USD: f64 = 0.1656;
// Vercel Sandbox upper-bound rate for the default 2 vCPU / 4 GiB sandbox in iad1
// ($0.128/active vCPU-hr * 2 + $0.0212/GiB-hr * 4 = $0.3408/hr, checked 2026-12).
const VERCEL_HOURLY_USD: f64 = 0.3408;
// InstaBox per-second compute for the default 4 vCPU / 8 GiB box ($0.004/vCPU-hr * 4 +
// $0.00225/GiB-hr * 8 = $0.034/hr, checked 2026-12). Storage and egress past the plan
// allowance are extra.
const INSTABOX_HOURLY_USD: f64 = 0.034;

/// True for backends that bill per run; local and self-hosted backends cost nothing here.
pub fn is_paid(backend: Backend) -> bool {
    matches!(
        backend,
        Backend::AgentBox
            | Backend::E2b
            | Backend::Daytona
            | Backend::Runloop
            | Backend::Blaxel
            | Backend::Vercel
            | Backend::InstaBox
    )
}

pub fn hourly_rate(backend: Backend, instance_type: &str) -> f64 {
    match backend {
        Backend::AgentBox => AGENTBOX_HOURLY_USD
            .iter()
            .find(|(name, _)| *name == instance_type)
            .map(|(_, rate)| *rate)
            .unwrap_or_else(|| {
                AGENTBOX_HOURLY_USD
                    .iter()
                    .map(|(_, rate)| *rate)
                    .fold(0.0, f64::max)
            }),
        Backend::E2b => E2B_HOURLY_USD,
        Backend::Daytona => DAYTONA_HOURLY_USD,
        Backend::Runloop => RUNLOOP_HOURLY_USD,
        Backend::Blaxel => BLAXEL_HOURLY_USD,
        Backend::Vercel => VERCEL_HOURLY_USD,
        Backend::InstaBox => INSTABOX_HOURLY_USD,
        Backend::Unset | Backend::Docker | Backend::Podman | Backend::Apple | Backend::Ssh => 0.0,
    }
}

/// Estimated USD for one sandbox that lived `duration_ms`, rounded to a millionth of a dollar.
pub fn estimate(backend: Backend, instance_type: &str, duration_ms: u64) -> f64 {
    let rate = hourly_rate(backend, instance_type);
    let billed_seconds = match backend {
        Backend::AgentBox => duration_ms.div_ceil(60_000) * 60,
        Backend::E2b
        | Backend::Daytona
        | Backend::Runloop
        | Backend::Blaxel
        | Backend::Vercel
        | Backend::InstaBox => duration_ms.div_ceil(1000),
        Backend::Unset | Backend::Docker | Backend::Podman | Backend::Apple | Backend::Ssh => 0,
    };
    round_usd(rate * billed_seconds as f64 / 3600.0)
}

pub fn round_usd(value: f64) -> f64 {
    (value * 1_000_000.0).round() / 1_000_000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agentbox_bills_started_minutes_at_the_instance_rate() {
        let medium = estimate(Backend::AgentBox, "gmi.sandbox.medium", 1);
        assert_eq!(medium, round_usd(0.17 / 60.0));
        assert_eq!(
            estimate(Backend::AgentBox, "gmi.sandbox.medium", 60_001),
            round_usd(0.17 / 30.0)
        );
        assert_eq!(
            estimate(Backend::AgentBox, "gmi.sandbox.large", 3_600_000),
            0.34
        );
        assert_eq!(
            estimate(Backend::AgentBox, "gmi.sandbox.small", 3_600_000),
            0.0861
        );
        assert_eq!(estimate(Backend::AgentBox, "gmi.sandbox.medium", 0), 0.0);
        // Unknown sizes use the most expensive known rate.
        assert_eq!(hourly_rate(Backend::AgentBox, "gmi.sandbox.huge"), 0.34);
    }

    #[test]
    fn e2b_bills_seconds_and_docker_is_free() {
        assert_eq!(estimate(Backend::E2b, "ignored", 3_600_000), 0.166);
        assert_eq!(
            estimate(Backend::E2b, "ignored", 1_500),
            round_usd(0.166 * 2.0 / 3600.0)
        );
        assert_eq!(estimate(Backend::Docker, "any", 3_600_000), 0.0);
        assert!(is_paid(Backend::AgentBox) && is_paid(Backend::E2b));
        assert!(!is_paid(Backend::Docker));
    }

    #[test]
    fn instabox_bills_seconds_at_the_default_size() {
        assert!(is_paid(Backend::InstaBox));
        assert_eq!(hourly_rate(Backend::InstaBox, "ignored"), 0.034);
        assert_eq!(estimate(Backend::InstaBox, "ignored", 3_600_000), 0.034);
        assert_eq!(
            estimate(Backend::InstaBox, "ignored", 59_001),
            round_usd(0.034 / 60.0)
        );
    }
}
