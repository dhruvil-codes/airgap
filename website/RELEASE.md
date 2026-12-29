# Airgap website release checklist

Use Node 24 in `website/`. Run `npm ci`, `node --test scripts/test-analytics.mjs`, `npm run build` and `npm run test:agent`. This is a site-only change. Do not tag, publish a package or change release versions.

After building the Rust binary and website, run `node scripts/test-schema.mjs ../target/debug/airgap` from `website/`. CI compares the version, backend names and default, tool names, required fields, input property names and top-level types against the local stdio server. It needs no provider keys.

## Optional PostHog events

Set `VITE_POSTHOG_PROJECT_TOKEN` to the public project token from PostHog project settings and `VITE_POSTHOG_HOST` to `https://us.i.posthog.com` (or `https://eu.i.posthog.com` for EU projects) in Vercel's **Production** environment before building. Never use a personal API key. These are build-time variables. Without both values, PostHog stays off. Only the canonical www.useairgap.dev production host sends events. Review the privacy notice and consent requirements before enabling.

PostHog uses the capture API via Vercel rewrites at `/events/us` or `/events/eu`, selected by the existing host setting. No DNS change is needed. It receives `$pageview` (filter `$pathname` for docs and comparisons), `$pageleave`, `$web_vitals` (numeric LCP, FCP, INP and CLS as available), `quickstart_started`, `github_clicked` and `install_command_copied`. The last event requires a successful clipboard write. No replay, cookie, raw referrer, URL query, copied command or CLI telemetry. The anonymous tab ID also supplies PostHog’s `$session_id`. It rotates after 30 minutes without a tracked event. `ai_source` identifies supported AI referrals only when the referring hostname is available. A search result from Google is not evidence of AI Overview. No referrer means direct or unknown.

In PostHog project settings, authorize `https://www.useairgap.dev`. After deployment, verify that a navigation sends a POST to the matching regional route and that page exits and performance events appear in PostHog.

After deployment, check the production page and PostHog live events with a real navigation and a successful copy. Check the three reports against those events. If needed, remove the two variables and redeploy to disable capture. Do not interpret copies as installs.

`setup_option_selected` records explicit method or client choices. Successful command copies carry `install_method` (`npx`, `sh`, `ps`, `cargo`, `agent_prompt`, `cli` or `unspecified`) and `setup_client` (an allowlisted flag, `multiple` or `unspecified`). A copied standalone setup command cannot identify the original installer.

For guide conversion, use a same-session funnel from `$pageview` with `page_type=guide` to `quickstart_started` with `page_type=guide`, then optionally to `install_command_copied`. Break down by the first step's `$pathname`. Count direct copies from a guide separately, since readers can skip setup. Missing event definitions are not evidence of zero conversions.
