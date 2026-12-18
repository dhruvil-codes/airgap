import { onCLS, onFCP, onINP, onLCP, type Metric } from "web-vitals";

const sources = new Map([
  ["chatgpt.com", "ChatGPT"],
  ["chat.openai.com", "ChatGPT"],
  ["chatgpt", "ChatGPT"],
  ["openai", "ChatGPT"],
  ["claude.ai", "Claude"],
  ["claude", "Claude"],
  ["gemini.google.com", "Gemini"],
  ["gemini", "Gemini"],
  ["perplexity.ai", "Perplexity"],
  ["perplexity", "Perplexity"],
  ["copilot.microsoft.com", "Copilot"],
  ["copilot", "Copilot"],
  ["grok.com", "Grok"],
  ["grok", "Grok"],
  ["x.ai", "Grok"],
  ["search.brave.com", "Brave"],
  ["you.com", "You"],
  ["phind.com", "Phind"],
]);

type Intent = "install_command_copied" | "github_clicked" | "quickstart_started";
let capture: ((event: Intent | "$pageview" | "$pageleave" | "$web_vitals", metrics?: Record<string, number>) => void) | undefined;

export function track(event: Intent) {
  capture?.(event);
}

function sourceFromQuery(): string | undefined {
  try {
    const params = new URLSearchParams(window.location.search);
    const raw = (params.get("utm_source") || params.get("ref") || "").trim().toLowerCase().replace(/^www\./, "");
    if (!raw) return undefined;
    return sources.get(raw);
  } catch {
    return undefined;
  }
}

function visit() {
  const key = "airgap:referral";
  const now = Date.now();
  const ref = document.referrer ? new URL(document.referrer) : null;
  const internal = ref?.origin === window.location.origin;
  const host = ref?.hostname.replace(/^www\./, "").toLowerCase();
  const aiFromRef = host && sources.get(host);
  const aiFromQuery = sourceFromQuery();
  const ai = aiFromRef || aiFromQuery;
  let source = ai || (ref && !internal ? "Other" : "Direct");
  let id = crypto.randomUUID();
  const idleLimit = 30 * 60_000;
  try {
    const previous = JSON.parse(window.sessionStorage.getItem(key) || "null");
    if ((!ref || internal) && !aiFromQuery && previous?.expires > now &&
        /^[0-9a-f-]{36}$/.test(previous.id) &&
        [...sources.values(), "Other", "Direct"].includes(previous.source)) {
      id = previous.id;
      source = previous.source;
    }
  } catch {
    // When tab storage is unavailable, attribute only events on this page.
  }
  let expires = now + idleLimit;
  return () => {
    const time = Date.now();
    if (time >= expires) {
      id = crypto.randomUUID();
      source = "Direct";
    }
    expires = time + idleLimit;
    try {
      window.sessionStorage.setItem(key, JSON.stringify({ id, source, expires }));
    } catch {
      // Storage may be read-only even if the previous visit was readable.
    }
    return { id, source };
  };
}

export function startAnalytics(token: string | undefined, host: string | undefined, path: string) {
  if (!token || !host || !["https://us.i.posthog.com", "https://eu.i.posthog.com"].includes(host)) return;
  if (navigator.doNotTrack === "1" || ("globalPrivacyControl" in navigator && navigator.globalPrivacyControl)) return;
  if (!globalThis.crypto?.randomUUID) return;
  const currentVisit = visit();
  const endpoint = host === "https://us.i.posthog.com" ? "/events/us" : "/events/eu";
  capture = (event, metrics) => {
    const { id, source } = currentVisit();
    void fetch(endpoint, {
      method: "POST",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      keepalive: true,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        api_key: token,
        distinct_id: id,
        event,
        properties: {
          ...metrics,
          $process_person_profile: false,
          $geoip_disable: true,
          $session_id: id,
          $host: window.location.hostname,
          $current_url: window.location.origin + path,
          $pathname: path,
          ai_source: source,
          page_type: path === "/docs" ? "docs" : path === "/pricing" ? "pricing" : path.startsWith("/guides/") ? "guide" : "site",
        },
      }),
    }).catch(() => {});
  };
  capture("$pageview");
  window.addEventListener("pagehide", () => capture?.("$pageleave"));
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) capture?.("$pageview");
  });
  if (typeof PerformanceObserver !== "undefined" && typeof self !== "undefined") {
    // Performance entries can contain URLs and DOM nodes. Send only numeric scores.
    const report = ({ name, value }: Metric) => capture?.("$web_vitals", {
      [`$web_vitals_${name}_value`]: value,
    });
    onCLS(report);
    onFCP(report);
    onINP(report);
    onLCP(report);
  }
  document.addEventListener("click", (event) => {
    const link = (event.target as Element | null)?.closest?.("a");
    if (!link) return;
    const url = new URL(link.href, window.location.origin);
    if (url.hostname === "github.com" && /^\/dhruvil-codes\/airgap(?:\/|$)/.test(url.pathname)) {
      track("github_clicked");
    } else if (url.origin === window.location.origin && url.hash === "#setup") {
      track("quickstart_started");
    }
  }, { capture: true });
}
