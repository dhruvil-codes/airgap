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

const UUID_V7_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

type Intent = "install_command_copied" | "github_clicked" | "quickstart_started" | "setup_option_selected";
type EventProps = Record<string, number | string>;
let capture: ((event: Intent | "$pageview" | "$pageleave" | "$web_vitals", extra?: EventProps) => void) | undefined;

export function track(event: Intent) {
  capture?.(event);
}

const choices = {
  install_method: ["npx", "sh", "ps", "cargo", "agent_prompt"],
  setup_client: ["claude", "cursor", "vscode", "droid", "codex", "gemini", "opencode", "mcp"],
};

export function trackSetupChoice(field: keyof typeof choices, value: string) {
  if (choices[field].includes(value)) capture?.("setup_option_selected", { [field]: value });
}

export function trackInstallCopy(value: string, installers: readonly { command: string; value?: string }[]) {
  let method: string | undefined;
  const clients = new Set<string>();
  for (const line of value.split("\n")) {
    const text = line.trim();
    const installer = installers.find(({ command }) => text === command);
    if (installer) method = choices.install_method.includes(installer.value ?? "") ? installer.value : "unspecified";
    const npx = /^npx -y airgap-mcp(?:$|\s+(?:--version$|setup(?:\s|$)))/.test(text);
    if (!npx && !/^airgap setup(?:\s|$)/.test(text)) continue;
    method ??= npx ? "npx" : "cli";
    const args = text.split(/\s+/);
    for (const client of choices.setup_client) {
      if (args.includes(`--${client}`)) clients.add(client);
    }
  }
  if (method) capture?.("install_command_copied", {
    install_method: method,
    setup_client: clients.size > 1 ? "multiple" : [...clients][0] ?? "unspecified",
  });
}

// PostHog Web Analytics requires UUIDv7 for $session_id (RFC 9562).
function uuidv7(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  const ms = Date.now();
  bytes[0] = Math.floor(ms / 2 ** 40) & 0xff;
  bytes[1] = Math.floor(ms / 2 ** 32) & 0xff;
  bytes[2] = (ms >>> 24) & 0xff;
  bytes[3] = (ms >>> 16) & 0xff;
  bytes[4] = (ms >>> 8) & 0xff;
  bytes[5] = ms & 0xff;
  bytes[6] = (bytes[6] & 0x0f) | 0x70;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function clamp01(value: number): number {
  return Math.min(1, Math.max(0, value));
}

function createScrollTracker() {
  let maxScrollY = 0;
  let lastScrollY = 0;
  let maxScrollHeight = 0;
  let maxContentY = 0;
  let lastContentY = 0;
  let maxContentHeight = 0;

  const sample = () => {
    const scrollY = Math.max(0, Number(window.scrollY) || 0);
    const viewport = Math.max(0, Number(window.innerHeight) || 0);
    const docHeight = Math.max(
      0,
      Number(document.documentElement?.scrollHeight) || 0,
      Number(document.body?.scrollHeight) || 0,
    );
    const scrollHeight = Math.max(0, docHeight - viewport);
    const contentY = docHeight > 0 ? Math.min(docHeight, scrollY + viewport) : scrollY + viewport;
    lastScrollY = scrollY;
    maxScrollY = Math.max(maxScrollY, scrollY);
    maxScrollHeight = Math.max(maxScrollHeight, scrollHeight);
    lastContentY = contentY;
    maxContentY = Math.max(maxContentY, contentY);
    maxContentHeight = Math.max(maxContentHeight, docHeight);
  };

  const reset = () => {
    maxScrollY = 0;
    lastScrollY = 0;
    maxScrollHeight = 0;
    maxContentY = 0;
    lastContentY = 0;
    maxContentHeight = 0;
    sample();
  };

  const snapshot = (): EventProps => {
    sample();
    const sHeight = Math.ceil(maxScrollHeight);
    const cHeight = Math.ceil(maxContentHeight);
    const lScroll = Math.ceil(lastScrollY);
    const mScroll = Math.ceil(maxScrollY);
    const lContent = Math.ceil(lastContentY);
    const mContent = Math.ceil(maxContentY);
    return {
      $prev_pageview_last_scroll: lScroll,
      $prev_pageview_last_scroll_percentage: sHeight <= 1 ? 1 : clamp01(lScroll / sHeight),
      $prev_pageview_max_scroll: mScroll,
      $prev_pageview_max_scroll_percentage: sHeight <= 1 ? 1 : clamp01(mScroll / sHeight),
      $prev_pageview_last_content: lContent,
      $prev_pageview_last_content_percentage: cHeight <= 1 ? 1 : clamp01(lContent / cHeight),
      $prev_pageview_max_content: mContent,
      $prev_pageview_max_content_percentage: cHeight <= 1 ? 1 : clamp01(mContent / cHeight),
    };
  };

  sample();
  return { sample, reset, snapshot };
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
  let id = uuidv7();
  const idleLimit = 30 * 60_000;
  try {
    const previous = JSON.parse(window.sessionStorage.getItem(key) || "null");
    if ((!ref || internal) && !aiFromQuery && previous?.expires > now &&
        typeof previous.id === "string" && UUID_V7_RE.test(previous.id) &&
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
      id = uuidv7();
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
  if (!globalThis.crypto?.getRandomValues) return;
  const currentVisit = visit();
  const endpoint = host === "https://us.i.posthog.com" ? "/events/us" : "/events/eu";
  const proxyHost = window.location.origin + endpoint;
  const scroll = createScrollTracker();
  let pageviewId = uuidv7();
  let pageviewStartedAt = Date.now();

  capture = (event, extra) => {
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
          ...extra,
          $process_person_profile: false,
          $geoip_disable: true,
          $session_id: id,
          $lib_custom_api_host: proxyHost,
          $host: window.location.hostname,
          $current_url: window.location.origin + path,
          $pathname: path,
          ai_source: source,
          page_type: path === "/docs" ? "docs" : path === "/pricing" ? "pricing" : path.startsWith("/guides/") ? "guide" : "site",
        },
      }),
    }).catch(() => {});
  };

  capture("$pageview", { $pageview_id: pageviewId });
  window.addEventListener("scroll", () => scroll.sample(), { passive: true });
  window.addEventListener("pagehide", () => {
    capture?.("$pageleave", {
      $pageview_id: pageviewId,
      $prev_pageview_id: pageviewId,
      $prev_pageview_pathname: path,
      $prev_pageview_duration: Math.max(0, (Date.now() - pageviewStartedAt) / 1000),
      ...scroll.snapshot(),
    });
  });
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) {
      pageviewId = uuidv7();
      pageviewStartedAt = Date.now();
      scroll.reset();
      capture?.("$pageview", { $pageview_id: pageviewId });
    }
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
