const sources = new Map([
  ["chatgpt.com", "ChatGPT"], ["chat.openai.com", "ChatGPT"], ["claude.ai", "Claude"],
  ["gemini.google.com", "Gemini"], ["perplexity.ai", "Perplexity"],
  ["copilot.microsoft.com", "Copilot"], ["grok.com", "Grok"],
]);

type Intent = "install_command_copied" | "github_clicked" | "quickstart_started";
let capture: ((event: Intent | "$pageview") => void) | undefined;

export function track(event: Intent) {
  capture?.(event);
}

function visit() {
  const key = "airgap:referral";
  const now = Date.now();
  const ref = document.referrer ? new URL(document.referrer) : null;
  const internal = ref?.origin === window.location.origin;
  const host = ref?.hostname.replace(/^www\./, "");
  const ai = host && sources.get(host);
  let source = ai || (ref && !internal ? "Other" : "Direct");
  let id = crypto.randomUUID();
  const idleLimit = 30 * 60_000;
  try {
    const previous = JSON.parse(window.sessionStorage.getItem(key) || "null");
    if ((!ref || internal) && previous?.expires > now &&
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
  capture = (event) => {
    const { id, source } = currentVisit();
    void fetch(`${host}/i/v0/e/`, {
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
          $process_person_profile: false,
          $geoip_disable: true,
          $session_id: id,
          $host: window.location.hostname,
          $current_url: window.location.origin + path,
          $pathname: path,
          ai_source: source,
          page_type: path === "/docs" ? "docs" : path.startsWith("/guides/") ? "guide" : "site",
        },
      }),
    }).catch(() => {});
  };
  capture("$pageview");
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
