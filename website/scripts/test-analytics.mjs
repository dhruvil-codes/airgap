import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { startAnalytics, track, trackInstallCopy } from "../src/analytics.ts";

const UUID_V7_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

test("anonymous referral, UUIDv7 session, scroll depth, proxy host and intent", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const requests = [];
  const store = new Map();
  let click;
  const listeners = {};
  globalThis.window = {
    scrollY: 0,
    innerHeight: 800,
    addEventListener: (name, fn) => { listeners[name] = fn; },
    location: new URL("https://www.useairgap.dev/docs?private=never#never"),
    sessionStorage: { getItem: k => store.get(k), setItem: (k,v) => store.set(k,v) },
  };
  globalThis.document = {
    referrer: "https://chatgpt.com/c/never",
    documentElement: { scrollHeight: 2800 },
    body: { scrollHeight: 2800 },
    addEventListener: (_, fn) => { click = fn; },
  };
  globalThis.fetch = async (url, options) => {
    requests.push({url, ...options, data: JSON.parse(options.body)});
  };
  const start = (token = "phc_test") => startAnalytics(token, "https://us.i.posthog.com", "/docs");
  start("");
  startAnalytics("phc_test", "https://untrusted.example", "/docs");
  assert.equal(requests.length, 0);
  start();
  assert.match(requests[0].data.properties.$session_id, UUID_V7_RE);
  assert.match(requests[0].data.properties.$pageview_id, UUID_V7_RE);
  assert.equal(requests[0].data.properties.$lib_custom_api_host, "https://www.useairgap.dev/events/us");

  // Simulate scrolling down to 1000px then scrolling back to 500px before leaving.
  window.scrollY = 1000;
  listeners.scroll();
  window.scrollY = 500;
  t.mock.timers.tick(5_000);
  assert.equal(typeof listeners.pagehide, "function");
  listeners.pagehide();
  assert.deepEqual(requests.map(r => r.data.event), ["$pageview", "$pageleave"]);
  const leave = requests[1].data.properties;
  assert.equal(leave.$prev_pageview_id, requests[0].data.properties.$pageview_id);
  assert.equal(leave.$prev_pageview_pathname, "/docs");
  assert.equal(leave.$prev_pageview_duration, 5);
  assert.equal(leave.$prev_pageview_max_scroll, 1000);
  assert.equal(leave.$prev_pageview_max_scroll_percentage, 0.5);
  assert.equal(leave.$prev_pageview_last_scroll, 500);
  assert.equal(leave.$prev_pageview_last_scroll_percentage, 0.25);
  assert.equal(leave.$prev_pageview_max_content, 1800);
  assert.equal(leave.$prev_pageview_last_content, 1300);
  assert.ok(leave.$prev_pageview_max_content_percentage > 0.6 && leave.$prev_pageview_max_content_percentage < 0.7);

  listeners.pageshow({ persisted: true });
  assert.equal(requests.at(-1).data.event, "$pageview");
  assert.notEqual(requests.at(-1).data.properties.$pageview_id, requests[0].data.properties.$pageview_id);
  assert.equal(requests[0].data.properties.ai_source, "ChatGPT");
  assert.equal(requests[0].data.properties.$session_id, requests[0].data.distinct_id);
  assert.equal(requests[0].data.properties.$host, "www.useairgap.dev");

  document.referrer = "https://www.useairgap.dev/";
  start();
  const installers = [{ command: "cargo install --git https://github.com/dhruvil-codes/airgap --locked" }];
  for (const command of [
    installers[0].command,
    "npx -y airgap-mcp setup --cursor --yes",
    "npx -y airgap-mcp --version",
    "airgap setup --claude --yes",
    "npx -y airgap-mcp --version\nnpx -y airgap-mcp setup --cursor --yes\nnpx -y airgap-mcp doctor --offline",
  ]) {
    const before = requests.length;
    trackInstallCopy(command, installers);
    assert.equal(requests.length, before + 1);
    assert.equal(requests.at(-1).data.event, "install_command_copied");
    assert.ok(!requests.at(-1).body.includes(command.split("\n")[0]));
  }
  const afterCopies = requests.length;
  trackInstallCopy("npx -y airgap-mcp doctor --offline", installers);
  trackInstallCopy("npx -y airgap-mcpssetup --yes", installers);
  assert.equal(requests.length, afterCopies);
  assert.equal(requests.at(-1).data.distinct_id, requests[0].data.distinct_id);
  assert.equal(requests.at(-1).data.properties.ai_source, "ChatGPT");

  // Legacy UUIDv4 stored in sessionStorage must be rotated to a fresh UUIDv7.
  store.set("airgap:referral", JSON.stringify({
    id: "11111111-1111-4111-8111-111111111111",
    source: "ChatGPT",
    expires: Date.now() + 60_000,
  }));
  start();
  assert.match(requests.at(-1).data.properties.$session_id, UUID_V7_RE);
  assert.notEqual(requests.at(-1).data.properties.$session_id, "11111111-1111-4111-8111-111111111111");

  const link = href => click({target:{closest: () => ({ href })}});
  link("https://github.com/dhruvil-codes/airgap-other");
  assert.equal(requests.at(-1).data.event, "$pageview");
  link("https://github.com/dhruvil-codes/airgap");
  assert.equal(requests.at(-1).data.event, "github_clicked");
  link("https://www.useairgap.dev/#setup");
  assert.equal(requests.at(-1).data.event, "quickstart_started");

  const beforeIdle = requests.at(-1).data.distinct_id;
  t.mock.timers.tick(25 * 60_000);
  track("github_clicked");
  t.mock.timers.tick(10 * 60_000);
  start();
  assert.equal(requests.at(-1).data.distinct_id, beforeIdle);
  t.mock.timers.tick(31 * 60_000);
  track("quickstart_started");
  assert.notEqual(requests.at(-1).data.distinct_id, beforeIdle);
  assert.match(requests.at(-1).data.properties.$session_id, UUID_V7_RE);
  assert.equal(requests.at(-1).data.properties.ai_source, "Direct");

  document.referrer = "https://chatgpt.com.example.org/";
  start();
  assert.equal(requests.at(-1).data.properties.ai_source, "Other");

  window.sessionStorage = null;
  document.referrer = "https://www.perplexity.ai/search/never";
  start();
  assert.equal(requests.at(-1).data.properties.ai_source, "Perplexity");

  document.referrer = "";
  window.location = new URL("https://www.useairgap.dev/pricing?utm_source=chatgpt.com&private=never");
  startAnalytics("phc_test", "https://us.i.posthog.com", "/pricing");
  assert.equal(requests.at(-1).data.properties.ai_source, "ChatGPT");
  assert.equal(requests.at(-1).data.properties.page_type, "pricing");

  window.location = new URL("https://www.useairgap.dev/docs?private=never#never");
  for (const req of requests) {
    assert.equal(req.url, "/events/us");
    assert.equal(req.credentials, "omit");
    assert.equal(req.referrerPolicy, "no-referrer");
    assert.ok(!req.body.includes("never"));
    assert.equal(req.data.properties.$process_person_profile, false);
    assert.equal(req.data.properties.$session_id, req.data.distinct_id);
    assert.match(req.data.properties.$session_id, UUID_V7_RE);
    assert.equal(req.data.properties.$lib_custom_api_host, "https://www.useairgap.dev/events/us");
  }

  startAnalytics("phc_test", "https://eu.i.posthog.com", "/docs");
  assert.equal(requests.at(-1).url, "/events/eu");
  assert.equal(requests.at(-1).data.properties.$lib_custom_api_host, "https://www.useairgap.dev/events/eu");

  const { rewrites } = JSON.parse(readFileSync(new URL("../vercel.json", import.meta.url)));
  for (const region of ["us", "eu"]) {
    assert.equal(rewrites.find(r => r.source === "/events/" + region)?.destination,
      "https://" + region + ".i.posthog.com/i/v0/e/");
  }
});
