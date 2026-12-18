import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { startAnalytics, track } from "../src/analytics.ts";

test("anonymous referral, navigation and intent", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const requests = [];
  const store = new Map();
  let click;
  const listeners = {};
  globalThis.window = {
    addEventListener: (name, fn) => { listeners[name] = fn; },
    location: new URL("https://www.useairgap.dev/docs?private=never#never"),
    sessionStorage: { getItem: k => store.get(k), setItem: (k,v) => store.set(k,v) },
  };
  globalThis.document = {
    referrer: "https://chatgpt.com/c/never",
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
  assert.equal(typeof listeners.pagehide, "function");
  listeners.pagehide();
  assert.deepEqual(requests.map(r => r.data.event), ["$pageview", "$pageleave"]);
  listeners.pageshow({ persisted: true });
  assert.equal(requests.at(-1).data.event, "$pageview");
  assert.equal(requests[0].data.properties.ai_source, "ChatGPT");
  assert.equal(requests[0].data.properties.$session_id, requests[0].data.distinct_id);
  assert.equal(requests[0].data.properties.$host, "www.useairgap.dev");
  document.referrer = "https://www.useairgap.dev/";
  start();
  track("install_command_copied");
  assert.equal(requests.at(-1).data.event, "install_command_copied");
  assert.equal(requests.at(-1).data.distinct_id, requests[0].data.distinct_id);
  assert.equal(requests.at(-1).data.properties.ai_source, "ChatGPT");
  const link = href => click({target:{closest: () => ({ href })}});
  link("https://github.com/dhruvil-codes/airgap-other");
  assert.equal(requests.at(-1).data.event, "install_command_copied");
  link("https://github.com/dhruvil-codes/airgap");
  assert.equal(requests.at(-1).data.event, "github_clicked");
  link("https://www.useairgap.dev/#setup");
  assert.equal(requests.at(-1).data.event, "quickstart_started");
  t.mock.timers.tick(25 * 60_000);
  track("github_clicked");
  t.mock.timers.tick(10 * 60_000);
  start();
  assert.equal(requests.at(-1).data.distinct_id, requests[0].data.distinct_id);
  t.mock.timers.tick(31 * 60_000);
  track("quickstart_started");
  assert.notEqual(requests.at(-1).data.distinct_id, requests[0].data.distinct_id);
  assert.equal(requests.at(-1).data.properties.ai_source, "Direct");
  document.referrer = "https://chatgpt.com.example.org/";
  start();
  assert.equal(requests.at(-1).data.properties.ai_source, "Other");
  assert.notEqual(requests.at(-1).data.distinct_id, requests[0].data.distinct_id);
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
  }
  startAnalytics("phc_test", "https://eu.i.posthog.com", "/docs");
  assert.equal(requests.at(-1).url, "/events/eu");
  const { rewrites } = JSON.parse(readFileSync(new URL("../vercel.json", import.meta.url)));
  for (const region of ["us", "eu"]) {
    assert.equal(rewrites.find(r => r.source === "/events/" + region)?.destination,
      "https://" + region + ".i.posthog.com/i/v0/e/");
  }
});
