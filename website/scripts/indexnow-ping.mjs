#!/usr/bin/env node
// Submits all URLs from https://www.useairgap.dev/sitemap.xml to IndexNow
// (Bing, Yandex, Seznam, Naver, and downstream AI crawlers).
const HOST = "www.useairgap.dev";
const KEY = "4f8c2a7e91d34b60a5c8f1e29d47b306";
const KEY_LOCATION = `https://${HOST}/${KEY}.txt`;
const SITEMAP_URL = `https://${HOST}/sitemap.xml`;

const keyRes = await fetch(KEY_LOCATION);
const keyBody = (await keyRes.text()).trim();
if (!keyRes.ok || keyBody !== KEY) {
  console.error(`Key verification failed: ${KEY_LOCATION} returned HTTP ${keyRes.status}`);
  process.exit(1);
}

const smRes = await fetch(SITEMAP_URL);
if (!smRes.ok) {
  console.error(`Failed to fetch ${SITEMAP_URL}: HTTP ${smRes.status}`);
  process.exit(1);
}
const xml = await smRes.text();
const urlList = [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1].trim());
if (urlList.length === 0) {
  console.error("No <loc> URLs found in sitemap.xml");
  process.exit(1);
}

const payload = {
  host: HOST,
  key: KEY,
  keyLocation: KEY_LOCATION,
  urlList,
};

const res = await fetch("https://api.indexnow.org/indexnow", {
  method: "POST",
  headers: { "content-type": "application/json; charset=utf-8" },
  body: JSON.stringify(payload),
});
const body = await res.text();
console.log(`IndexNow submitted ${urlList.length} URLs -> HTTP ${res.status} ${body}`.trim());
if (res.status !== 200 && res.status !== 202) {
  process.exit(1);
}
