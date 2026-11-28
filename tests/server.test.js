"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createApp, startServer } = require("../src/server");
const { validateUrl, MAX_URL_LENGTH } = require("../src/validate");
const { UrlStore } = require("../src/store");

function getServer() {
  const { server } = startServer(0);
  const { port } = server.address();
  return { server, base: `http://127.0.0.1:${port}` };
}

async function post(base, body, extraHeaders = {}) {
  const res = await fetch(`${base}/shorten`, {
    method: "POST",
    headers: { "content-type": "application/json", ...extraHeaders },
    body: JSON.stringify(body),
  });
  return { res, json: await res.json().catch(() => null) };
}

test("validateUrl accepts a normal https url", () => {
  const v = validateUrl("https://example.com/page?x=1");
  assert.equal(v.ok, true);
  assert.equal(v.url, "https://example.com/page?x=1");
});

test("validateUrl blocks javascript/data/file protocols", () => {
  for (const evil of ["javascript:alert(1)", "data:text/html,hi", "file:///etc/passwd"]) {
    assert.equal(validateUrl(evil).ok, false, evil);
  }
});

test("validateUrl blocks userinfo and private hosts", () => {
  assert.equal(validateUrl("https://user:pass@example.com/").ok, false);
  assert.equal(validateUrl("http://localhost:8080/").ok, false);
  assert.equal(validateUrl("http://169.254.169.254/latest/meta-data/").ok, false);
  assert.equal(validateUrl("http://10.0.0.1/").ok, false);
});

test("validateUrl enforces length and control characters", () => {
  assert.equal(validateUrl("https://a.com/" + "x".repeat(MAX_URL_LENGTH)).ok, false);
  assert.equal(validateUrl("https://a.com/\u0000").ok, false);
});

test("full flow: shorten, stats, redirect, 404", async () => {
  const { server, base } = getServer();
  try {
    const { res, json } = await post(base, { url: "https://example.com/page" });
    assert.equal(res.status, 201);
    assert.match(json.code, /^[0-9a-zA-Z]{8}$/);
    assert.ok(json.shortUrl.endsWith(`/${json.code}`));

    const stats = await (await fetch(`${base}/${json.code}/stats`)).json();
    assert.equal(stats.hits, 0);

    const redirect = await fetch(`${base}/${json.code}`, { redirect: "manual" });
    assert.equal(redirect.status, 302);
    assert.equal(redirect.headers.get("location"), "https://example.com/page");

    const after = await (await fetch(`${base}/${json.code}/stats`)).json();
    assert.equal(after.hits, 1);

    const missing = await fetch(`${base}/zzzzzzzz`, { redirect: "manual" });
    assert.equal(missing.status, 404);
  } finally {
    server.close();
  }
});

test("rejects invalid payloads and unsafe urls with 400", async () => {
  const { server, base } = getServer();
  try {
    const bad = await fetch(`${base}/shorten`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url: "javascript:alert(1)" }),
    });
    assert.equal(bad.status, 400);

    const notObject = await fetch(`${base}/shorten`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify([1, 2, 3]),
    });
    assert.equal(notObject.status, 400);

    const missing = await post(base, {});
    assert.equal(missing.res.status, 400);
  } finally {
    server.close();
  }
});

test("rate limiter returns 429 after max requests", async () => {
  const app = createApp({ shortenLimit: { windowMs: 60_000, max: 3 } });
  const server = app.listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    for (let i = 0; i < 3; i += 1) {
      const r = await post(base, { url: `https://example.com/${i}` });
      assert.equal(r.res.status, 201);
    }
    const blocked = await post(base, { url: "https://example.com/overflow" });
    assert.equal(blocked.res.status, 429);
    assert.equal(blocked.json.error, "rate limit exceeded, slow down");
  } finally {
    server.close();
  }
});

test("store codes are unique and collide-checked", () => {
  const store = new UrlStore();
  const codes = new Set();
  for (let i = 0; i < 500; i += 1) {
    const entry = store.put(`https://example.com/${i}`);
    assert.ok(!codes.has(entry.code), `duplicate code ${entry.code}`);
    codes.add(entry.code);
  }
  assert.equal(store.size, 500);
});

test("store entries expire after ttl", async () => {
  const store = new UrlStore({ ttlMs: 30 });
  const entry = store.put("https://example.com/soon");
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(store.get(entry.code), null);
  assert.equal(store.size, 0);
});
