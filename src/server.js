"use strict";

const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { UrlStore } = require("./store");
const { validateUrl } = require("./validate");

const CODE_PATTERN = /^[0-9a-zA-Z]{8}$/;

/**
 * Build the express app. Kept as a factory so tests can create isolated
 * instances on ephemeral ports.
 */
function createApp({ store = new UrlStore(), shortenLimit = { windowMs: 15 * 60 * 1000, max: 30 } } = {}) {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", 1); // behind one reverse proxy layer
  app.use(helmet({
    contentSecurityPolicy: { directives: { defaultSrc: ["'self'"] } },
    referrerPolicy: { policy: "no-referrer" },
  }));
  app.use(express.json({ limit: "16kb" }));

  const shortenLimiter = rateLimit({
    windowMs: shortenLimit.windowMs,
    max: shortenLimit.max,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: "rate limit exceeded, slow down" },
  });

  app.get("/healthz", (_req, res) => res.json({ ok: true }));

  app.post("/shorten", shortenLimiter, (req, res) => {
    const body = req.body;
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return res.status(400).json({ error: "json object body required" });
    }
    const verdict = validateUrl(body.url);
    if (!verdict.ok) {
      return res.status(400).json({ error: verdict.reason });
    }
    const entry = store.put(verdict.url);
    return res.status(201).json({
      code: entry.code,
      shortUrl: `${req.protocol}://${req.get("host")}/${entry.code}`,
      expiresAt: new Date(entry.expiresAt).toISOString(),
    });
  });

  app.get("/:code/stats", (req, res) => {
    const entry = store.peek(req.params.code);
    if (!entry || !CODE_PATTERN.test(req.params.code)) {
      return res.status(404).json({ error: "not found" });
    }
    return res.json({
      code: entry.code,
      hits: entry.hits,
      createdAt: new Date(entry.createdAt).toISOString(),
      expiresAt: new Date(entry.expiresAt).toISOString(),
    });
  });

  app.get("/:code", (req, res) => {
    if (!CODE_PATTERN.test(req.params.code)) {
      return res.status(404).json({ error: "not found" });
    }
    const entry = store.get(req.params.code);
    if (!entry) {
      return res.status(404).json({ error: "not found" });
    }
    // Redirect to the exact stored absolute URL; no user-controlled path
    // appending, so no open-redirect surface beyond the validated original.
    return res.redirect(302, entry.longUrl);
  });

  return app;
}

function startServer(port = 0) {
  const store = new UrlStore();
  const app = createApp({ store });
  const server = app.listen(port, () => {});
  return { app, server, store };
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 3000;
  startServer(port);
  console.log(`shortn listening on :${port}`);
}

module.exports = { createApp, startServer };
