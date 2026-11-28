# shortn

A security-hardened URL shortener API. Express + Helmet, rate limited,
strictly validated input, SSRF-resistant, with a TTL'd in-memory store and
enumeration-resistant codes. Small on purpose: every line is defensible.

## API

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/healthz` | liveness check |
| `POST` | `/shorten` | body `{"url": "https://..."}` → `201 {"code","shortUrl","expiresAt"}` |
| `GET` | `/:code` | 302 redirect to the stored URL |
| `GET` | `/:code/stats` | `{code, hits, createdAt, expiresAt}` |

## Run

```bash
npm install
npm start          # listens on :3000 (override with PORT)
npm test           # 9 integration/unit tests, zero test dependencies
```

Docker:

```bash
docker build -t shortn .
docker run -p 3000:3000 shortn
```

## Security posture

- **Rate limiting** on `POST /shorten` via `express-rate-limit` (30 per 15 min
  default; tunable, test asserts 429 behaviour).
- **URL validation** (`src/validate.js`):
  - only `http`/`https` — `javascript:`, `data:`, `file:` are refused;
  - userinfo (`user:pass@`) refused — blocks credential-embedded phishing URLs;
  - localhost, loopback, RFC-1918 and 169.254.169.254 (cloud metadata)
    hostnames refused — SSRF hardening;
  - 2048-char absolute cap and control-character rejection.
- **Hardening headers** via Helmet, CSP default-src 'self', no-referrer,
  `x-powered-by` disabled.
- **Request body capped** at 16 KB.
- **Enumeration-resistant codes**: 8-character base62 from
  `crypto.randomBytes` (~62^8 ≈ 2.2×10¹⁴ space), collision-checked.
- **TTL'd store**: entries expire after 24 h; expired entries are swept on
  access; `/stats` does not inflate hit counters.
- **Redirect safety**: 302 to the exact validated absolute URL only; unknown
  or malformed codes return 404, never a redirect.
- **CI**: tests on Node 18/20/22 + `npm audit --audit-level=high`.

## Design notes

- The store is in-memory and process-local: this is a self-contained demo of
  correct API/hardening patterns, not a SaaS. Swapping `UrlStore` for Redis is
  a one-file change (the interface is `put`/`get`/`peek`).
- Tests use Node's built-in `node:test` runner against a real server on an
  ephemeral port — no test framework dependencies.

## License

MIT
