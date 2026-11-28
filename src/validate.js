"use strict";

const MAX_URL_LENGTH = 2048;

const BLOCKED_HOSTNAMES = new Set([
  "localhost", "127.0.0.1", "0.0.0.0", "::1", "[::1]",
  "169.254.169.254", // cloud metadata endpoint
]);

/**
 * Validate a URL submitted for shortening.
 *
 * Returns { ok: true, url } or { ok: false, reason }.
 *
 * Security rules:
 *  - absolute length cap (defence against parser DoS / header overflow)
 *  - only http/https protocols (blocks javascript:, data:, file:, vbscript:)
 *  - hostname required;userinfo (@ in authority) rejected (open-redirect phishing)
 *  - localhost, link-local and metadata endpoints rejected (SSRF hardening)
 */
function validateUrl(input) {
  if (typeof input !== "string" || input.trim() === "") {
    return { ok: false, reason: "url must be a non-empty string" };
  }
  const trimmed = input.trim();
  if (trimmed.length > MAX_URL_LENGTH) {
    return { ok: false, reason: `url exceeds ${MAX_URL_LENGTH} characters` };
  }
  // Control characters and whitespace inside URLs are never legitimate.
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    return { ok: false, reason: "url contains control characters" };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: "url is not a valid absolute URI" };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, reason: `protocol ${parsed.protocol} is not allowed` };
  }
  const hostname = parsed.hostname.toLowerCase();
  if (!hostname) {
    return { ok: false, reason: "url must include a hostname" };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "userinfo (@) in url is not allowed" };
  }
  if (BLOCKED_HOSTNAMES.has(hostname)) {
    return { ok: false, reason: "hostname is not allowed" };
  }
  // Link-local / loopback ranges: 127.x, 10.x, 172.16-31.x, 192.168.x, 169.254.x
  const ipv4 = hostname.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const octets = ipv4.slice(1).map(Number);
    const [a, b] = octets;
    const isPrivate =
      a === 127 ||
      a === 10 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254);
    if (isPrivate) {
      return { ok: false, reason: "hostname is not allowed" };
    }
  }
  return { ok: true, url: parsed.href };
}

module.exports = { validateUrl, MAX_URL_LENGTH };
