"use strict";

const crypto = require("crypto");

const ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const ID_LENGTH = 8;
const DEFAULT_TTL_MS = 24 * 60 * 60 * 1000; // entries expire after 24h

/**
 * In-memory URL store with TTL expiry and cryptographically random codes.
 *
 * Codes are generated with crypto.randomBytes and mapped to a base62 alphabet,
 * giving ~62^8 (about 2.2e14) possible codes - enumeration-resistant and
 * collision-checked on insert.
 */
class UrlStore {
  constructor({ ttlMs = DEFAULT_TTL_MS } = {}) {
    this.urls = new Map(); // code -> entry
    this.ttlMs = ttlMs;
  }

  newCode() {
    const bytes = crypto.randomBytes(ID_LENGTH);
    let code = "";
    for (let i = 0; i < ID_LENGTH; i += 1) {
      code += ALPHABET[bytes[i] % ALPHABET.length];
    }
    return code;
  }

  put(longUrl) {
    this.sweep();
    let code = this.newCode();
    // Collision retry: expected frequency is negligible, but never overwrite.
    while (this.urls.has(code)) {
      code = this.newCode();
    }
    const now = Date.now();
    const entry = { code, longUrl, createdAt: now, hits: 0, expiresAt: now + this.ttlMs };
    this.urls.set(code, entry);
    return entry;
  }

  get(code) {
    this.sweep();
    const entry = this.urls.get(code);
    if (!entry) return null;
    if (entry.expiresAt <= Date.now()) {
      this.urls.delete(code);
      return null;
    }
    entry.hits += 1;
    return entry;
  }

  peek(code) {
    return this.urls.get(code) || null;
  }

  sweep() {
    const now = Date.now();
    for (const [code, entry] of this.urls) {
      if (entry.expiresAt <= now) this.urls.delete(code);
    }
  }

  get size() {
    this.sweep();
    return this.urls.size;
  }
}

module.exports = { UrlStore, DEFAULT_TTL_MS };
