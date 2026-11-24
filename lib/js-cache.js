'use strict';

/**
 * NEXUS-BOUNTY :: JS discovery cache
 * ---------------------------------------------------------------------------
 * Repeated scans download and parse the same application bundles. This cache
 * remembers the routes a resource produced, keyed by URL + access scope, and
 * revalidates with the server's own ETag / Last-Modified before reuse.
 *
 * Boundaries that matter:
 *   - parserVersion is part of the entry; an extractor change invalidates it.
 *   - scope is part of the key; a different host/path context never reuses it.
 *   - scope is re-applied by the caller when cached routes are read, so a new
 *     exclusion removes routes that were once in scope.
 *   - a cache failure falls back to a normal fetch; it never fails the stage.
 *   - entries expire (default 7 days) and the directory is pruned by age.
 *
 * The cache stores discovery history, not vulnerability evidence. A route is
 * still only "tested" when an attempt row says so.
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const DEFAULT_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_ROUTES = 2000;

function hash(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

class DiscoveryCache {
  constructor({
    dir,
    version = '1',
    scope = '',
    ttlMs = DEFAULT_TTL_MS,
    maxEntries = 2000,
    now = () => Date.now(),
  } = {}) {
    this.dir = dir ? path.resolve(dir) : null;
    this.version = String(version);
    this.scope = String(scope);
    this.ttlMs = Math.max(0, Number(ttlMs) || DEFAULT_TTL_MS);
    this.maxEntries = Math.max(10, Number(maxEntries) || 2000);
    this.now = now;
    this.writes = 0;
  }

  enabled() {
    return Boolean(this.dir);
  }

  keyFor(url) {
    return hash(`${this.scope}\u0000${String(url)}`);
  }

  fileFor(url) {
    return path.join(this.dir, `${this.keyFor(url)}.json`);
  }

  get(url) {
    if (!this.enabled()) return null;
    try {
      const entry = JSON.parse(fs.readFileSync(this.fileFor(url), 'utf8'));
      if (!entry || entry.version !== this.version) return null;
      if (entry.scope !== this.scope) return null;
      if (entry.url !== String(url)) return null;
      if (this.ttlMs && this.now() - Number(entry.checkedAt || 0) > this.ttlMs) return null;
      return entry;
    } catch (_) {
      return null;
    }
  }

  /** Conditional headers for a resource, or an empty object. */
  conditional(url) {
    const entry = this.get(url);
    if (!entry) return {};
    if (entry.etag) return { 'If-None-Match': entry.etag };
    if (entry.lastModified) return { 'If-Modified-Since': entry.lastModified };
    return {};
  }

  touch(url) {
    const entry = this.get(url);
    if (!entry) return false;
    return this.write(entry.url, {
      etag: entry.etag,
      lastModified: entry.lastModified,
      sha256: entry.sha256,
      routes: entry.routes,
      scriptUrls: entry.scriptUrls,
      mapUrl: entry.mapUrl,
    });
  }

  save(url, { etag = null, lastModified = null, sha256 = null, routes = [], scriptUrls = [], mapUrl = null } = {}) {
    return this.write(url, { etag, lastModified, sha256, routes, scriptUrls, mapUrl });
  }

  write(url, { etag, lastModified, sha256, routes, scriptUrls, mapUrl }) {
    if (!this.enabled()) return false;
    try {
      fs.mkdirSync(this.dir, { recursive: true });
      const entry = {
        url: String(url),
        version: this.version,
        scope: this.scope,
        etag: etag || null,
        lastModified: lastModified || null,
        sha256: sha256 || null,
        routes: Array.isArray(routes) ? routes.slice(0, MAX_ROUTES) : [],
        scriptUrls: Array.isArray(scriptUrls) ? scriptUrls.slice(0, 100) : [],
        mapUrl: mapUrl || null,
        checkedAt: this.now(),
      };
      const target = this.fileFor(url);
      const tmp = `${target}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(entry));
      fs.renameSync(tmp, target);
      this.writes += 1;
      if (this.writes % 50 === 0) this.prune();
      return true;
    } catch (_) {
      return false;
    }
  }

  prune() {
    if (!this.enabled()) return 0;
    let removed = 0;
    try {
      const files = fs.readdirSync(this.dir).filter((name) => name.endsWith('.json'));
      if (files.length <= this.maxEntries) return 0;
      const rows = [];
      for (const name of files) {
        const full = path.join(this.dir, name);
        try { rows.push({ full, at: fs.statSync(full).mtimeMs }); } catch (_) { /* gone */ }
      }
      rows.sort((a, b) => a.at - b.at);
      for (const row of rows.slice(0, Math.max(0, rows.length - this.maxEntries))) {
        try { fs.unlinkSync(row.full); removed += 1; } catch (_) { /* gone */ }
      }
    } catch (_) { /* an unreadable cache is not a scan failure */ }
    return removed;
  }
}

module.exports = { DiscoveryCache, DEFAULT_TTL_MS, MAX_ROUTES };