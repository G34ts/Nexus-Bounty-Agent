'use strict';

/**
 * NEXUS-BOUNTY :: Phase 1B Offline AST JavaScript Enricher (BishopFox/jsluice)
 * ---------------------------------------------------------------------------
 * Runs `jsluice urls` and `jsluice secrets` offline against JS bundles already
 * downloaded by Nexus (`mineJsEndpoints`) — ZERO extra HTTP requests to target.
 *
 * Extracts:
 *   - AST-resolved endpoints & HTTP methods (GET/POST/PUT/PATCH/DELETE)
 *   - Query and JSON body parameter names -> feeds `surface.json` & $0 Playbooks
 *   - Redacted candidate secret notices (never stores raw secret values)
 *
 * Guardrails:
 *   - `shell: false`, temp dir `0o700` cleaned in `finally`, `killTree` on timeout
 *   - Scope firewall enforced on every emitted URL
 *   - All secret snippets scrubbed via `lib/redact.js`
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const redactor = require('./redact');

const MAX_BUNDLES_DEFAULT = 40;
const MAX_BUNDLE_BYTES = 2 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 35_000;

function spawnCollect(cmd, args, { timeoutMs = DEFAULT_TIMEOUT_MS, killTree = null } = {}) {
  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let settled = false;
    let child;
    const finish = (code, err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (child && child.exitCode === null) {
        try {
          if (typeof killTree === 'function') killTree(child.pid);
          else child.kill('SIGKILL');
        } catch (_) { /* already dead */ }
      }
      resolve({ code, stdout, stderr, error: err || null });
    };
    const timer = setTimeout(() => finish(-1, 'timeout'), Math.max(4000, Number(timeoutMs) || DEFAULT_TIMEOUT_MS));
    try {
      child = spawn(cmd, args, { shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (err) {
      finish(-1, err.message);
      return;
    }
    child.stdout.on('data', (chunk) => {
      if (stdout.length < 4 * 1024 * 1024) stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk) => {
      if (stderr.length < 8192) stderr += chunk.toString('utf8');
    });
    child.on('error', (err) => finish(-1, err.message));
    child.on('close', (code) => finish(code ?? 0, null));
  });
}

function maskSecretValue(raw) {
  const s = String(raw || '').trim();
  if (!s) return '[redacted]';
  if (s.length <= 10) return '[redacted]';
  return `${s.slice(0, 4)}...${s.slice(-4)}`;
}

function parseJsonLines(text) {
  const out = [];
  for (const line of String(text || '').split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t[0] !== '{') continue;
    try {
      out.push(JSON.parse(t));
    } catch (_) { /* ignore malformed line */ }
  }
  return out;
}

async function runJsluiceEnricher({
  tool,
  bundles = [],
  apex = '',
  exactHost = false,
  allowUrl = () => true,
  validateDiscoveredHost = () => ({ ok: true }),
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxBundles = MAX_BUNDLES_DEFAULT,
  killTree = null,
} = {}) {
  if (!tool || !tool.ok || !tool.cmd) {
    return {
      ok: true,
      skipped: (tool && tool.reason) || 'jsluice binary not installed',
      bundlesAnalyzed: 0,
      endpoints: [],
      points: [],
      secrets: [],
    };
  }

  const validBundles = (Array.isArray(bundles) ? bundles : [])
    .filter((b) => b && typeof b.text === 'string' && b.text.length > 0 && b.url)
    .slice(0, Math.max(1, Number(maxBundles) || MAX_BUNDLES_DEFAULT));

  if (!validBundles.length) {
    return {
      ok: true,
      skipped: 'no JS bundles to analyze',
      bundlesAnalyzed: 0,
      endpoints: [],
      points: [],
      secrets: [],
    };
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-jsluice-'));
  try {
    try { fs.chmodSync(tmpDir, 0o700); } catch (_) { /* windows */ }

    const byOrigin = new Map();
    const fileToSourceUrl = new Map();
    let idx = 0;

    for (const b of validBundles) {
      let origin = '';
      try { origin = new URL(b.url).origin; } catch (_) { continue; }
      const file = path.join(tmpDir, `bundle_${idx++}_${crypto.randomBytes(3).toString('hex')}.js`);
      fs.writeFileSync(file, b.text.slice(0, MAX_BUNDLE_BYTES), 'utf8');
      fileToSourceUrl.set(file, b.url);
      fileToSourceUrl.set(path.basename(file), b.url);
      if (!byOrigin.has(origin)) byOrigin.set(origin, []);
      byOrigin.get(origin).push(file);
    }

    const endpointSet = new Set();
    const pointMap = new Map();
    const secrets = [];
    const baseArgs = Array.isArray(tool.baseArgs) ? tool.baseArgs : [];

    const addPoint = (method, url, loc, param) => {
      const p = String(param || '').trim();
      if (!p || p.length > 80) return;
      const m = String(method || 'GET').toUpperCase();
      const key = `${m}|${url}|${loc}|${p.toLowerCase()}`;
      if (pointMap.has(key)) return;
      pointMap.set(key, {
        method: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'].includes(m) ? m : 'GET',
        url,
        in: loc,
        param: p,
        source: 'jsluice',
      });
    };

    for (const [origin, files] of byOrigin.entries()) {
      const urlRes = await spawnCollect(
        tool.cmd,
        [...baseArgs, 'urls', '--resolve-paths', origin, ...files],
        { timeoutMs, killTree }
      );
      for (const rec of parseJsonLines(urlRes.stdout)) {
        const rawUrl = String(rec.url || '').trim();
        if (!rawUrl) continue;
        let parsed;
        try {
          parsed = new URL(rawUrl, origin);
        } catch (_) {
          continue;
        }
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') continue;
        const hc = validateDiscoveredHost(parsed.hostname, apex, exactHost);
        if (!hc || !hc.ok) continue;
        if (!allowUrl(parsed.href)) continue;

        endpointSet.add(parsed.href);
        const method = String(rec.method || 'GET').toUpperCase();

        for (const [k] of parsed.searchParams) {
          addPoint(method, parsed.href, 'query', k);
        }
        if (Array.isArray(rec.queryParams)) {
          for (const qp of rec.queryParams) addPoint(method, parsed.href, 'query', qp);
        }
        if (Array.isArray(rec.bodyParams)) {
          const writeMethod = method === 'GET' ? 'POST' : method;
          for (const bp of rec.bodyParams) addPoint(writeMethod, parsed.href, 'body_json', bp);
        }
      }
    }

    const allFiles = [...byOrigin.values()].flat();
    if (allFiles.length) {
      const secRes = await spawnCollect(
        tool.cmd,
        [...baseArgs, 'secrets', ...allFiles],
        { timeoutMs: Math.min(timeoutMs, 20_000), killTree }
      );
      const seenSec = new Set();
      for (const rec of parseJsonLines(secRes.stdout)) {
        const kind = String(rec.kind || rec.type || 'candidate').slice(0, 80);
        const srcFile = String(rec.filename || '');
        const sourceUrl = fileToSourceUrl.get(srcFile) || fileToSourceUrl.get(path.basename(srcFile)) || '';
        const dataObj = rec.data && typeof rec.data === 'object' ? rec.data : {};
        const firstVal = Object.values(dataObj).find((v) => typeof v === 'string' && v.trim()) || '';
        const masked = maskSecretValue(firstVal);
        const key = `${kind}|${sourceUrl}|${masked}`;
        if (seenSec.has(key)) continue;
        seenSec.add(key);
        secrets.push({
          kind,
          severity: String(rec.severity || 'info').toLowerCase(),
          sourceUrl: redactor.scrub(sourceUrl),
          maskedHint: masked,
          source: 'jsluice',
        });
      }
    }

    return {
      ok: true,
      skipped: null,
      bundlesAnalyzed: allFiles.length,
      endpoints: [...endpointSet],
      points: [...pointMap.values()],
      secrets: secrets.slice(0, 50),
    };
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) { /* ignore */ }
  }
}

module.exports = { runJsluiceEnricher, parseJsonLines, maskSecretValue };
