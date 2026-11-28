'use strict';

/**
 * NEXUS-BOUNTY :: Phase 1A Passive Historical URL Stage (lc/gau)
 * ---------------------------------------------------------------------------
 * Queries passive public archives (Wayback, Common Crawl, OTX, URLScan) via
 * `gau` with ZERO requests sent to the target. Every emitted URL is filtered
 * through Nexus's scope firewall before entering the scan's endpoint pool.
 *
 * Guardrails:
 *   - `shell: false`, process tree killed via `killTree` on timeout.
 *   - `--subs` is ONLY passed when wildcard scope is authorised (`wildcard && !exactHost`).
 *   - Missing binary degrades cleanly (`skipped: 'gau not installed'`).
 */

const fs = require('node:fs');
const { spawn } = require('node:child_process');

const DEFAULT_BLACKLIST = 'png,jpg,jpeg,gif,svg,css,woff,woff2,ttf,eot,ico,mp4,webm,mp3,webp,avif,pdf,zip,gz,map';
const MAX_HOSTS_DEFAULT = 8;
const MAX_URLS_DEFAULT = 5000;
const DEFAULT_TIMEOUT_MS = 45_000;

function sanitizeHost(raw) {
  const s = String(raw || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
  if (!s || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(s)) return '';
  return s;
}

function runGauStage({
  tool,
  hosts = [],
  apex = '',
  exactHost = false,
  wildcard = false,
  allowUrl = () => true,
  validateDiscoveredHost = () => ({ ok: true }),
  outFile = null,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxHosts = MAX_HOSTS_DEFAULT,
  maxUrls = MAX_URLS_DEFAULT,
  killTree = null,
} = {}) {
  if (!tool || !tool.ok || !tool.cmd) {
    return Promise.resolve({
      ok: true,
      skipped: (tool && tool.reason) || 'gau binary not installed',
      urls: [],
      accepted: 0,
      rejected: 0,
      durationMs: 0,
    });
  }

  const uniqueHosts = [...new Set(
    (Array.isArray(hosts) && hosts.length ? hosts : [apex])
      .map(sanitizeHost)
      .filter(Boolean)
  )].slice(0, Math.max(1, Number(maxHosts) || MAX_HOSTS_DEFAULT));

  if (!uniqueHosts.length) {
    return Promise.resolve({
      ok: true,
      skipped: 'no valid host for gau',
      urls: [],
      accepted: 0,
      rejected: 0,
      durationMs: 0,
    });
  }

  const startedAt = Date.now();
  const useSubs = Boolean(wildcard && !exactHost);
  const args = [
    ...(Array.isArray(tool.baseArgs) ? tool.baseArgs : []),
    '--threads', '2',
    '--blacklist', DEFAULT_BLACKLIST,
    ...(useSubs ? ['--subs'] : []),
  ];

  return new Promise((resolve) => {
    const seen = new Set();
    const urls = [];
    let rejected = 0;
    let settled = false;
    let stderr = '';
    let buf = '';
    let child;

    const finish = (errMsg = null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (child && child.exitCode === null) {
        try {
          if (typeof killTree === 'function') killTree(child.pid);
          else child.kill('SIGKILL');
        } catch (_) { /* already dead */ }
      }
      if (outFile && urls.length) {
        try {
          fs.writeFileSync(outFile, `${urls.join('\n')}\n`, 'utf8');
        } catch (_) { /* non-fatal */ }
      }
      resolve({
        ok: !errMsg,
        skipped: null,
        error: errMsg || null,
        hostsQueried: uniqueHosts.length,
        usedSubs: useSubs,
        urls,
        accepted: urls.length,
        rejected,
        durationMs: Date.now() - startedAt,
      });
    };

    const timer = setTimeout(() => finish(null), Math.max(5000, Number(timeoutMs) || DEFAULT_TIMEOUT_MS));

    try {
      child = spawn(tool.cmd, args, {
        shell: false,
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (err) {
      finish(`spawn failed: ${err.message}`);
      return;
    }

    const ingestLine = (rawLine) => {
      if (urls.length >= maxUrls) return;
      const line = String(rawLine || '').trim();
      if (!line || !/^https?:\/\//i.test(line)) return;
      let parsed;
      try {
        parsed = new URL(line);
      } catch (_) {
        rejected += 1;
        return;
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        rejected += 1;
        return;
      }
      const hostCheck = validateDiscoveredHost(parsed.hostname, apex, exactHost);
      if (!hostCheck || !hostCheck.ok) {
        rejected += 1;
        return;
      }
      if (!allowUrl(parsed.href)) {
        rejected += 1;
        return;
      }
      if (seen.has(parsed.href)) return;
      seen.add(parsed.href);
      urls.push(parsed.href);
    };

    child.stdout.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() || '';
      for (const l of lines) ingestLine(l);
      if (urls.length >= maxUrls) finish(null);
    });

    child.stderr.on('data', (chunk) => {
      if (stderr.length < 4000) stderr += chunk.toString('utf8');
    });

    child.on('error', (err) => finish(`gau error: ${err.message}`));
    child.on('close', () => {
      if (buf) ingestLine(buf);
      finish(null);
    });

    try {
      child.stdin.write(`${uniqueHosts.join('\n')}\n`);
      child.stdin.end();
    } catch (_) { /* ignore broken pipe */ }
  });
}

module.exports = { runGauStage, sanitizeHost, DEFAULT_BLACKLIST };
