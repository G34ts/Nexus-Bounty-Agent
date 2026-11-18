'use strict';

/**
 * NEXUS-BOUNTY :: script scope guard (CLI path)
 * ---------------------------------------------------------------------------
 * The HTTP API reuses the server's vetTarget(); the CLI cannot require
 * server.js without starting a listener, so this is the same policy in a
 * smaller form. It fails closed: an unparseable URL, a private address that is
 * not in privateAllowlist, or a host matching outOfScope is rejected before a
 * template runs.
 *
 * Keep this aligned with the guardrail block in server.js. If the scope file
 * grows a new rule, add it in both places.
 */

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const dns = require('node:dns').promises;
const scopeTargets = require('../scope-targets');

const ROOT = path.join(__dirname, '..', '..');
const DEFAULTS = {
  outOfScope: ['*.gov', '*.mil', 'example.com', 'example.net', 'example.org', 'localhost'],
  blockedCidrs: [
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
    '172.16.0.0/12', '192.0.0.0/24', '192.168.0.0/16', '198.18.0.0/15',
    '224.0.0.0/4', '240.0.0.0/4', '::1/128', 'fc00::/7', 'fe80::/10',
  ],
  privateAllowlist: [],
};

function loadRules() {
  const rules = { ...DEFAULTS, outOfScope: [...DEFAULTS.outOfScope], blockedCidrs: [...DEFAULTS.blockedCidrs], privateAllowlist: [] };
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(ROOT, 'config', 'scope.json'), 'utf8'));
    if (Array.isArray(raw.outOfScope)) rules.outOfScope = raw.outOfScope;
    if (Array.isArray(raw.blockedCidrs)) rules.blockedCidrs = raw.blockedCidrs;
    if (Array.isArray(raw.privateAllowlist)) rules.privateAllowlist = raw.privateAllowlist;
  } catch (_) { /* defaults fail closed */ }
  if (process.env.NEXUS_OUT_OF_SCOPE) {
    rules.outOfScope = process.env.NEXUS_OUT_OF_SCOPE.split(',').map((entry) => entry.trim()).filter(Boolean);
  }
  if (process.env.NEXUS_PRIVATE_ALLOWLIST) {
    rules.privateAllowlist = process.env.NEXUS_PRIVATE_ALLOWLIST.split(',').map((entry) => entry.trim()).filter(Boolean);
  }
  return rules;
}

function isOutOfScope(host, list) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  for (const raw of list) {
    const entry = String(raw || '').trim().toLowerCase();
    if (!entry) continue;
    if (entry === '*') return true;
    if (entry.startsWith('*.')) {
      const suffix = entry.slice(2);
      if (h === suffix || h.endsWith(`.${suffix}`)) return true;
    } else if (h === entry || h.endsWith(`.${entry}`)) {
      return true;
    }
  }
  return false;
}

function ipv4ToInt(ip) {
  return ip.split('.').reduce((acc, octet) => ((acc << 8) + Number(octet)) >>> 0, 0);
}

function cidrContains(ip, cidr) {
  const [base, bitsRaw] = String(cidr).split('/');
  const bits = Number(bitsRaw);
  if (!Number.isInteger(bits)) return false;
  if (net.isIPv4(ip) && net.isIPv4(base)) {
    if (bits < 0 || bits > 32) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return ((ipv4ToInt(ip) & mask) >>> 0) === ((ipv4ToInt(base) & mask) >>> 0);
  }
  if (net.isIPv6(ip) && net.isIPv6(base)) {
    const toBuf = (addr) => {
      const sections = addr.split('::');
      const head = sections[0] ? sections[0].split(':') : [];
      const tail = sections[1] ? sections[1].split(':') : [];
      const fill = 8 - head.length - tail.length;
      const groups = [...head, ...Array(Math.max(fill, 0)).fill('0'), ...tail];
      const buf = Buffer.alloc(16);
      groups.forEach((g, i) => buf.writeUInt16BE(parseInt(g || '0', 16) & 0xffff, i * 2));
      return buf;
    };
    try {
      const a = toBuf(ip);
      const b = toBuf(base);
      const full = Math.floor(bits / 8);
      const rem = bits % 8;
      if (a.subarray(0, full).compare(b.subarray(0, full)) !== 0) return false;
      if (!rem) return true;
      return (a[full] & (0xff << (8 - rem))) === (b[full] & (0xff << (8 - rem)));
    } catch (_) { return false; }
  }
  return false;
}

function isBlocked(address, rules) {
  if (!address) return true;
  if (net.isIPv4(address)) return rules.blockedCidrs.some((cidr) => cidrContains(address, cidr));
  if (net.isIPv6(address)) {
    const lower = address.toLowerCase();
    const mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isBlocked(mapped[1], rules);
    return rules.blockedCidrs.some((cidr) => cidrContains(lower, cidr));
  }
  return true;
}

function inAllowlist(address, rules) {
  return rules.privateAllowlist.some((cidr) => cidrContains(address, cidr));
}

async function checkTarget(input, options = {}) {
  let raw = String(input || '').trim();
  if (!raw) return { ok: false, code: 'INVALID_TARGET', reason: 'target is required' };
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = `https://${raw}`;
  let url;
  try { url = new URL(raw); } catch (_) { return { ok: false, code: 'INVALID_TARGET', reason: 'not a URL' }; }
  if (!['http:', 'https:'].includes(url.protocol)) {
    return { ok: false, code: 'INVALID_TARGET', reason: 'only http(s) targets are allowed' };
  }
  if (url.username || url.password) {
    return { ok: false, code: 'INVALID_TARGET', reason: 'credentials in a URL are not accepted' };
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  if (!host) return { ok: false, code: 'INVALID_TARGET', reason: 'missing host' };
  /* Same grammar the API applies: a single-label host (`http://x`) is not a
     target, even though `new URL` accepts it. */
  if (!net.isIP(host) && !/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)) {
    return { ok: false, code: 'INVALID_TARGET', reason: 'host fails hostname grammar' };
  }

  const rules = options.rules || loadRules();
  if (isOutOfScope(host, rules.outOfScope)) {
    return { ok: false, code: 'OUT_OF_SCOPE', reason: `${host} matches the out-of-scope list` };
  }

  /* Same imported-list gate the HTTP API applies, so the CLI cannot run a
     template against a host the program did not authorise. */
  const imported = scopeTargets.allows(url.toString());
  if (!imported.ok) {
    return { ok: false, code: 'NOT_IN_IMPORTED_SCOPE', reason: `${imported.reason} (config/scope-targets.json)` };
  }

  const literal = net.isIP(host) ? host : null;
  if (literal) {
    if (!inAllowlist(literal, rules) && isBlocked(literal, rules)) {
      return {
        ok: false,
        code: 'PRIVATE_IP_NOT_ALLOWED',
        reason: `${literal} is private. Add its range to privateAllowlist in config/scope.json.`,
      };
    }
    return { ok: true, host, url: url.toString(), addresses: [literal] };
  }

  let addresses = [];
  try {
    const records = await dns.lookup(host, { all: true, verbatim: true });
    addresses = records.map((record) => record.address);
  } catch (err) {
    return { ok: true, host, url: url.toString(), addresses, warning: `DNS failed: ${err.code || err.message}` };
  }

  for (const address of addresses) {
    if (inAllowlist(address, rules)) continue;
    if (isBlocked(address, rules)) {
      return {
        ok: false,
        code: 'BLOCKED_ADDRESS',
        reason: `${host} resolves to non-public ${address} (SSRF guard)`,
      };
    }
  }
  return { ok: true, host, url: url.toString(), addresses };
}

module.exports = { checkTarget, loadRules, cidrContains, isOutOfScope };