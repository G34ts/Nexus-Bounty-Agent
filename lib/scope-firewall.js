'use strict';

/**
 * NEXUS-BOUNTY :: Scope Firewall & SSRF Target Vetting
 * Extracted from server.js (Phase 3B).
 */

const net = require('node:net');
const dns = require('node:dns').promises;

function createScopeFirewall({ currentScope, scopeTargets, store }) {
const DOMAIN_RE = /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_RE = /^[a-z]{2,63}$/;
const HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

/**
 * Strict target grammar. Rejects anything that could be mistaken for a shell
 * token, flag, URL, or path: `; | & $ ` ( ) < > space \n ' " *` and friends
 * simply cannot appear in a valid label.
 */
function validateDomain(raw) {
  if (typeof raw !== 'string') return { ok: false, reason: 'target must be a string' };
  const input = raw.trim().toLowerCase();

  if (input.length === 0) return { ok: false, reason: 'target is empty' };
  if (input.length > 253) return { ok: false, reason: 'target exceeds 253 characters' };
  if (input.includes('..')) return { ok: false, reason: 'target contains an empty label' };
  if (input.startsWith('*') || input.includes('*')) {
    return { ok: false, reason: 'wildcards are not accepted - submit the apex domain' };
  }
  if (/[/\\:@?#%\s]/.test(input)) {
    return { ok: false, reason: 'target must be a bare hostname (no scheme, port, path or spaces)' };
  }
  /* A bare IPv4 literal is a valid target for a lab host (DVWA on the LAN).
       The SSRF guard still decides whether it may actually be scanned. */
    if (net.isIPv4(input)) {
      return { ok: true, domain: input, isIp: true };
    }

    if (!DOMAIN_RE.test(input)) {
      return { ok: false, reason: 'target fails domain regex ^[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}$' };
    }

  const labels = input.split('.');
  for (const label of labels) {
    if (!LABEL_RE.test(label)) {
      return { ok: false, reason: `invalid label "${label}" (RFC1035)` };
    }
  }
  const tld = labels[labels.length - 1];
  if (!TLD_RE.test(tld)) return { ok: false, reason: 'invalid top level domain' };
  if (labels.length < 2) return { ok: false, reason: 'target must be a fully qualified domain' };

  return { ok: true, domain: input };
}

/**
 * Scan targets are richer than scope targets.
 *
 *   client.example                     host
 *   client.example:8443                host + port
 *   https://client.example:8443/admin  scheme + host + port + path
 *
 * The scope unit stays the hostname (that is what subfinder enumerates and
 * what the allow-list vets), while port/path become seeds so httpx and katana
 * actually probe the service the operator named. Anything that is not plain
 * host/host:port/http(s) URL is rejected with a reason the UI can show.
 */
function parseScanTarget(raw) {
  if (typeof raw !== 'string') return { ok: false, reason: 'target must be a string' };
  let input = raw.trim();
  if (!input) return { ok: false, reason: 'target is empty' };
  if (input.length > 2048) return { ok: false, reason: 'target exceeds 2048 characters' };
  if (/[\s\\'"]/.test(input)) return { ok: false, reason: 'target contains whitespace or quotes' };
  if (input.includes('*')) return { ok: false, reason: 'wildcards are not accepted - submit the apex domain' };
  if (input.includes('@')) return { ok: false, reason: 'credentials in a URL are not accepted' };

  let scheme = '';
  let rest = input;

  const schemeMatch = rest.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  if (schemeMatch) {
    scheme = schemeMatch[1].toLowerCase();
    if (scheme !== 'http' && scheme !== 'https') {
      return { ok: false, reason: `scheme "${scheme}" is not supported - use http or https` };
    }
    rest = rest.slice(schemeMatch[0].length);
  }

  const hashAt = rest.indexOf('#');
  if (hashAt >= 0) rest = rest.slice(0, hashAt);

  let authority = rest;
  let pathPart = '';
  const slashAt = rest.indexOf('/');
  if (slashAt >= 0) {
    authority = rest.slice(0, slashAt);
    pathPart = rest.slice(slashAt);
  }

  let host = authority;
  let port = '';
  const portMatch = authority.match(/^(.+):(\d{1,5})$/);
  if (portMatch) {
    host = portMatch[1];
    port = portMatch[2];
  } else if (authority.includes(':')) {
    return { ok: false, reason: 'target must be a host, host:port or an http(s) URL' };
  }

  const grammar = validateDomain(host);
  if (!grammar.ok) return { ok: false, reason: grammar.reason };

  if (port) {
    const numeric = Number(port);
    if (!Number.isInteger(numeric) || numeric < 1 || numeric > 65535) {
      return { ok: false, reason: 'port must be a number between 1 and 65535' };
    }
    port = String(numeric);
  }

  if (pathPart && (pathPart.includes('..') || /[\u0000-\u001f]/.test(pathPart))) {
    return { ok: false, reason: 'path contains a traversal sequence or control character' };
  }

  const authorityOut = port ? `${grammar.domain}:${port}` : grammar.domain;
  const seeds = [];
  if (scheme) {
    seeds.push(`${scheme}://${authorityOut}${pathPart}`);
  } else {
    seeds.push(`https://${authorityOut}${pathPart}`);
    seeds.push(`http://${authorityOut}${pathPart}`);
  }

  return {
    ok: true,
    host: grammar.domain,
    port: port || '',
    scheme: scheme || null,
    path: pathPart || '',
    seeds: [...new Set(seeds)],
  };
}

/** Is `host` inside `apex` (apex itself or a subdomain)? */
function inApexScope(host, apex) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  const a = String(apex || '').toLowerCase();
  return h === a || h.endsWith(`.${a}`);
}

/** Match a host against the out-of-scope list. */
function isOutOfScope(domain, list = currentScope().outOfScope) {
  const d = String(domain || '').toLowerCase();
  for (const rawEntry of list) {
    const entry = String(rawEntry || '').trim().toLowerCase();
    if (!entry) continue;
    if (entry === '*') return true;
    if (entry.startsWith('*.')) {
      const suffix = entry.slice(2);
      if (d === suffix || d.endsWith(`.${suffix}`)) return true;
    } else if (d === entry || d.endsWith(`.${entry}`)) {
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
    // No BigInt-free prefix compare for v6: normalise through a 128-bit buffer.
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
      if (rem === 0) return true;
      const mask = 0xff << (8 - rem);
      return (a[full] & mask) === (b[full] & mask);
    } catch (_) {
      return false;
    }
  }

  return false;
}

function isBlockedAddress(address) {
  if (!address) return true;
  if (net.isIPv4(address)) return currentScope().blockedCidrs.some((c) => cidrContains(address, c));
  if (net.isIPv6(address)) {
    const lower = address.toLowerCase();
    const mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isBlockedAddress(mapped[1]);
    return currentScope().blockedCidrs.some((c) => cidrContains(lower, c));
  }
  return true;
}

/**
 * Resolve a hostname and fail closed if *any* answer is a non-public address.
 * NXDOMAIN is not fatal (there is simply nothing to scan) but private answers
 * are a hard stop: that is an SSRF attempt against the operator's own network.
 */
async function assertPublicHost(host, extraCidrs = []) {
  const addresses = [];
  try {
    const records = await dns.lookup(host, { all: true, verbatim: true });
    for (const r of records) addresses.push(r.address);
  } catch (err) {
    return {
      ok: true,
      resolved: false,
      addresses,
      warning: `DNS resolution failed (${err.code || err.message}) - proceeding, host may not exist`,
    };
  }

  const inPrivateAllowlist = (address) =>
    (currentScope().privateAllowlist || []).some((cidr) => cidrContains(address, cidr));

  for (const address of addresses) {
    /* An operator-declared lab range is the one exception to the SSRF guard. */
    if (inPrivateAllowlist(address)) continue;
    if (isBlockedAddress(address)) {
      return {
        ok: false,
        resolved: true,
        addresses,
        reason: `target resolves to non-public address ${address} (SSRF guard)`,
      };
    }
    for (const cidr of extraCidrs) {
      if (cidrContains(address, cidr)) {
        return {
          ok: false,
          resolved: true,
          addresses,
          reason: `target resolves into target blacklist CIDR ${cidr}`,
        };
      }
    }
  }

  return { ok: true, resolved: true, addresses };
}

/**
 * Full pre-flight for a target submission: grammar -> policy -> DNS.
 * Returns a normalised record or a machine-readable rejection.
 */
async function vetTarget(rawTarget, opts = {}) {
  const grammar = validateDomain(rawTarget);
  if (!grammar.ok) return { ok: false, code: 'INVALID_TARGET', reason: grammar.reason };

  const domain = grammar.domain;

  /* A private IP literal is only scannable when the operator named its range in
     config/scope.json -> privateAllowlist. Everything else keeps the SSRF guard. */
  if (grammar.isIp) {
    const allowed = (currentScope().privateAllowlist || []).some((cidr) => cidrContains(domain, cidr));
    if (!allowed && isBlockedAddress(domain)) {
      return {
        ok: false,
        code: 'PRIVATE_IP_NOT_ALLOWED',
        reason: `${domain} is a private address. Add the range to privateAllowlist in config/scope.json to scan your own lab.`,
      };
    }
  }

  if (isOutOfScope(domain)) {
    return { ok: false, code: 'OUT_OF_SCOPE', reason: `${domain} matches the out-of-scope list` };
  }

  /* An imported program list is authoritative when enforcement is on: a target
     that is not on it is rejected here, before any tool starts. */
  const imported = scopeTargets.allows(opts.url || domain);
  if (!imported.ok) {
    return { ok: false, code: 'NOT_IN_IMPORTED_SCOPE', reason: `${imported.reason} (config/scope-targets.json)` };
  }

  const stored = opts.targetRecord || store.getTargetByDomain(domain);
  const extraCidrs = [];
  if (stored?.blacklist_cidrs) {
    try {
      const parsed = JSON.parse(stored.blacklist_cidrs);
      if (Array.isArray(parsed)) extraCidrs.push(...parsed.filter((c) => typeof c === 'string'));
    } catch (_) {
      /* malformed row: ignore */
    }
  }

  const dnsCheck = await assertPublicHost(domain, extraCidrs);
  if (!dnsCheck.ok) {
    return { ok: false, code: 'BLOCKED_ADDRESS', reason: dnsCheck.reason, addresses: dnsCheck.addresses };
  }

  return {
    ok: true,
    domain,
    target: stored || null,
    addresses: dnsCheck.addresses,
    warning: dnsCheck.warning || null,
  };
}

/** Re-validate a discovered host before it is handed to the next tool. */
/**
 * Lab apps often emit absolute links pointing at localhost (DVWA bakes its
 * BASE_URL in). When the target is an IP on the allowlist, those links are the
 * same service under a different name — rewrite to the target so the crawl can
 * continue, then let the normal scope check decide.
 */
function rewriteLabAlias(url, apex) {
  if (!net.isIPv4(String(apex || ''))) return url;
  return String(url).replace(/\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?=[:/]|$)/i, `//${apex}`);
}

function validateDiscoveredHost(host, apex, exactHost = null) {
  const h = String(host || '').trim().toLowerCase();
  /* Exact mode: one host, nothing else. Checked before the apex rule so the
     rejection says why instead of "escapes apex scope". */
  if (exactHost && h !== String(exactHost).toLowerCase()) {
    return { ok: false, reason: `host is outside exact scope ${exactHost}` };
  }
  const apexIsIp = net.isIPv4(String(apex || ''));
  if (net.isIPv4(h) || apexIsIp) {
    if (h !== String(apex || '').toLowerCase()) {
      return { ok: false, reason: `host escapes apex scope ${apex}` };
    }
    if (isOutOfScope(h)) return { ok: false, reason: 'host matches out-of-scope list' };
    return { ok: true, host: h };
  }
  if (!HOST_RE.test(h)) return { ok: false, reason: 'host fails hostname grammar' };
  if (!inApexScope(h, apex)) return { ok: false, reason: `host escapes apex scope ${apex}` };
  if (isOutOfScope(h)) return { ok: false, reason: 'host matches out-of-scope list' };
  return { ok: true, host: h };
}

/**
 * Regex for katana's `-cs` (crawl scope), derived from the same apex the JS
 * validator uses so the two can never disagree about what is in scope.
 *
 * Anchored on the start of the authority so `evil-nmap.org` and
 * `nmap.org.attacker.tld` do not match, and it is escaped because an apex is
 * operator input. Matches the apex itself or any subdomain.
 */
function katanaScopeRegex(apex) {
  const host = String(apex || '').trim().toLowerCase();
  if (!host) return '^$';
  /* Only '.' is regex-significant: validateTarget already guarantees the apex
     is [a-z0-9.-], so no other metacharacter can reach this pattern. */
  const dotted = host.split('.').join('\.');
  /* IPv4 targets are crawled by literal address - matching only that address
     keeps the crawler from wandering onto the rest of the /24. */
  if (net.isIPv4(host)) return '^https?://' + dotted + '(?::[0-9]+)?(?:/|$)';
  return '^https?://([a-z0-9-]+\\.)*' + dotted + '(?::[0-9]+)?(?:/|$)';
}

  return {
    DOMAIN_RE,
    LABEL_RE,
    TLD_RE,
    HOST_RE,
    validateDomain,
    parseScanTarget,
    inApexScope,
    isOutOfScope,
    cidrContains,
    isBlockedAddress,
    assertPublicHost,
    vetTarget,
    validateDiscoveredHost,
    rewriteLabAlias,
    katanaScopeRegex,
  };
}

module.exports = { createScopeFirewall };
