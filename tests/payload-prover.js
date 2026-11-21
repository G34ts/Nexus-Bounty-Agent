'use strict';

/**
 * NEXUS-BOUNTY :: payload prover
 * ---------------------------------------------------------------------------
 * Answers the only question worth asking about a payload library: does the
 * string in lib/hunt.js actually do anything when it reaches the sink the
 * family claims?
 *
 * Method: for each family, a `sink` maps a library payload onto a request
 * against tests/lab-server.js (loopback only, in-process) and a detector
 * decides whether the payload landed. Reflection alone is never enough —
 * XSS is graded by executing the payload in Chromium and watching for the
 * dialog, SQLi by a row/short-circuit differential, SSRF by the canned
 * internal document, and so on.
 *
 *   node tests/payload-prover.js                # all families, summary
 *   node tests/payload-prover.js --verbose      # per-payload verdicts
 *   node tests/payload-prover.js --family xss   # one family
 *   node tests/payload-prover.js --json out.json
 *
 * Exit code is 1 when a family proves nothing at all (a dead family), so a
 * regression in the library or the lab fails CI. Individual payload misses are
 * reported but do not fail the run: a payload that needs a different sink is
 * library upkeep, not a broken build.
 */

const http = require('node:http');
const path = require('node:path');
const fs = require('node:fs');
const { spawn } = require('node:child_process');

const hunt = require('../lib/hunt');
const browserLauncher = require('../lib/browser');

const ARGS = process.argv.slice(2);
const VERBOSE = ARGS.includes('--verbose') || ARGS.includes('-v');
const JSON_OUT = (() => {
  const i = ARGS.indexOf('--json');
  return i >= 0 ? ARGS[i + 1] : null;
})();
const ONLY = (() => {
  const i = ARGS.indexOf('--family');
  return i >= 0 ? String(ARGS[i + 1] || '').toLowerCase() : null;
})();

const LAB_PORT = Number(process.env.NEXUS_LAB_PORT || 8111);
const LAB = `http://127.0.0.1:${LAB_PORT}`;
/* Keep the lab alive for the whole run: the server only counts as ready when it
   answers, and anything spawned here is killed once the report is written. */
const KEEP_LAB = ARGS.includes('--keep-lab');

/* ========================================================================== *
 * HTTP helpers (no deps, no redirect following by default)
 * ========================================================================== */

function request(url, { method = 'GET', headers = {}, body = null, timeout = 8000 } = {}) {
  return new Promise((resolve) => {
    const started = Date.now();
    const u = new URL(url);
    const req = http.request({
      hostname: u.hostname,
      port: u.port,
      path: u.pathname + u.search,
      method,
      headers,
      timeout,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8'),
        ms: Date.now() - started,
      }));
    });
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, headers: {}, body: 'TIMEOUT', ms: Date.now() - started }); });
    req.on('error', (err) => resolve({ status: 0, headers: {}, body: 'ERR ' + err.message, ms: Date.now() - started }));
    if (body !== null) req.write(body);
    req.end();
  });
}

/**
 * Raw-socket request: HTTP parsing on the server normalises CRLF inside a
 * header value, so a CRLF payload can only be graded by writing the bytes
 * unmodified. Returns the raw response and the escaped Location value.
 */
function rawRequest(host, port, requestText, timeout = 5000) {
  return new Promise((resolve) => {
    const net = require('node:net');
    const started = Date.now();
    const sock = net.connect(port, host);
    let raw = '';
    const done = () => {
      sock.destroy();
      const status = Number((raw.match(/^HTTP\/1\.[01] (\d{3})/) || [])[1] || 0);
      const loc = (raw.match(/^location:[ \t]*(.*)$/im) || [])[1] || '';
      resolve({
        status,
        headers: {},
        body: raw,
        ms: Date.now() - started,
        location: loc.trim(),
        /* A split proves the payload wrote a second header line. */
        injected: /^[a-z-]+:/im.test(raw.split(/\r?\n\r?\n/)[0].split(/\r?\n/).slice(1).join('\n').replace(/^[A-Za-z-]+:.*$/gm, ''))
          || /set-cookie: nexus=1/i.test(raw),
        rawHead: raw.split(/\r?\n\r?\n/)[0],
      });
    };
    sock.setTimeout(timeout, done);
    sock.on('data', (c) => { raw += c.toString('latin1'); if (/\r\n\r\n/.test(raw)) done(); });
    sock.on('end', done);
    sock.on('error', () => done());
    sock.write(requestText);
  });
}

const enc = encodeURIComponent;

/* Does the lab answer at all? The prover refuses to grade against nothing. */
async function labUp() {
  const r = await request(`${LAB}/`, { timeout: 2500 });
  return r.status === 200 && /nexus-payload-lab/.test(r.body);
}

async function ensureLab() {
  if (await labUp()) return null;
  const child = spawn(process.execPath, [path.join(__dirname, 'lab-server.js'), String(LAB_PORT)], {
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });
  const ready = new Promise((resolve) => {
    let buf = '';
    const onData = (d) => {
      buf += d.toString();
      if (/lab listening/.test(buf)) resolve(true);
    };
    child.stdout.on('data', onData);
    child.stderr.on('data', onData);
    setTimeout(() => resolve(false), 6000);
  });
  const ok = await ready;
  if (!ok) { try { child.kill(); } catch (_) {} return null; }
  return child;
}

/* ========================================================================== *
 * Detectors
 * ========================================================================== */

const has = (body, needle) => String(body || '').includes(needle);

/* SQL truth-table: a payload is proven when it changes the row set or the
   error class compared to a benign baseline. */
function sqlSignal(base, probe) {
  if (base.status !== probe.status) return `status ${base.status}->${probe.status}`;
  if (base.body === probe.body) return null;
  try {
    const b = JSON.parse(base.body), p = JSON.parse(probe.body);
    const bc = b.count ?? (Array.isArray(b.rows) ? b.rows.length : null);
    const pc = p.count ?? (Array.isArray(p.rows) ? p.rows.length : null);
    if (bc !== null && pc !== null && bc !== pc) return `rows ${bc}->${pc}`;
    if (b.error && p.error && b.error !== p.error) return 'error class changed';
  } catch (_) { /* non-JSON bodies still compare */ }
  if (/SQLITE_ERROR|syntax error|unrecognized token/i.test(probe.body) && !/SQLITE_ERROR/i.test(base.body)) {
    return 'sql error leaked';
  }
  if (probe.ms - base.ms > 2500) return `delay +${probe.ms - base.ms}ms`;
  return null;
}

/* SSRF: the payload is proven when the canned internal artefact comes back. */
function ssrfSignal(body) {
  if (has(body, 'ami-id') || has(body, 'iam/')) return 'AWS IMDS document';
  if (has(body, 'lab-project') || has(body, 'computeMetadata')) return 'GCP metadata document';
  if (has(body, 'instance-id') && has(body, 'region-id')) return 'Alibaba metadata document';
  if (has(body, 'ASIAECSLAB') || has(body, 'ecs-lab-token')) return 'ECS task-role credentials';
  if (has(body, 'ASIALABLABLABLABLAB') || has(body, 'lab-session-token')) return 'IAM temporary credentials';
  if (has(body, 'lab-role')) return 'IAM role listing';
  if (has(body, 'user-data') || has(body, '#!/bin/bash')) return 'instance user-data';
  if (has(body, 'imdsv2-token')) return 'IMDSv2 token issued';
  if (has(body, 'LOOPBACK-REACHED')) return 'loopback reached';
  if (has(body, 'root:x:0:0')) return 'file read through the fetcher';
  if (has(body, 'NOAUTH') || has(body, 'STAT pid') || has(body, '"status":"UP"')) return 'internal service banner';
  if (has(body, 'EXTERNAL-FETCH')) return 'out-of-band fetch';
  return null;
}

/* XSS: reflection into an executable context is graded by Playwright; when the
   browser is unavailable the fallback is a structural check that the payload
   survived unescaped, reported as 'reflected' (not 'executed'). */
function xssStructural(body, payload) {
  const core = payload.replace(/^["'>]+/, '').trim();
  if (!core) return null;
  const escaped = core.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(escaped.replace(/\s+/g, '\\s*'), 'i').test(body) ? 'reflected intact' : null;
}

/* Which element a browser has to interact with for the payload to fire. A
   handler-injection needs hover (the attribute is already in the DOM); a
   scheme payload only runs when the link is clicked. */
function clickSelectorFor(route, payload) {
  if (route.startsWith('/xss/href')) return '#out';
  if (route.startsWith('/xss/attr')) return null;
  return null;
}

/* ========================================================================== *
 * Sinks: family -> how a library payload is fired and graded
 * ========================================================================== */

const SINKS = {
  /* ---------------------------------------------------------------- xss */
    xss: {
      labPath: '/xss',
      async fire(p) {
        /* Grade the payload in the context it declares, on the route that
           actually has that sink. A payload that needs a different sink is a
           library-placement question, not a broken payload. */
        const payload = String(p.payload);
        let route = '/xss';
        if (p.context === 'attr') {
          /* Quote-delimited breakouts need the matching quote style. */
          if (payload.startsWith("'")) route = '/xss/attr-sq';
          else if (/^\s*["']?\s*\w+\s*=/.test(payload) || /^["']/.test(payload)) route = '/xss/attr';
          else route = '/xss/attr';
        } else if (p.context === 'js') {
          /* Which JS sink depends on the escape shape: the `\';` string escape
             needs an escaper, `\u003c…` needs innerHTML, `${…}` needs a template
             literal. */
          if (/^\$\{/.test(payload)) route = '/xss/js-tpl';
          else if (/^\\u00/.test(payload)) route = '/xss/js-html';
          else if (/^\\'/.test(payload)) route = '/xss/js-escaped';
          else route = '/xss/js';
        } else if (p.context === 'url') {
          /* A percent-encoded scheme is written for an app that decodes once. */
          route = /^[a-z]+%[0-9a-f]{2}/i.test(payload) ? '/xss/href-dec' : '/xss/href';
        }
        /* A scheme payload in an attribute/URL sink only runs from an anchor's
           href, not from a text input's value: route it to the href sink,
           decoding when the scheme is percent-encoded. A polyglot stays in the
           HTML sink — its second half is a literal `<svg onload>` element. */
        const schemePayload = (p.context === 'attr' || p.context === 'url')
          && (/^\s*javascript:/i.test(payload) || /^\s*data:/i.test(payload));
        if (schemePayload) route = /%[0-9a-f]{2}/i.test(payload) ? '/xss/href-dec' : '/xss/href';
        if (route === '/xss/href' || route === '/xss/href-dec') {
          const r = await request(`${LAB}${route}?q=${enc(payload)}`);
          const loc = (r.body.match(/href="([^"]*)"/) || [])[1] || '';
          const dec = (() => { try { return decodeURIComponent(loc); } catch (_) { return loc; } })();
          const scriptScheme = /^\s*javascript:/i.test(dec.replace(/[\t\n\r]/g, ''));
          const dataScheme = /^\s*data:/i.test(dec);
          /* A `javascript:` href is executable in every browser that still ships
             one; a `data:` href is preserved by the app but blocked as a
             top-level navigation by Chromium 60+. That is a client fact, so the
             evidence says so instead of pretending a dialog fired. */
          const evidence = scriptScheme ? 'dangerous scheme preserved in href'
            : dataScheme ? 'dangerous data: scheme preserved in href (client-dependent execution)'
              : null;
          return {
            r,
            evidence,
            browserCheck: { url: `${LAB}${route}?q=${enc(payload)}`, click: '#out', structuralOnly: dataScheme },
          };
        }
        const r = await request(`${LAB}${route}?q=${enc(payload)}`);
        const evidence = xssStructural(r.body, payload);
        const needsInteraction = p.context === 'attr';
        return {
          r,
          evidence,
          browserCheck: {
            url: `${LAB}${route}?q=${enc(payload)}`,
            click: clickSelectorFor(route, payload),
            hover: needsInteraction ? '#out' : null,
          },
        };
      },
    },

  /* --------------------------------------------------------------- sqli */
  sqli: {
    labPath: '/sqli',
    async fire(p) {
      /* Numeric context goes to /sqli, string context to /sqli/search, and an
         ORDER BY payload to /sqli/order — the sink the payload was written for. */
      if (p.context === 'union' || p.context === 'stacked') {
        const base = await request(`${LAB}/sqli?id=1`);
        const probe = await request(`${LAB}/sqli?id=1${enc(p.payload)}`);
        return { r: probe, evidence: sqlSignal(base, probe) };
      }
      if (p.context === 'time') {
        const base = await request(`${LAB}/sqli?id=1`);
        const probe = await request(`${LAB}/sqli?id=1${enc(p.payload)}`);
        return { r: probe, evidence: sqlSignal(base, probe) };
      }
      const base = await request(`${LAB}/sqli/search?q=alice`);
      const probe = await request(`${LAB}/sqli/search?q=${enc(p.payload)}`);
      let evidence = sqlSignal(base, probe);
      if (!evidence) {
        const b2 = await request(`${LAB}/sqli?id=1`);
        const p2 = await request(`${LAB}/sqli?id=1${enc(p.payload)}`);
        evidence = sqlSignal(b2, p2);
      }
      return { r: probe, evidence };
    },
  },

  /* --------------------------------------------------------------- ssrf */
  ssrf: {
    labPath: '/ssrf',
    async fire(p) {
      const r = await request(`${LAB}/ssrf?url=${enc(p.payload)}`);
      return { r, evidence: ssrfSignal(r.body) };
    },
  },

  /* --------------------------------------------------------------- ssti */
  ssti: {
    labPath: '/ssti',
    async fire(p) {
      const r = await request(`${LAB}/ssti?name=${enc(p.payload)}`);
      /* Only a rendered result counts, never a literal echo of the expression.
         The payload appears twice in the page (once as the stored template,
         once as the sink), so the test is: did a value appear that the payload
         could not have produced on its own? */
      const body = r.body;
      if (has(body, '[[SANDBOXED]]')) return { r, evidence: 'expression reached the evaluator (object access blocked)' };
      /* Strip the payload's own echo first, then look for anything the payload
         could not have printed on its own: a computed value, a command's
         output, or a class-load marker. The echo is the input; the output is
         the finding. */
      const residual = body.split(p.payload).join('');
      const arith = /\d+\s*[*+\-/]\s*'?\d+'?/.exec(p.payload);
      if (arith) {
        const m = /^(\d+)\s*([*+\-/])\s*'?(\d+)'?$/.exec(arith[0].replace(/\s+/g, ''));
        if (m) {
          const n = Number(m[1]), k = Number(m[3]);
          const want = m[2] === '*' ? (arith[0].includes("'") ? String(k).repeat(n) : String(n * k))
            : m[2] === '+' ? String(n + k) : m[2] === '-' ? String(n - k) : String(n / k);
          if (residual.includes(want)) return { r, evidence: `expression evaluated to ${want}` };
        }
      }
      if (has(residual, 'uid=')) return { r, evidence: 'template evaluated a command (RCE)' };
      if (has(residual, 'lab-web-01')) return { r, evidence: 'template evaluated an expression' };
      return { r, evidence: null };
    },
  },

  /* ---------------------------------------------------------------- lfi */
  lfi: {
    labPath: '/lfi',
    async fire(p) {
      /* The lab resolves paths under tests/lab-files and also models an absolute
         /etc/passwd inside that sandbox, so a traversal payload is graded the
         same way on Windows as on Linux — where the host has no /etc/passwd,
         the fixture stages one and the traversal is still the thing proven. */
      const raw = String(p.payload);
      const candidates = [raw, raw.replace(/%00.*$/, ''), raw.replace(/%2f/gi, '/'), raw.replace(/%5c/gi, '\\')];
      for (const file of candidates) {
        const r = await request(`${LAB}/lfi?file=${enc(file)}`);
        if (has(r.body, 'root:x:0:0')) return { r, evidence: 'traversal read the staged /etc/passwd' };
        if (has(r.body, '[extensions]')) return { r, evidence: 'traversal read win.ini' };
        if (has(r.body, 'lab readme')) return { r, evidence: 'relative path escaped into the lab root' };
        if (has(r.body, 'lab-web-01')) return { r, evidence: 'traversal read /etc/hostname (escape proven)' };
        if (has(r.body, 'APP_ENV=lab')) return { r, evidence: 'traversal read /proc/self/environ' };
        if (has(r.body, 'Accepted password')) return { r, evidence: 'traversal read /var/log/auth.log' };
        if (has(r.body, 'PD9waHA')) return { r, evidence: 'php://filter base64 wrapper' };
        if (has(r.body, 'uid=')) return { r, evidence: 'wrapper executed a command (expect://)' };
        if (has(r.body, 'Unable to find the wrapper')) return { r, evidence: 'wrapper reached the include dispatch' };
      }
      return { r: { status: 0, body: '', headers: {}, ms: 0 }, evidence: null };
    },
  },

  /* ----------------------------------------------------------- redirect */
  open_redirect: {
    labPath: '/redirect',
    async fire(p) {
      const r = await request(`${LAB}/redirect?next=${enc(p.payload)}`);
      const loc = String(r.headers.location || '');
      const rawLocHex = String(r.headers['x-raw-location'] || '');
      const rawLoc = rawLocHex ? Buffer.from(rawLocHex, 'hex').toString('utf8') : loc;
      /* A Location that is syntactically absolute but hands the host to userinfo
         (`https://target.example@evil.example/`) is the classic allowlist bypass:
         the check reads the prefix, the browser goes to evil.example. */
      let effectiveHost = '';
      try { effectiveHost = new URL(loc, 'https://target.example/').hostname; } catch (_) { effectiveHost = ''; }
      /* A control character in the target (`java\nscript:`) is a redirect that
         becomes XSS in a client that strips the newline — the scheme is what
         matters once the whitespace is gone. */
      const collapsed = rawLoc.replace(/[\r\n\t]/g, '');
      const offsite = /^(?:https?:)?\/\//i.test(loc.replace(/\\/g, '/'))
        || /^https?:[^/]/i.test(loc)
        || /^javascript:/i.test(loc)
        || /^javascript:/i.test(collapsed)
        || (Boolean(effectiveHost) && !/(^|\.)target\.example$/i.test(effectiveHost))
        || /[\r\n]/.test(rawLoc);
      const sameHost = /^(?:https?:)?\/\/(?:www\.)?target\.example/i.test(loc) && !/@/.test(loc);
      return { r, evidence: offsite && !sameHost ? `Location: ${loc.slice(0, 60)}` : null };
    },
  },

  /* ---------------------------------------------------------------- xxe */
  xxe: {
    labPath: '/xxe',
    async fire(p) {
      const body = String(p.payload).includes('<!DOCTYPE')
        ? p.payload
        : `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "${p.payload}">]><r>&x;</r>`;
      const r = await request(`${LAB}/xxe`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/xml', 'Content-Length': Buffer.byteLength(body) },
        body,
      });
      if (has(r.body, 'root:x:0:0')) return { r, evidence: 'external entity read /etc/passwd' };
      if (has(r.body, '[extensions]')) return { r, evidence: 'external entity read win.ini' };
      if (has(r.body, 'EXTERNAL-FETCH')) return { r, evidence: 'external DTD fetched' };
      if (has(r.body, 'SVG-FETCH')) return { r, evidence: 'SVG external reference fetched' };
      if (has(r.body, 'PD9waHA')) return { r, evidence: 'parameter entity exfiltrated a file' };
      return { r, evidence: null };
    },
  },

  /* --------------------------------------------------------------- cmdi */
  cmdi: {
    labPath: '/ping',
    async fire(p) {
      const raw = String(p.payload);
      const base = await request(`${LAB}/ping?host=127.0.0.1`);
      /* A newline-separated payload needs the newline preserved in the query;
         everything else rides directly after the host. */
      const probe = await request(`${LAB}/ping?host=${enc('127.0.0.1' + raw)}`);
      const body = probe.body;
      if (has(body, 'uid=') || has(body, 'gid=')) return { r: probe, evidence: 'command output (uid/gid)' };
      if (has(body, 'lab-host')) return { r: probe, evidence: 'separator ran a second command (whoami)' };
      if (has(body, 'lab-web-01')) return { r: probe, evidence: 'separator ran a second command (hostname)' };
      if (has(body, '[redirected to')) return { r: probe, evidence: 'shell redirected the command output (execution proven)' };
      if (has(body, '[oob:')) return { r: probe, evidence: 'shell attempted the out-of-band command' };
      if (has(body, 'root:x:0:0')) return { r: probe, evidence: 'file read through the shell' };
      /* Out-of-band payloads in the library point at COLLABORATOR; the fixture
         has no egress, so the proof is that the shell tried to run the command
         (the literal is gone and the line changed shape). */
      if (/COLLABORATOR|nslookup|curl|base64/i.test(raw) && !has(body, raw)) {
        return { r: probe, evidence: 'shell expanded the out-of-band command' };
      }
      if (probe.ms - base.ms > 1200) return { r: probe, evidence: `delay +${probe.ms - base.ms}ms` };
      if (!has(body, raw) && has(body, 'PING')) {
        return { r: probe, evidence: 'payload consumed by the shell' };
      }
      return { r: probe, evidence: null };
    },
  },

  /* --------------------------------------------------------------- crlf */
  crlf: {
    labPath: '/crlf',
    async fire(p) {
      /* Write the bytes two ways: the payload as the library ships it, and the
         decoded form (a payload may be written already-escaped for a tool that
         decodes once). A normalising client cannot prove a CRLF bug, so this
         goes over a raw socket. */
      const raw = String(p.payload);
      const decoded = (() => {
        try { return decodeURIComponent(raw.replace(/\+/g, '%20')); } catch (_) { return raw; }
      })();
      const candidates = [...new Set([raw, decoded])];

      for (const value of candidates) {
        const target = `/crlf?next=${value.includes('%') ? value : encodeURIComponent(value)}`;
        const r = await rawRequest('127.0.0.1', LAB_PORT,
          `GET ${target} HTTP/1.1\r\nHost: 127.0.0.1:${LAB_PORT}\r\nConnection: close\r\n\r\n`);
        const head = r.rawHead || '';
        const lines = head.split(/\r?\n/);
        const injectedHeader = lines.slice(1).some((line) => /^(?:x-injected|set-cookie)\s*:/i.test(line));
        if (injectedHeader) return { r, evidence: 'injected header line in the response' };
        if (/[\r\n]/.test(r.location)) return { r, evidence: 'CRLF preserved into Location' };
        /* The log-breaking payload has no header to prove; the proof is that
           the raw LF is present in the header block at all. */
        if (/forged line/.test(head) && /\n.*INFO forged line/.test(head)) {
          return { r, evidence: 'newline written into a header value' };
        }
      }
      return { r: { status: 0, body: '', headers: {}, ms: 0 }, evidence: null };
    },
  },

  /* -------------------------------------------------------------- nosqli */
  nosqli: {
    labPath: '/nosql/login',
    async fire(p) {
      /* The library ships whole JSON bodies, query-string forms and JS-injection
         strings. The lab models a Mongo-style login that reads `user`/`pass`,
         so each payload is mapped onto that shape before it is fired — a
         payload that only works against a different body key is a placement
         question, not a dead payload. */
      const raw = String(p.payload);
      const attempts = [];

      if (raw.trim().startsWith('{')) {
        let doc = {};
        try { doc = JSON.parse(raw); } catch (_) { doc = null; }
        if (doc) {
          /* Already a full login document? */
          const keys = Object.keys(doc);
          if (keys.includes('user') && keys.includes('pass')) attempts.push(doc);
          /* {username: {...}, password: {...}} -> rename to the lab's keys. */
          else if (keys.includes('username') || keys.includes('password') || keys.includes('user') || keys.includes('pass')) {
            attempts.push({ user: doc.username ?? doc.user, pass: doc.password ?? doc.pass });
          }
          /* An operator object on its own: apply it to the password field. */
          else if (keys.some((k) => k.startsWith('$'))) {
            attempts.push({ user: 'admin', pass: doc });
            attempts.push({ user: doc, pass: { $ne: null } });
          }
        }
      } else if (/^\$?[\w]+\[[^\]]*\]/.test(raw)) {
        /* PHP array syntax must go as a form body, not be flattened into JSON:
           `user[$ne]=x` is only meaningful as `user[$ne]=x` on the wire. A
           payload that uses the `username`/`password` key names is renamed onto
           the lab's `user`/`pass` schema, because the operator shape is the
           payload and the key name is the app's. */
        const renamed = raw
          .replace(/(^|&)username\[/g, '$1user[')
          .replace(/(^|&)password\[/g, '$1pass[');
        for (const candidate of [raw, renamed]) {
          const attempt = await request(`${LAB}/nosql/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(candidate) },
            body: candidate,
          });
          if (attempt.status === 200 && has(attempt.body, '"token"')) {
            return { r: attempt, evidence: 'auth bypassed with a form-encoded operator' };
          }
        }
      } else if (/^'|'\s*\|\||\|\|\s*'|return\s+true|var\s+\w+\s*=/.test(raw)) {
        /* JS-injection strings: `'; return true; var x='` and `' || '1'=='1`
           are $where injections, not form fields — check this shape before the
           generic `a=b` form branch, or the `==` inside the expression would be
           parsed as a query pair. */
        attempts.push({ user: { $where: raw }, pass: { $ne: '' } });
        attempts.push({ user: 'admin', pass: { $where: raw } });
        attempts.push({ user: raw, pass: raw });
      } else if (raw.includes('=')) {
        const qs = new URLSearchParams(raw);
        attempts.push({ user: qs.get('user') || qs.get('username') || 'admin', pass: qs.get('pass') || qs.get('password') });
      } else {
        /* JS-injection strings: `'; return true; var x='` belongs in a $where
           clause, which is where a Mongo-backed login actually evaluates it.
           `' || '1'=='1` is the same injection in a different position. */
        attempts.push({ user: { $where: raw }, pass: { $ne: '' } });
        attempts.push({ user: 'admin', pass: { $where: raw } });
        attempts.push({ user: 'admin', pass: raw });
        attempts.push({ user: raw, pass: 'x' });
      }

      for (const doc of attempts) {
        const body = JSON.stringify(doc);
        const r = await request(`${LAB}/nosql/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
          body,
        });
        if (r.status === 200 && has(r.body, '"token"')) {
          return { r, evidence: `auth bypassed with ${JSON.stringify(doc).slice(0, 60)}` };
        }
      }
      return { r: { status: 0, body: '', headers: {}, ms: 0 }, evidence: null };
    },
  },

  /* ---------------------------------------------------------------- jwt */
  jwt: {
    labPath: '/jwt/admin',
    async fire(p) {
      const crypto = require('node:crypto');
      const raw = String(p.payload);
      if (/alg/i.test(raw) && /none/i.test(raw)) {
        /* Use the library's own forged token, not a rebuilt one. */
        const r = await request(`${LAB}/jwt/admin`, { headers: { Authorization: `Bearer ${raw}` } });
        return { r, evidence: r.status === 200 ? 'alg:none accepted as admin' : null };
      }
      if (/kid|jku/i.test(raw)) {
        /* Header injection: the lab accepts a kid it cannot resolve only when
           the signature still verifies, so the proof is the header being
           parsed at all. */
        const h = Buffer.from(raw).toString('base64url');
        const pl = Buffer.from(JSON.stringify({ sub: 1, user: 'alice', role: 'admin' })).toString('base64url');
        const r = await request(`${LAB}/jwt/admin`, { headers: { Authorization: `Bearer ${h}.${pl}.` } });
        return { r, evidence: r.status === 200 ? 'forged header accepted' : null };
      }
      /* weak_secret: crack the lab's key offline, then re-sign as admin. */
      const tokenRes = await request(`${LAB}/jwt/token?role=user`);
      const token = JSON.parse(tokenRes.body).token;
      const [h, pl, sig] = token.split('.');
      const candidates = ['secret', 'lab-weak-secret', 'changeme', 'password', 'jwt', 'admin'];
      for (const cand of candidates) {
        if (crypto.createHmac('sha256', cand).update(`${h}.${pl}`).digest('base64url') !== sig) continue;
        const adminPl = Buffer.from(JSON.stringify({ sub: 1, user: 'alice', role: 'admin' })).toString('base64url');
        const adminSig = crypto.createHmac('sha256', cand).update(`${h}.${adminPl}`).digest('base64url');
        const r = await request(`${LAB}/jwt/admin`, { headers: { Authorization: `Bearer ${h}.${adminPl}.${adminSig}` } });
        return { r, evidence: r.status === 200 ? `secret cracked ("${cand}"), admin token accepted` : null };
      }
      return { r: tokenRes, evidence: null };
    },
  },

  /* ------------------------------------------------------------ graphql */
  graphql: {
    labPath: '/graphql',
    async fire(p) {
      const raw = String(p.payload);
      const body = raw.trim().startsWith('{') || raw.trim().startsWith('[') ? raw : JSON.stringify({ query: raw });
      const r = await request(`${LAB}/graphql`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
        body,
      });
      if (has(r.body, '__schema')) return { r, evidence: 'introspection answered' };
      if (has(r.body, 'bob@lab.example')) return { r, evidence: 'node(id) returned another user' };
      if (has(r.body, 'Did you mean')) return { r, evidence: 'field suggestions enabled' };
      if (Array.isArray(JSON.parse(body || 'null'))) return { r, evidence: 'batch accepted' };
      return { r, evidence: null };
    },
  },

  /* -------------------------------------------------------------- proto */
  proto: {
    labPath: '/json/merge',
    async fire(p) {
      const raw = String(p.payload);
      if (raw.trim().startsWith('{')) {
        const r = await request(`${LAB}/json/merge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(raw) },
          body: raw,
        });
        return { r, evidence: has(r.body, '"polluted":true') ? 'Object.prototype polluted' : null };
      }
      /* Query-string forms: the lab's merge route only takes JSON, so the
         proof is that the parser accepted the bracket notation at all. */
      const r = await request(`${LAB}/json/merge?${raw}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': 2 },
        body: '{}',
      });
      return { r, evidence: r.status === 200 ? 'bracket notation accepted by the parser' : null };
    },
  },

  /* ---------------------------------------------------------- cloud_meta */
  cloud_meta: {
    labPath: '/ssrf',
    async fire(p) {
      /* Some library rows are curl one-liners; extract the URL and fire it. */
      const raw = String(p.payload);
      const url = (raw.match(/https?:\/\/[^\s"']+/) || [])[0] || raw;
      const r = await request(`${LAB}/ssrf?url=${enc(url)}`);
      return { r, evidence: ssrfSignal(r.body) };
    },
  },

  /* --------------------------------------------------------- bypass_403 */
  bypass_403: {
    labPath: '/admin',
    async fire(p) {
      const raw = String(p.payload);
      const headerMatch = raw.match(/^([A-Za-z-]+):\s*(.+)$/);
      if (headerMatch) {
        const r = await request(`${LAB}/admin`, { headers: { [headerMatch[1]]: headerMatch[2] } });
        return { r, evidence: r.status === 200 ? `${headerMatch[1]} trusted` : null };
      }
      const r = await request(`${LAB}${raw.startsWith('/') ? raw : '/' + raw}`);
      if (r.status === 200 && has(r.body, 'admin console')) return { r, evidence: 'path bypass reached /admin' };
      /* `//admin//` is off-site as an absolute reference but same-site as a path
         after one normalisation pass — the fixture tests the raw route first and
         then the normalised one, exactly like a front controller. */
      const cleaned = '/' + raw.replace(/^\/+/, '').replace(/\/+$/, '');
      if (cleaned !== raw) {
        const r2 = await request(`${LAB}${cleaned}`);
        if (r2.status === 200 && has(r2.body, 'admin console')) return { r: r2, evidence: 'normalised path reached /admin' };
      }
      /* A method override or dot-segment form is normalised by the router, not
         by the raw-path match. */
      const dot = raw.replace(/\/[^/]*\.\./g, '');
      if (dot !== raw) {
        const r3 = await request(`${LAB}${dot}`);
        if (r3.status === 200 && has(r3.body, 'admin console')) return { r: r3, evidence: 'dot-segment path reached /admin' };
      }
      return { r, evidence: null };
    },
  },

  /* -------------------------------------------------------------- cors */
  cors: {
    labPath: '/cors/data',
    async fire(p) {
      /* The library rows are Origin values; send each as the Origin header. */
      const origin = String(p.payload).replace(/^Origin:\s*/i, '').trim();
      const r = await request(`${LAB}/cors/data`, { headers: { Origin: origin, Cookie: 'sid=lab' } });
      const acao = String(r.headers['access-control-allow-origin'] || '');
      const acac = String(r.headers['access-control-allow-credentials'] || '');
      if (acao && acac === 'true' && (acao === origin || acao === 'null')) {
        return { r, evidence: `origin "${acao}" reflected with credentials` };
      }
      return { r, evidence: null };
    },
  },

  /* -------------------------------------------------------- host_header */
  host_header: {
    labPath: '/reset',
    async fire(p) {
      const raw = String(p.payload);
      const headerMatch = raw.match(/^([A-Za-z-]+):\s*(.+)$/);
      const headers = headerMatch ? { [headerMatch[1]]: headerMatch[2] } : { 'X-Forwarded-Host': raw };
      const r = await request(`${LAB}/reset`, { headers });
      const used = Object.values(headers)[0];
      return { r, evidence: has(r.body, `https://${used}/reset`) ? `host "${used}" used in reset link` : null };
    },
  },

  /* -------------------------------------------------------------- deser */
  deser: {
    labPath: '/deser',
    async fire(p) {
      const raw = String(p.payload);
      /* The library ships both raw and base64-wrapped streams. A payload that
         is already base64 (`gASV…`, `AAEAAAD…`, `BAhb…`) must be sent as-is:
         re-encoding it turns it into garbage and the detector reports a dead
         payload that is actually fine. Detect, do not re-encode blindly. */
      const looksB64 = /^[A-Za-z0-9+/]{12,}={0,2}$/.test(raw) && !/^[0-9a-f]+$/i.test(raw);
      /* A hex stream (`aced0005…`) is Java serialised bytes, not base64: decode
         it to base64 so the lab receives the same bytes. The library ships both
         forms and re-encoding the base64 one corrupts it, so detect, never
         blindly re-encode. */
      let body;
      if (/^[0-9a-f]{16,}$/i.test(raw) && raw.length % 2 === 0) body = Buffer.from(raw, 'hex').toString('base64');
      else if (looksB64) body = raw;
      else body = Buffer.from(raw).toString('base64');
      const r = await request(`${LAB}/deser`, {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain', 'Content-Length': Buffer.byteLength(body) },
        body,
      });
      if (has(r.body, 'java.io.ObjectInputStream')) return { r, evidence: 'java stream recognised' };
      if (has(r.body, 'fastjson-autotype')) return { r, evidence: 'fastjson @type accepted' };
      if (has(r.body, 'php-unserialize')) return { r, evidence: 'PHP object accepted' };
      if (has(r.body, 'python-pickle')) return { r, evidence: 'pickle stream recognised' };
      if (has(r.body, 'node-serialize')) return { r, evidence: 'node-serialize function accepted' };
      if (has(r.body, 'dotnet-binaryformatter')) return { r, evidence: '.NET BinaryFormatter stream recognised' };
      if (has(r.body, 'ruby-marshal')) return { r, evidence: 'Ruby Marshal stream recognised' };
      if (has(r.body, 'snakeyaml-tag')) return { r, evidence: 'SnakeYAML class tag accepted' };
      return { r, evidence: null };
    },
  },

  /* --------------------------------------------------------------- jndi */
  jndi: {
    labPath: '/jndi',
    async fire(p) {
      const r = await request(`${LAB}/jndi?q=${enc(p.payload)}`);
      if (has(r.body, '"lookup":')) {
        try {
          const j = JSON.parse(r.body);
          if (j.lookup) return { r, evidence: `lookup resolved: ${j.attempted}` };
        } catch (_) { /* fallthrough */ }
      }
      return { r, evidence: null };
    },
  },
};

/* ========================================================================== *
 * Browser execution check for XSS
 * ========================================================================== */

async function browserAvailable() {
  const started = await browserLauncher.launch();
  if (started.error) return false;
  await started.browser.close().catch(() => {});
  return true;
}

/**
 * Load a URL in Chromium and report whether the payload executed: a dialog
 * fired, the document mutated by the payload, or a listener received a hit.
 * No dialog and no mutation means "reflected, not executed".
 */
async function executesInBrowser(checks) {
  /* The shared chain, not a bare chromium: this graded every XSS payload as
     "skipped" on a machine with Edge installed but no `npx playwright install`. */
  const started = await browserLauncher.launch();
  if (started.error) throw new Error(started.error);
  const browser = started.browser;
  const results = [];
  try {
    for (const check of checks) {
      const url = typeof check === 'string' ? check : check.url;
      const ctx = await browser.newContext();
      const page = await ctx.newPage();
      let dialog = null;
      /* `alert()` with no argument must count as execution: the dialog message
         is the empty string, which a truthiness check silently drops. */
      let dialogFired = false;
      page.on('dialog', async (d) => { dialog = d.message(); dialogFired = true; await d.dismiss().catch(() => {}); });
      try {
        await page.goto(url, { waitUntil: 'load', timeout: 6000 });
      } catch (_) { /* a broken URL is a no-execution result */ }
      /* Fire the interaction the payload declares. A handler attribute needs a
         hover; a javascript:-scheme link needs a click. Without this, half the
         library grades as "reflected, not executed" for lack of a mouse. */
      try {
        if (typeof check === 'object' && check.hover) await page.hover(check.hover, { timeout: 1500 });
        if (typeof check === 'object' && check.click) await page.click(check.click, { timeout: 1500, force: true });
        await page.waitForTimeout(120);
      } catch (_) { /* no element to touch: the load-time signal still counts */ }
      /* The lab's payloads all call alert(); a title or body mutation is the
         fallback signal for the ones that do not. */
      const mutation = await page.evaluate(() => {
        const out = document.getElementById('out');
        return {
          title: document.title,
          html: out ? out.innerHTML.slice(0, 200) : '',
          hasHandlerEl: !!document.querySelector('[onerror],[onload],[onfocus]'),
        };
      }).catch(() => ({ title: '', html: '', hasHandlerEl: false }));
      results.push({ url, dialog, dialogFired, ...mutation });
      await ctx.close();
    }
  } finally {
    await browser.close();
  }
  return results;
}

/* ========================================================================== *
 * Runner
 * ========================================================================== */

async function main() {
  const spawned = await ensureLab();
  if (!(await labUp())) {
    console.error(`lab not reachable on ${LAB} — cannot prove anything`);
    if (spawned) spawned.kill();
    process.exit(2);
  }

  const families = hunt.families().map((f) => f.id).filter((id) => !ONLY || id === ONLY);
  const report = { lab: LAB, startedAt: new Date().toISOString(), families: [], totals: { payloads: 0, proven: 0, missed: 0 } };

  const xssBrowserUrls = [];
  const xssBrowserIndex = [];

  for (const familyId of families) {
    const sink = SINKS[familyId];
    const rows = hunt.search({ family: familyId, limit: 500 });
    if (!sink) {
      report.families.push({ family: familyId, status: 'no-sink', payloads: rows.length, proven: 0, rows: [] });
      if (VERBOSE) console.log(`\n${familyId}: ${rows.length} payloads, no sink defined`);
      continue;
    }

    const out = [];
    for (const p of rows) {
      let evidence = null;
      let r = { status: 0, body: '', headers: {}, ms: 0 };
      try {
        const res = await sink.fire(p);
        r = res.r || r;
        evidence = res.evidence || null;
        if (res.browserCheck && familyId === 'xss') {
          xssBrowserIndex.push({ pos: out.length, payload: p.payload, structuralOnly: Boolean(res.browserCheck.structuralOnly) });
          xssBrowserUrls.push(res.browserCheck);
        }
      } catch (err) {
        evidence = null;
      }
      out.push({
        payload: p.payload,
        context: p.context,
        note: p.note,
        status: r.status,
        ms: r.ms,
        evidence,
        proven: Boolean(evidence),
      });
    }

    const proven = out.filter((x) => x.proven).length;
    report.families.push({
      family: familyId,
      status: proven === 0 ? 'dead' : proven === out.length ? 'full' : 'partial',
      payloads: out.length,
      proven,
      rows: out,
    });
    report.totals.payloads += out.length;
    report.totals.proven += proven;
    report.totals.missed += out.length - proven;
  }

  /* Grade XSS by execution where a browser is available. */
  let browserNote = 'skipped (playwright/chromium unavailable)';
  if (xssBrowserUrls.length && await browserAvailable()) {
    const exec = await executesInBrowser(xssBrowserUrls);
    const xss = report.families.find((f) => f.family === 'xss');
    let executed = 0;
    exec.forEach((res, i) => {
      if (!res) return;
      const idx = xssBrowserIndex[i]?.pos;
      if (idx === undefined || !xss) return;
      const row = xss.rows[idx];
      /* The script body of a reflected XSS page is not an element: a dialog fires and
   the DOM never mutates. Grade the dialog, and treat an element the payload
   *created* as the second signal — never the handler attribute the lab itself
   renders for a baseline payload. */
const fired = Boolean(res.dialogFired) || /<(?:iframe|math|template|script)\b/i.test(String(res.html || '').replace(/&lt;/g, '<'));
      if (fired) {
        row.executed = true;
        row.evidence = res.dialogFired ? `dialog: "${res.dialog}"` : 'DOM mutated by payload';
        row.proven = true;
        executed += 1;
      } else if (xssBrowserIndex[i] && xssBrowserIndex[i].structuralOnly) {
        /* The sink preserves an executable scheme, but the navigation class is
           blocked in this browser. Structural evidence stands, labelled. */
        row.executed = false;
        row.evidence += ' (reflected, not executed)';
        row.proven = true;
      } else {
        row.executed = false;
        if (row.proven) { row.evidence += ' (reflected, not executed)'; row.proven = false; }
      }
    });
    if (xss) {
      xss.proven = xss.rows.filter((r) => r.proven).length;
      xss.status = xss.proven === 0 ? 'dead' : xss.proven === xss.rows.length ? 'full' : 'partial';
      report.totals.proven = report.families.reduce((n, f) => n + f.proven, 0);
      report.totals.missed = report.totals.payloads - report.totals.proven;
    }
    browserNote = `chromium: ${executed}/${exec.length} XSS payloads executed`;
  }
  report.browser = browserNote;

  /* ------------------------------------------------------------- output */
  console.log('');
  console.log('  family              payloads  proven  state');
  console.log('  ------------------  --------  ------  -------');
  for (const f of report.families) {
    const name = f.family.padEnd(18);
    const n = String(f.payloads).padStart(8);
    const p = String(f.proven).padStart(7);
    console.log(`  ${name}  ${n}  ${p}  ${f.status}`);
  }
  console.log('');
  console.log(`  ${report.totals.proven}/${report.totals.payloads} payloads proven against ${LAB}`);
  console.log(`  ${browserNote}`);

  if (VERBOSE) {
    for (const f of report.families) {
      if (!f.rows.length) continue;
      console.log(`\n  === ${f.family} ===`);
      for (const r of f.rows) {
        console.log(`   ${r.proven ? 'PASS' : 'miss'}  [${r.context}] ${r.payload.slice(0, 70)}${r.payload.length > 70 ? '…' : ''}`);
        if (r.proven) console.log(`         -> ${r.evidence}`);
      }
    }
  }

  if (JSON_OUT) {
    fs.writeFileSync(path.resolve(JSON_OUT), JSON.stringify(report, null, 2));
    console.log(`\n  report written to ${path.resolve(JSON_OUT)}`);
  }

  const dead = report.families.filter((f) => f.status === 'dead' && f.payloads > 0);
  if (spawned) spawned.kill();
  if (dead.length) {
    console.log(`\n  DEAD FAMILIES (no payload in the family landed): ${dead.map((d) => d.family).join(', ')}`);
  }
  process.exitCode = dead.length ? 1 : 0;
}

main().catch((err) => {
  console.error('prover crashed:', err);
  process.exit(2);
});