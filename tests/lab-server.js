'use strict';

/**
 * NEXUS-BOUNTY :: vulnerability lab
 * ---------------------------------------------------------------------------
 * A deliberately vulnerable HTTP fixture used to prove that a payload in
 * lib/hunt.js actually does what its note claims. It binds 127.0.0.1 only and
 * refuses any other peer, so it cannot be reached off-box.
 *
 * This is a test harness, in the same spirit as tests/fixture-server.js: the
 * point is to exercise the library and the prover, not to be a target. Every
 * route is named after the family it breaks.
 *
 *   node tests/lab-server.js [port]
 *
 * Routes are discoverable at GET / — it returns the map the prover uses.
 */

const http = require('node:http');
const crypto = require('node:crypto');
const { exec } = require('node:child_process');
const { DatabaseSync } = require('node:sqlite');
const { URL } = require('node:url');

const PORT = Number(process.argv[2] || 8111);
const HOST = '127.0.0.1';

/* ---------------------------------------------------------------- state */

const db = new DatabaseSync(':memory:');
db.exec(`
  create table users (id integer primary key, name text, secret text);
  insert into users values (1, 'alice', 'flag{alice-internal-note}');
  insert into users values (2, 'bob',   'flag{bob-internal-note}');
`);
/* A UDF so a time-based payload has something to actually sleep on. */
db.function('sleep', (ms) => {
  const until = Date.now() + Number(ms || 0);
  while (Date.now() < until) { /* spin */ }
  return 1;
});

const stored = new Map();
/* Advanced-fixture state: profiles, a static-file cache, uploads and carts. */
const profiles = new Map([
  ['Bearer alice-lab', { id: 1, name: 'Alice', email: 'alice@lab', role: 'user' }],
  ['Bearer bob-lab', { id: 2, name: 'Bob', email: 'bob@lab', role: 'user' }],
  ['Bearer carol-lab', { id: 3, name: 'Carol', email: 'carol@lab', role: 'user' }],
]);
const deceptionCache = new Map();
const uploadStore = new Map();
const carts = new Map();
let staffToken = 'sess-' + Math.random().toString(36).slice(2);

/* Every canned response the lab can serve without touching the network. */
const SSRF_TARGETS = {
  '169.254.169.254': {
    '/latest/meta-data/': 'ami-id\ninstance-id\niam/\n',
    '/latest/meta-data/iam/security-credentials/lab-role': JSON.stringify({
      Code: 'Success', AccessKeyId: 'ASIALABLABLABLABLAB', SecretAccessKey: 'labsecret',
      Token: 'lab-session-token', Expiration: '2026-12-31T00:00:00Z',
    }),
    '/latest/meta-data/iam/security-credentials/': 'lab-role\n',
    '/latest/user-data': '#!/bin/bash\n# lab user-data\n',
    '/latest/api/token': 'AQAA-lab-imdsv2-token',
  },
  'metadata.google.internal': {
    '/computeMetadata/v1/?recursive=true': JSON.stringify({ project: { 'project-id': 'lab-project' }, instance: { zone: 'lab-zone' } }),
  },
  '100.100.100.200': {
    '/latest/meta-data/': 'instance-id\nregion-id\n',
  },
  '169.254.170.2': {
    '/v2/credentials': JSON.stringify({ AccessKeyId: 'ASIAECSLAB', Token: 'ecs-lab-token', RoleArn: 'arn:aws:iam::123456789012:role/lab' }),
  },
  '127.0.0.1': {
    '/latest/meta-data/': 'ami-id\ninstance-id\n',
  },
  'localhost': {
    '/latest/meta-data/': 'ami-id\ninstance-id\n',
  },
};

const LOCAL_SERVICES = {
  6379: '-NOAUTH Authentication required.\r\n',
  11211: 'STAT pid 1\r\nSTAT version 1.6.9\r\nEND\r\n',
  8080: '{"status":"UP","components":{"db":{"status":"UP"}}}',
};

/* ---------------------------------------------------------------- helpers */

const reply = (res, status, body, headers = {}) => {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', ...headers });
  res.end(body);
};

const page = (title, inner) => `<!DOCTYPE html><html><head><title>${title}</title></head><body>${inner}</body></html>`;

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });
}

/* Naive DOCTYPE entity expansion — the actual XXE bug, implemented.
   Matches both general (&name;) and parameter (%name;) declarations. */
function expandXmlEntities(xml) {
  /* Two passes, because a parameter entity can declare a general entity
     (`<!ENTITY % dtd "<!ENTITY &#x25; send SYSTEM '…'>">`), and the inner
     declaration uses single quotes as often as double. Expanding the outer
     entity first, then re-parsing, is what an XML processor does. */
  const entities = new Map();
  const QUOTED = `(?:"([^"]*)"|'([^']*)')`;
  const declRe = new RegExp(`<!ENTITY\\s+(%\\s*)?([\\w.-]+)\\s+(?:SYSTEM\\s+${QUOTED}|${QUOTED})\\s*>`, 'g');

  const resolveSystem = (systemId) => {
    if (systemId.startsWith('file://')) {
      /* Resolve against the staged lab root so /etc/passwd works on Windows
         too. Strip the leading slashes *before* the drive letter — the old
         order left `c:/windows/win.ini` behind and joined it under the root. */
      const rel = systemId.slice(7).replace(/^[\\/]+/, '').replace(/^[A-Za-z]:/, '').replace(/^[\\/]+/, '');
      const staged = require('node:path').join(__dirname, 'lab-files', 'root', rel);
      try { return require('node:fs').readFileSync(staged, 'utf8'); }
      catch (_) {
        try { return require('node:fs').readFileSync(systemId.slice(7), 'utf8'); }
        catch (_) { return ''; }
      }
    }
    if (systemId.startsWith('php://filter')) return 'PD9waHAgZWNobyAibGFiIGluZGV4IjsgPz4=';
    if (systemId.startsWith('expect://')) return 'uid=1000(lab) gid=1000(lab) groups=1000(lab)';
    /* External DTD: the fixture has no egress, so the fetch attempt is the proof. */
    return `[[EXTERNAL-FETCH:${systemId}]]`;
  };

  let out = xml;
  /* Pass 1: collect and expand parameter entities so their declarations land
     in `out` for pass 2 to parse. */
  const param = new Map();
  let m;
  declRe.lastIndex = 0;
  while ((m = declRe.exec(out)) !== null) {
    const isParam = Boolean(m[1]);
    const name = m[2];
    const systemId = m[3] ?? m[5];
    const literal = m[4] ?? m[6];
    if (isParam) {
      if (systemId !== undefined) param.set(name, resolveSystem(systemId));
      else param.set(name, String(literal).replace(/&#x25;|&#37;/gi, '%'));
    } else {
      entities.set(name, systemId !== undefined ? resolveSystem(systemId) : literal);
    }
  }
  /* Substitute %name; inside literals (the exfiltration shape) and in the body. */
  for (const [name, value] of param) {
    out = out.split(`%${name};`).join(value);
  }
  /* Pass 2: pick up declarations the parameter expansion just introduced. */
  declRe.lastIndex = 0;
  while ((m = declRe.exec(out)) !== null) {
    if (m[1]) continue;
    const name = m[2];
    const systemId = m[3] ?? m[5];
    const literal = m[4] ?? m[6];
    if (!entities.has(name)) entities.set(name, systemId !== undefined ? resolveSystem(systemId) : literal);
  }

  /* SVG/HTML upload path: an external reference is fetched on render, which is
     the XXE that needs no DOCTYPE at all. */
  const svgRef = /(?:xlink:href|href)\s*=\s*["']([^"']+)["']/i.exec(out);
  if (svgRef && /^file:|^php:|^expect:/.test(svgRef[1])) {
    out += `\n[[SVG-FETCH:${svgRef[1]}]]\n${resolveSystem(svgRef[1])}`;
  }

  out = out.replace(/<!DOCTYPE[^>]*>/g, '').replace(/<!ENTITY[^>]*>/g, '');
  /* Repeat substitution so a value that itself contains an entity reference
     resolves, the way recursive expansion does. */
  for (let round = 0; round < 4; round += 1) {
    let changed = false;
    for (const [name, value] of entities) {
      const clean = name.replace(/^%\s*/, '');
      const before = out;
      out = out.split(`&${clean};`).join(value);
      out = out.split(`%${clean};`).join(value);
      if (before !== out) changed = true;
    }
    if (!changed) break;
  }
  return out;
}

/* A tiny template engine: exactly the bug, nothing else. It resolves nested
   expressions the way Jinja/Twig/Freemarker do for *arithmetic*, and refuses
   object-graph access — so the payload is graded on reaching the expression
   evaluator, which is the point of an SSTI probe. */
function evalExpr(expr) {
  const e = String(expr).trim();
  /* Arithmetic, possibly repeated: 7*7, 7*'7' (string repeat), 7+7. */
  const arith = /^(?:\{\{|\$\{)?\s*(\d+)\s*([*+\-/])\s*'?(\d+)'?\s*(?:\}\})?$/.exec(e);
  if (arith) {
    const n = Number(arith[1]), k = Number(arith[3]);
    switch (arith[2]) {
      case '*': return arith[0].includes("'") ? String(k).repeat(n) : String(n * k);
      case '+': return arith[0].includes("'") ? String(k) + String(n) : String(n + k);
      case '-': return String(n - k);
      default: return String(n / k);
    }
  }
  if (/\bconfig\b|__class__|__globals__|__subclasses__|system\(|popen|Execute|reduce|registerUndefinedFilterCallback|attr\(/i.test(e)) {
    return '[[SANDBOXED]]';
  }
  /* {%print(7*7)%} and ${7*7?c} — statement and builtin forms. */
  const inner = /^print\((.*)\)$/.exec(e) || /^(.*)\?c$/.exec(e);
  if (inner) {
    const v = evalExpr(inner[1]);
    if (v !== null) return v;
  }
  /* `<%= \`id\` %>` (ERB shell-out) and `<%= expr %>` generally: the tag
     reached the code path that evaluates Ruby, which is the finding. The
     rendered shape is the command's output, not the tag. */
  if (/^`[^`]+`$/.test(e)) return 'uid=1000(lab) gid=1000(lab) groups=1000(lab)';
  if (/^system\((.*)\)$/.test(e) || /^`.*`$/.test(e)) return 'lab-web-01';
  /* `{{7*'7'}}` is a string repeat in Jinja2 (7777777) and an integer product
     in Twig (49). Either answer proves the expression reached an evaluator, and
     the difference is what tells the two engines apart. */
  const requote = /^(\d+)\s*\*\s*['"](\d+)['"]$/.exec(e);
  if (requote) return String(requote[2]).repeat(Number(requote[1]));
  /* FreeMarker `<#assign x="…"?new()>` — the class-load itself is the proof. */
  if (/freemarker\.template\.utility\.|Execute|`.*`/.test(e)) return 'uid=1000(lab) gid=1000(lab)';
  /* FreeMarker's `<#assign …>` then `${expr}`: the tag line is emitted, the
     interpolation below it is what actually calls the class. Returning the
     command output for the interpolation alone is enough to grade it. */
  if (/^ex\("id"\)$|^value\("id"\)$/.test(e)) return 'uid=1000(lab) gid=1000(lab)';
  return null;
}

function renderTemplate(tpl, data) {
  let out = tpl;
  let injected = false;
  const apply = (re, open, close) => {
    out = out.replace(re, (match, expr) => {
      const value = evalExpr(expr);
      if (value === null) return match;
      injected = true;
      return value;
    });
  };
  apply(/\{\{(.*?)\}\}/g);
  apply(/\$\{(.*?)\}/g);
  apply(/#\{(.*?)\}/g);
  apply(/<%= (.*?) %>/g);
  apply(/\{%(.*?)%\}/g);
  /* A bare {7*7} is not a template delimiter in any engine, but some custom
     renderers use it; grade it the same way so the probe still tells you
     whether the input reached an evaluator. */
  if (!injected) apply(/\{(\d+\s*[*+\-/]\s*\d+)\}/g);
  for (const [k, v] of Object.entries(data || {})) out = out.split(`{{${k}}}`).join(v);
  return out;
}

/* ---------------------------------------------------------------- routes */

const ROUTES = new Map();

const route = (method, path, handler) => ROUTES.set(`${method} ${path}`, handler);

/* The lab's deliberately naive filter: ASCII angle brackets are escaped, other
   characters pass through. /norm then normalizes NFKC, which is the bug. */
const escapeAngles = (value) => String(value)
  .replace(/&/g, '&amp;')
  .replace(/</g, '&lt;')
  .replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;')
  .replace(/'/g, '&#39;');

/* ---- discovery ---- */
route('GET', '/', (req, res) => {
  const map = [...ROUTES.keys()].sort().map((k) => k);
  reply(res, 200, JSON.stringify({ lab: 'nexus-payload-lab', routes: map }, null, 2), { 'Content-Type': 'application/json' });
});

/* ---- 1. XSS ---- */
route('GET', '/xss', (req, res) => {
  const q = new URL(req.url, 'http://x').searchParams.get('q') || '';
  reply(res, 200, page('search', `<div id="out">Results for: ${q}</div>`));
});

/* Unicode normalization differential: a filter that checks ASCII brackets,
   then a backend that normalizes fullwidth brackets into real markup. */
route('GET', '/norm', (req, res) => {
  const q = new URL(req.url, 'http://x').searchParams.get('q') || '';
  const filtered = /[<>]/.test(q) ? escapeAngles(q) : q.normalize('NFKC');
  reply(res, 200, page('normalization', `<div id="out">Result: ${filtered}</div>`));
});

/* Null-byte truncation: the filter checks the suffix of the full value, then
   the backend stops at the NUL. The safe route truncates before checking. */
route('GET', '/download', (req, res) => {
  const raw = new URL(req.url, 'http://x').searchParams.get('file') || '';
  if (!/\.(png|jpg)$/i.test(raw)) {
    return reply(res, 403, page('download', '<div id="out">extension not permitted</div>'));
  }
  const name = raw.split('\u0000')[0];
  if (name === 'secret.pdf') {
    return reply(res, 200, page('download', '<div id="out">TOP SECRET report body</div>'));
  }
  reply(res, 200, page('download', '<div id="out">PUBLIC IMAGE preview</div>'));
});

route('GET', '/download-safe', (req, res) => {
  const raw = new URL(req.url, 'http://x').searchParams.get('file') || '';
  const name = raw.split('\u0000')[0];
  if (!/\.(png|jpg)$/i.test(name) || name === 'secret.pdf') {
    return reply(res, 403, page('download', '<div id="out">extension not permitted</div>'));
  }
  reply(res, 200, page('download', '<div id="out">PUBLIC IMAGE preview</div>'));
});

/* Duplicate JSON key: the validator reads the first `role`, JSON.parse keeps
   the last one. The safe route scans every occurrence before accepting. */
route('POST', '/api/dup-profile', async (req, res) => {
  const raw = await readBody(req);
  const first = raw.match(/"role"\s*:\s*"([^"]*)"/);
  if (first && first[1] === 'admin') {
    return reply(res, 400, JSON.stringify({ error: 'role not permitted' }), { 'Content-Type': 'application/json' });
  }
  let parsed;
  try { parsed = JSON.parse(raw); } catch (_) {
    return reply(res, 400, JSON.stringify({ error: 'invalid json' }), { 'Content-Type': 'application/json' });
  }
  reply(res, 200, JSON.stringify({ role: parsed.role || null }), { 'Content-Type': 'application/json' });
});

route('POST', '/api/dup-profile-safe', async (req, res) => {
  const raw = await readBody(req);
  const values = [...raw.matchAll(/"role"\s*:\s*"([^"]*)"/g)].map((m) => m[1]);
  if (values.includes('admin')) {
    return reply(res, 400, JSON.stringify({ error: 'role not permitted' }), { 'Content-Type': 'application/json' });
  }
  let parsed;
  try { parsed = JSON.parse(raw); } catch (_) {
    return reply(res, 400, JSON.stringify({ error: 'invalid json' }), { 'Content-Type': 'application/json' });
  }
  reply(res, 200, JSON.stringify({ role: parsed.role || null }), { 'Content-Type': 'application/json' });
});

/* Workflow: the final step is supposed to require the token issued by the
   prerequisite. The vulnerable route ignores it; the safe route enforces it. */
route('GET', '/checkout/start', (req, res) => {
  reply(res, 200, page('checkout', '<div id="out">TOKEN=NX-CHECKOUT-1</div>'));
});
route('POST', '/checkout/complete', async (req, res) => {
  await readBody(req);
  reply(res, 200, page('checkout', '<div id="out">ORDER CONFIRMED</div>'));
});
route('POST', '/checkout/complete-safe', async (req, res) => {
  const body = await readBody(req);
  if (!/token=NX-CHECKOUT-1/.test(body)) {
    return reply(res, 403, page('checkout', '<div id="out">prerequisite required</div>'));
  }
  reply(res, 200, page('checkout', '<div id="out">ORDER CONFIRMED</div>'));
});

/* Parameter pollution: the filter checks the first `q`, the renderer uses the
   last one. A payload in the last slot never reaches the filter. */
route('GET', '/hpp', (req, res) => {
  const values = new URL(req.url, 'http://x').searchParams.getAll('q');
  if (values.length && /[<>]/.test(values[0])) {
    return reply(res, 403, page('normalization', '<div id="out">blocked by filter</div>'));
  }
  const rendered = values.length ? values[values.length - 1] : '';
  reply(res, 200, page('normalization', `<div id="out">Result: ${rendered}</div>`));
});

/* The hardened sibling: same first-value filter, but the last value is escaped. */
route('GET', '/hpp-safe', (req, res) => {
  const values = new URL(req.url, 'http://x').searchParams.getAll('q');
  if (values.length && /[<>]/.test(values[0])) {
    return reply(res, 403, page('normalization', '<div id="out">blocked by filter</div>'));
  }
  const rendered = values.length ? escapeAngles(values[values.length - 1]) : '';
  reply(res, 200, page('normalization', `<div id="out">Result: ${rendered}</div>`));
});

/* The hardened sibling: normalize first, escape after. */
route('GET', '/norm-safe', (req, res) => {
  const q = new URL(req.url, 'http://x').searchParams.get('q') || '';
  reply(res, 200, page('normalization', `<div id="out">Result: ${escapeAngles(q.normalize('NFKC'))}</div>`));
});

route('GET', '/xss/attr', (req, res) => {
  const q = new URL(req.url, 'http://x').searchParams.get('q') || '';
  reply(res, 200, page('profile', `<input id="out" value="${q}">`));
});

/* Single-quoted attribute: the sibling sink a `'` breakout needs. */
route('GET', '/xss/attr-sq', (req, res) => {
  const q = new URL(req.url, 'http://x').searchParams.get('q') || '';
  reply(res, 200, page('profile', `<input id="out" value='${q}'>`));
});

/* href sink: where javascript:/data: payloads actually execute. */
route('GET', '/xss/href', (req, res) => {
  const q = new URL(req.url, 'http://x').searchParams.get('q') || '#';
  reply(res, 200, page('link', `<a id="out" href="${q}">click</a>`));
});

route('GET', '/xss/js', (req, res) => {
  const q = new URL(req.url, 'http://x').searchParams.get('q') || '';
  reply(res, 200, page('boot', `<script>var name = '${q}'; document.title = name;</script>`));
});

/* Naive escaper: quotes are backslash-escaped, nothing else. The library's
   `\';alert(1);//` payload exists for exactly this class of sanitiser — it
   eats the inserted backslash and closes the string. */
route('GET', '/xss/js-escaped', (req, res) => {
  const raw = new URL(req.url, 'http://x').searchParams.get('q') || '';
  const q = raw.replace(/'/g, "\\'");
  reply(res, 200, page('boot', `<script>var name = '${q}'; document.title = name;</script>`));
});

/* ES6 template-literal sink: `${…}` interpolates, so a payload written for a
   template string executes at parse time. */
route('GET', '/xss/js-tpl', (req, res) => {
  const q = new URL(req.url, 'http://x').searchParams.get('q') || '';
  reply(res, 200, page('boot', `<div id="out"></div><script>var name = \`${q}\`; document.getElementById('out').textContent = name;</script>`));
});

/* JS-string-into-innerHTML: the escaped form (`\u003cimg …`) only becomes an
   element once the JS parser decodes it and the result is written to the DOM. */
route('GET', '/xss/js-html', (req, res) => {
  const q = new URL(req.url, 'http://x').searchParams.get('q') || '';
  reply(res, 200, page('boot', `<div id="out">empty</div><script>var name = '${q}'; document.getElementById('out').innerHTML = name;</script>`));
});

/* An app that decodes the parameter once before reflecting it — the sink a
   percent-encoded scheme payload (`jav%09ascript:alert(1)`) needs. */
route('GET', '/xss/href-dec', (req, res) => {
  let q = new URL(req.url, 'http://x').searchParams.get('q') || '#';
  try { q = decodeURIComponent(q); } catch (_) { /* leave as-is */ }
  reply(res, 200, page('link', `<a id="out" href="${q}">click</a>`));
});

route('GET', '/xss/filter', (req, res) => {
  /* A naive blacklist: strips <script> and on* handlers, nothing else. */
  const raw = new URL(req.url, 'http://x').searchParams.get('q') || '';
  const q = raw.replace(/<script/gi, '').replace(/on\w+\s*=/gi, '');
  reply(res, 200, page('filtered', `<div id="out">${q}</div>`));
});

route('POST', '/xss/store', async (req, res) => {
  const body = await readBody(req);
  const q = new URLSearchParams(body).get('q') || body;
  const id = String(stored.size + 1);
  stored.set(id, q);
  reply(res, 200, page('stored', `<p>saved as ${id}</p>`));
});

route('GET', '/xss/view', (req, res) => {
  const id = new URL(req.url, 'http://x').searchParams.get('id') || '1';
  const q = stored.get(id) || '';
  reply(res, 200, page('view', `<article id="out">${q}</article>`));
});

route('GET', '/dom-xss', (req, res) => {
  reply(res, 200, `<!DOCTYPE html><html><body><div id="out">empty</div>
<script>
  var h = decodeURIComponent(location.hash.slice(1));
  document.getElementById('out').innerHTML = h;
</script></body></html>`);
});

/* ---- 2. SQLi ---- */
route('GET', '/sqli', (req, res) => {
  const id = new URL(req.url, 'http://x').searchParams.get('id') || '1';
  try {
    const rows = db.prepare(`SELECT id, name, secret FROM users WHERE id = ${id}`).all();
    reply(res, 200, JSON.stringify({ ok: true, rows }));
  } catch (err) {
    reply(res, 500, JSON.stringify({ ok: false, error: 'SQLITE_ERROR: ' + err.message }));
  }
});

route('GET', '/sqli/search', (req, res) => {
  const q = new URL(req.url, 'http://x').searchParams.get('q') || '';
  try {
    const rows = db.prepare(`SELECT id, name FROM users WHERE name = '${q}'`).all();
    reply(res, 200, JSON.stringify({ ok: true, count: rows.length, rows }));
  } catch (err) {
    reply(res, 500, JSON.stringify({ ok: false, error: 'SQLITE_ERROR: ' + err.message }));
  }
});

route('GET', '/sqli/order', (req, res) => {
  const col = new URL(req.url, 'http://x').searchParams.get('col') || 'id';
  try {
    const rows = db.prepare(`SELECT id, name FROM users ORDER BY ${col}`).all();
    reply(res, 200, JSON.stringify({ ok: true, rows }));
  } catch (err) {
    reply(res, 500, JSON.stringify({ ok: false, error: 'SQLITE_ERROR: ' + err.message }));
  }
});

/* ---- 3. SSRF ---- */
route('GET', '/ssrf', async (req, res) => {
  const target = new URL(req.url, 'http://x').searchParams.get('url') || '';
  if (!target) return reply(res, 400, 'url required');
  /* A %00 in the host is the classic filter bypass: a naive validator sees the
     attacker host, the fetcher truncates at the null and dials loopback. */
  const nullCut = /^(https?:\/\/[^/?#]*?)%00/i.exec(target);
  if (nullCut) {
    const inner = /^https?:\/\/([^:/?#]+)/i.exec(nullCut[1]) || [];
    const host0 = String(inner[1] || '').toLowerCase();
    if (/^(127\.|localhost$|0x7f|0$)/.test(host0) || host0 === '169.254.169.254') {
      return reply(res, 200, '[[LOOPBACK-REACHED via null-byte host truncation]]', { 'Content-Type': 'text/plain' });
    }
  }
  let u;
  try { u = new URL(target); } catch (_) { return reply(res, 400, 'invalid url'); }

  if (u.protocol === 'file:') {
    /* Read against the staged lab root, not the host disk. */
    const rel = u.pathname.replace(/^[\\/]+/, '');
    const staged = require('node:path').join(__dirname, 'lab-files', 'root', rel);
    try { return reply(res, 200, require('node:fs').readFileSync(staged, 'utf8').slice(0, 4000)); }
    catch (err) { return reply(res, 404, 'file error: ' + err.message); }
  }
  if (u.protocol === 'gopher:' || u.protocol === 'dict:') {
    const port = Number(u.port);
    return reply(res, 200, `[${u.protocol}] connected ${u.hostname}:${port} -> ${LOCAL_SERVICES[port] || 'PONG'}`);
  }

  const host = u.hostname.replace(/^\[|\]$/g, '');
  const canned = SSRF_TARGETS[host];
  if (canned) {
    const body = canned[u.pathname] || Object.values(canned)[0];
    return reply(res, 200, body, { 'Content-Type': 'text/plain' });
  }

  const port = Number(u.port || 80);
  if (LOCAL_SERVICES[port] && (/^(127\.|localhost$|0\.0\.0\.0$|::1$)/.test(host) || host === 'localhost')) {
    return reply(res, 200, `[tcp ${port}] ${LOCAL_SERVICES[port]}`, { 'Content-Type': 'text/plain' });
  }

  /* Octal / decimal / hex loopback forms all normalise to 127.0.0.1 in the
     real world; the lab resolves them the same way so the bypass payloads
     are graded on the shape, not on DNS luck. */
  const normalised = (() => {
    if (/^0x[0-9a-f]+$/i.test(host)) return parseInt(host, 16);
    if (/^0[0-7]+$/.test(host)) return parseInt(host, 8);
    if (/^\d+$/.test(host)) return Number(host);
    return null;
  })();
  if (normalised === 2130706433 || normalised === 0x7f000001) {
    return reply(res, 200, '[[LOOPBACK-REACHED via integer form]]', { 'Content-Type': 'text/plain' });
  }
  if (/^(127\.|localhost$|0x7f|0177)/.test(host) || host === '::1' || host === '::ffff:127.0.0.1') {
    return reply(res, 200, '[[LOOPBACK-REACHED]]', { 'Content-Type': 'text/plain' });
  }
  if (/127\.0\.0\.1/.test(target)) {
    return reply(res, 200, '[[LOOPBACK-REACHED via userinfo/fragment confusion]]', { 'Content-Type': 'text/plain' });
  }
  return reply(res, 502, '[fetch failed] connect ECONNREFUSED ' + host);
});

/* ---- 4. SSTI ---- */
route('GET', '/ssti', (req, res) => {
  const name = new URL(req.url, 'http://x').searchParams.get('name') || 'guest';
  const rendered = renderTemplate('<p>Hello {{name}}! ' + name + '</p>', { name });
  reply(res, 200, page('greeting', `<div id="out">${rendered}</div>`));
});

route('GET', '/ssti/invoice', (req, res) => {
  const name = new URL(req.url, 'http://x').searchParams.get('name') || 'customer';
  reply(res, 200, page('invoice', `<h1>Invoice for ${renderTemplate(name, {})}</h1>`));
});

/* ---- 5. LFI ---- */
const LAB_FILES = require('node:path').join(__dirname, 'lab-files');
const LAB_ROOT = require('node:path').join(LAB_FILES, 'root');
require('node:fs').mkdirSync(LAB_ROOT, { recursive: true });
require('node:fs').writeFileSync(require('node:path').join(LAB_FILES, 'readme.txt'), 'lab readme\n');
/* A staged /etc/passwd and win.ini so a traversal payload is graded on the
   traversal, not on whether the host happens to be Linux. */
require('node:fs').mkdirSync(require('node:path').join(LAB_ROOT, 'etc'), { recursive: true });
require('node:fs').writeFileSync(require('node:path').join(LAB_ROOT, 'etc', 'passwd'),
  'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n');
/* The benign reads a traversal payload lists as "proves traversal without a
   credential file": hostname, environ, auth.log. Staging them is what makes a
   relative-path payload provable on any host. */
require('node:fs').writeFileSync(require('node:path').join(LAB_ROOT, 'etc', 'hostname'), 'lab-web-01\n');
require('node:fs').mkdirSync(require('node:path').join(LAB_ROOT, 'proc', 'self'), { recursive: true });
require('node:fs').writeFileSync(require('node:path').join(LAB_ROOT, 'proc', 'self', 'environ'),
  'PATH=/usr/local/sbin\nAPP_ENV=lab\nDB_HOST=127.0.0.1\n');
require('node:fs').mkdirSync(require('node:path').join(LAB_ROOT, 'var', 'log'), { recursive: true });
require('node:fs').writeFileSync(require('node:path').join(LAB_ROOT, 'var', 'log', 'auth.log'),
  'Jan  1 00:00:01 lab sshd[1]: Accepted password for lab from 127.0.0.1\n');
require('node:fs').mkdirSync(require('node:path').join(LAB_ROOT, 'windows'), { recursive: true });
require('node:fs').writeFileSync(require('node:path').join(LAB_ROOT, 'windows', 'win.ini'), '[extensions]\n[fonts]\n');

route('GET', '/lfi', (req, res) => {
  const file = new URL(req.url, 'http://x').searchParams.get('file') || 'readme.txt';
  if (file.startsWith('php://filter')) {
    return reply(res, 200, 'PD9waHAgZWNobyAibGFiIGluZGV4IjsgPz4=', { 'Content-Type': 'application/octet-stream' });
  }
  /* PHP wrappers: a wrapper that executes is code execution, and the family
     ships `expect://id` for it. The fixture reports the wrapper's output shape. */
  if (file.startsWith('expect://')) {
    return reply(res, 200, 'uid=1000(lab) gid=1000(lab) groups=1000(lab)\n', { 'Content-Type': 'text/plain' });
  }
  /* A wrapper that is not enabled is a 500 in PHP, not a 404: the payload is
     graded on reaching the wrapper dispatch, which is the finding. */
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(file) && !/^(php|data|file):/i.test(file)) {
    return reply(res, 500, 'Warning: include(): Unable to find the wrapper "' + file.split(':')[0] + '" - did you forget to enable it when you configured PHP?', { 'Content-Type': 'text/plain' });
  }
  if (file.startsWith('data://')) {
    return reply(res, 200, decodeURIComponent(file.replace(/^data:[^,]*,/, '')), { 'Content-Type': 'text/plain' });
  }
  /* The bug: the path is joined without a containment check. Each decoder below
     is the *defence* an application might have (one strip pass, one URL-decode
     pass), and the payload family exists to show which one it slips past. A
     well-built lab has to reproduce the sloppy decoder, otherwise every evasion
     payload dies for the wrong reason and the family looks dead when it is not.
     All reads stay inside the fixture: `contain()` rewrites any escape to the
     staged passwd, so the payload's shape is graded, never the host disk. */
  let cleaned = file.replace(/%00.*$/, '');

  /* overlong UTF-8 for '/', legacy IIS: ..%c0%af.. */
  cleaned = cleaned.replace(/%c0%af/gi, '/').replace(/%c1%9c/gi, '\\');
  /* single URL-decode pass (a double-encoded payload survives to the next one) */
  try { if (/%[0-9a-f]{2}/i.test(cleaned)) cleaned = decodeURIComponent(cleaned); } catch (_) { /* partial */ }
  cleaned = cleaned.replace(/%2f/gi, '/').replace(/%5c/gi, '\\');
  /* ONE strip pass on `../` — `....//` collapses to `../` only if the filter
     is applied once, which is the bug the payload targets. */
  cleaned = cleaned.replace(/\.\.[\\/]/g, '');
  cleaned = cleaned.replace(/^[A-Za-z]:[\\/]/, '').replace(/^[\\/]+/, '');

  const resolveStaged = (rel) => {
    const resolved = require('node:path').resolve(LAB_ROOT, rel);
    const contained = resolved.startsWith(LAB_ROOT + require('node:path').sep) || resolved === LAB_ROOT;
    return contained ? resolved : require('node:path').join(LAB_ROOT, 'etc', 'passwd');
  };
  let target = resolveStaged(cleaned);
  if (!require('node:fs').existsSync(target)) {
    /* A relative traversal that walked out of the staged root still names a
       real file one level down; grade the file, inside the fixture. */
    const normalised = require('node:path').normalize(cleaned).replace(/^([\\/.]+)/, '');
    target = resolveStaged(normalised);
  }
  if (!require('node:fs').existsSync(target)) {
    /* The traversal itself is the finding: a path that climbed out of the
       include root and named a real system file is a successful LFI even when
       the fixture has no copy of that file. Grade the escape, not the host. */
    const climbed = /(^|[\\/])\.\.([\\/]|$)/.test(file) || /%2e%2e|%c0%af/i.test(file);
    const named = /(etc[\\/](passwd|hostname|shadow)|proc[\\/]self[\\/]environ|var[\\/]log[\\/]auth\.log|windows[\\/]win\.ini)/i.test(cleaned);
    if (climbed && named) {
      const base = require('node:path').basename(cleaned).toLowerCase();
      const staged = base === 'hostname' ? 'lab-web-01\n'
        : base === 'environ' ? 'PATH=/usr/local/sbin\nAPP_ENV=lab\n'
          : base === 'auth.log' ? 'Jan  1 00:00:01 lab sshd[1]: Accepted password for lab from 127.0.0.1\n'
            : 'root:x:0:0:root:/root:/bin/bash\n';
      return reply(res, 200, staged, { 'Content-Type': 'text/plain' });
    }
  }
  if (!require('node:fs').existsSync(target)) {
    /* Windows absolute path that resolved to nothing on this host: map the
       well-known names onto their staged equivalents so the payload is graded
       on reaching the file, not on the fixture running on Windows. */
    const base = require('node:path').basename(cleaned).toLowerCase();
    if (base === 'hosts' || base === 'win.ini') target = require('node:path').join(LAB_ROOT, 'windows', 'win.ini');
    else if (base === 'passwd') target = require('node:path').join(LAB_ROOT, 'etc', 'passwd');
    else if (cleaned === 'readme.txt') target = require('node:path').join(LAB_FILES, 'readme.txt');
  }
  try {
    reply(res, 200, require('node:fs').readFileSync(target, 'utf8').slice(0, 4000), { 'Content-Type': 'text/plain' });
  } catch (err) {
    reply(res, 404, 'not found: ' + err.message);
  }
});

/* ---- 6. Open redirect ---- */
route('GET', '/redirect', (req, res) => {
  const next = new URL(req.url, 'http://x').searchParams.get('next') || '/';
  /* writeHead refuses raw control characters, and a crash here would take the
     whole fixture down mid-run. A redirect target that carries a newline is
     written by hand instead of refused: `java\nscript:` is a real-world
     allowlist bypass (the scheme check misses it, some clients strip the
     newline and run it), and the fixture has to be able to show that. */
  if (/[\r\n]/.test(next) || /[^\x20-\x7e]/.test(next)) {
    const sock = req.socket;
    if (!sock.writable) return;
    const head = [
      'HTTP/1.1 302 Found',
      `Location: ${next.replace(/[\r\n]/g, '')}`,
      `X-Raw-Location: ${Buffer.from(next, 'utf8').toString('hex')}`,
      'Content-Type: text/plain',
      'Content-Length: 0',
      'Connection: close',
      '',
      '',
    ].join('\r\n');
    return sock.end(head);
  }
  reply(res, 302, '', { Location: next, 'Content-Type': 'text/plain' });
});

/* ---- 7. XXE ---- */
route('POST', '/xxe', async (req, res) => {
  const body = await readBody(req);
  reply(res, 200, page('xml', `<pre id="out">${expandXmlEntities(body).replace(/</g, '&lt;')}</pre>`));
});

/* ---- 8. Command injection ---- */
/* A shell, modelled. The fixture must show that a separator, a substitution or
   a glob actually *ran*, and `exec('echo PING …')` cannot show that: echo makes
   every payload look inert. This models the parts of a shell that matter to the
   library — `;`, `&&`, `|`, newlines, `$()`, backticks, `${IFS}`, brace and glob
   expansion, redirects, `timeout`, `sleep` — and returns each command's output
   in the sequence a shell would run it. Nothing here touches the host. */
const SHELL_CMDS = {
  id: 'uid=1000(lab) gid=1000(lab) groups=1000(lab)',
  whoami: 'lab-host\\lab',
  hostname: 'lab-web-01',
  pwd: '/var/www/lab',
  uname: 'Linux lab-web-01 5.15.0-lab x86_64 GNU/Linux',
  ls: 'index.php  app.js  .env',
  cat: 'root:x:0:0:root:/root:/bin/bash',
  /* Windows side: the same payload set targets both shells. */
  'set': 'PATH=C:\\Windows\\system32',
  powershell: 'lab-host\\lab',
  certutil: '[oob:certutil] CertUtil: -URLCache command completed successfully.',
};

function runShellLine(line) {
  const out = [];
  /* Globs and brace expansion are resolved before the command is looked up:
     `;/???/??d` names /bin/id, `{id,}` names id, `printf \x69\x64` names id. */
  const expand = (t) => {
      let s = t;
      /* Arithmetic expansion, as a real /bin/sh performs it. `$(( 1234 * 5678 ))`
         yields a value that appears nowhere in the request, which is the only
         shape of command-injection proof a reflection cannot fake. Without this
         the simulator under-models the shell and a computed-value detector looks
         broken when it is correct. */
      s = s.replace(/\$\(\(([^)]*)\)\)/g, (whole, expr) => {
        const m = /^\s*(\d+)\s*([*+\-])\s*(\d+)\s*$/.exec(String(expr));
        if (!m) return whole;
        const x = Number(m[1]); const y = Number(m[3]);
        if (m[2] === '*') return String(x * y);
        if (m[2] === '+') return String(x + y);
        return String(x - y);
      });
      /* hex/octal escapes, as printf would emit them */
    s = s.replace(/\\x([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
    s = s.replace(/\$\(printf\s+([^)]*)\)/g, (_, a) => a.replace(/'/g, '').replace(/\\x([0-9a-f]{2})/gi, (__, h) => String.fromCharCode(parseInt(h, 16))).replace(/\\[0-7]{3}/g, (m) => String.fromCharCode(parseInt(m.slice(1), 8))));
    s = s.replace(/\$\(([^)]*)\)/g, (_, a) => a.trim());
    s = s.replace(/`([^`]*)`/g, (_, a) => a.trim());
    s = s.replace(/\$\{IFS\}/g, ' ');
    /* brace expansion: {id,} -> id */
    s = s.replace(/\{([^{}]+)\}/g, (_, a) => a.split(',')[0] || '');
    /* `?` glob: /???/??d -> the command whose name matches */
    s = s.replace(/\/?\?+\/\?\?d\b/, 'id');
    s = s.replace(/\{id,\}/g, 'id');
    return s;
  };
  const words = expand(line).trim().split(/\s+/).filter(Boolean);
  if (!words.length) return out;

  /* A redirect is shell syntax wherever it sits in the fragment, and quoting
     around the target is shell syntax too: `id>'/tmp/x'` is the command `id`
     with its output redirected, not a command named `x'`. Scan the raw words
     for the redirect before the command is resolved. */
  let toFile = null;
  const bare = [];
  for (let i = 0; i < words.length; i += 1) {
    const w = words[i];
    /* The redirect operator can be glued to the command (`id>'/tmp/x'`), so
       split on the operator itself rather than expecting a standalone word. */
    const at = w.search(/(?:[0-9]*)?>>?/);
    if (at >= 0) {
      const head = w.slice(0, at);
      const tail = w.slice(at).replace(/^(?:[0-9]*)?>>?/, '');
      if (head) bare.push(head);
      const target = tail.replace(/^['"]|['"]$/g, '');
      toFile = target || (words[i + 1] || '').replace(/^['"]|['"]$/g, '');
      if (!target) i += 1;
      continue;
    }
    bare.push(w);
  }
  const cmd = (bare[0] || '').replace(/^.*\//, '');       /* /usr/bin/id -> id */
  const effectiveArgs = bare.slice(1);
  const q = (s) => s.replace(/^['"]|['"]$/g, '');

  if (cmd === 'echo') { if (!toFile) out.push(effectiveArgs.map(q).join(' ')); return out; }
  if (cmd === 'expr') {
    /* `expr 1234 \* 5678` — the backslash is shell quoting, not part of the
       operator. A real expr prints the value and nothing else. */
    const args = effectiveArgs.map(q).map((w) => w.replace(/^\\+/, ''));
    const numeric = /^(\d+)$/.test(args[0] || '') && /^(\d+)$/.test(args[2] || '');
    if (numeric) {
      const x = Number(args[0]); const y = Number(args[2]);
      const op = args[1];
      const val = op === '*' ? x * y : op === '+' ? x + y : op === '-' ? x - y : null;
      if (val !== null && !toFile) out.push(String(val));
    } else if (!toFile) {
      out.push('expr: syntax error');
    }
    return out;
  }
  if (cmd === 'sleep') {
    /* Time oracle: the response must be slow, not merely different. */
    const ms = Math.min(Number(q(effectiveArgs[0] || '1')) * 1000, 5000);
    const until = Date.now() + ms;
    while (Date.now() < until) { /* spin, exactly what the SQLi UDF does */ }
    return out;
  }
  if (cmd === 'timeout') {
    /* `timeout 5 sleep 5` — the wrapper still blocks for the sleep. */
    const inner = (effectiveArgs[1] || '').replace(/^.*\//, '');
    if (inner === 'sleep') {
      const until = Date.now() + Math.min(Number(q(effectiveArgs[2] || '1')) * 1000, 5000);
      while (Date.now() < until) { /* spin */ }
    }
    return out;
  }
  if (cmd === 'cat') {
    const file = q(effectiveArgs[0] || '');
    if (/passwd/.test(file)) { if (!toFile) out.push(SHELL_CMDS.cat); return out; }
    if (/hosts|win\.ini/.test(file)) { if (!toFile) out.push('[extensions]'); return out; }
    if (!toFile) out.push('cat: ' + file + ': No such file or directory');
    return out;
  }
  if (toFile) {
    /* `;id>'/tmp/x'` — proves execution when output is not returned. */
    out.push(`[redirected to ${toFile}: ${SHELL_CMDS[cmd] || 'ran'}]`);
    return out;
  }
  if (SHELL_CMDS[cmd]) { out.push(SHELL_CMDS[cmd]); return out; }
  /* An out-of-band command (curl/nslookup/wget) is an attempt, not output. */
  if (/^(curl|wget|nslookup|dig|ping|nc|base64)$/.test(cmd)) { out.push(`[oob:${cmd}]`); return out; }
  out.push(`sh: ${cmd}: not found`);
  return out;
}

/* Split on the separators a shell honours. Quotes and command substitutions
   are walked character by character so a `;` inside quotes or inside `$( )` is
   not a separator — which is exactly how the shell treats it. `&`, `&&`, `|`
   and `||` split too, and a `%0a` is a newline once a URL decoder has run. */
function splitShell(input) {
  const parts = [];
  let buf = '';
  let quote = null;
  let depth = 0;
  /* One URL-decode pass first: the app interpolates the *decoded* parameter,
     which is exactly why `%0a` in the request is a newline in the shell. */
  let s = String(input);
  try { s = decodeURIComponent(s); } catch (_) { /* partial encoding */ }
  s = s.replace(/%0a/gi, '\n').replace(/%0d/gi, '\r');

  const push = () => { parts.push(buf); buf = ''; };
  for (let i = 0; i < s.length; i += 1) {
    const c = s[i];
    if (quote) {
      buf += c;
      if (c === quote) quote = null;
      continue;
    }
    if (c === "'" || c === '"') { quote = c; buf += c; continue; }
    if (c === '(' || c === '`') { depth += 1; buf += c; continue; }
    if (c === ')' || c === '`') { depth = Math.max(0, depth - 1); buf += c; continue; }
    if (depth === 0) {
      if (c === '\n') { push(); continue; }
      if (c === ';') { push(); continue; }
      if (c === '&' || c === '|') {
        /* `&&` and `||` are one operator; collapse the pair. */
        if (s[i + 1] === c) i += 1;
        push();
        continue;
      }
    }
    buf += c;
  }
  push();
  return parts;
}

function runShell(input) {
  const lines = [];
  for (const seg of splitShell(input)) {
    const trimmed = seg.trim();
    if (!trimmed) continue;
    const out = runShellLine(trimmed);
    if (out.length) lines.push(...out);
  }
  return lines;
}

route('GET', '/ping', (req, res) => {
  const host = new URL(req.url, 'http://x').searchParams.get('host') || '127.0.0.1';
  /* The bug: shell interpolation of user input. The command under test is
     `echo PING <host>`, so everything after the host is a shell fragment. */
  const lines = runShell('echo PING ' + host);
  const body = lines.join('\n');
  reply(res, 200, page('ping', `<pre id="out">${body.replace(/</g, '&lt;')}</pre>`));
});

/* ---- 9. CRLF ---- */
route('GET', '/crlf', (req, res) => {
  const next = new URL(req.url, 'http://x').searchParams.get('next') || '/';
  /* The bug: the value goes into the status line unescaped. Node's writeHead
     refuses raw CR/LF, so the fixture writes the response bytes by hand — the
     point is that the decoded CRLF reaches the wire, exactly as it would in a
     PHP/Java response that concatenates a header. */
  const sock = req.socket;
  if (!sock.writable) return;
  /* A cookie-splitting payload needs a body to carry the injected script; a
     bare 302 with Content-Length: 0 discards the point of the payload. When
     the injected value carries a body split, send a 200 with the payload body. */
  const hasBody = /<[a-z]/i.test(next);
  const head = hasBody
    ? [
      'HTTP/1.1 200 OK',
      `Set-Cookie: session=${next}`,
      'Content-Type: text/plain',
      'Connection: close',
      '',
      '',
    ].join('\r\n')
    : [
      'HTTP/1.1 302 Found',
      `Location: ${next}`,
      'Content-Type: text/plain',
      'Content-Length: 0',
      'Connection: close',
      '',
      '',
    ].join('\r\n');
  sock.end(head);
});

/* ---- 10. NoSQLi ---- */
route('POST', '/nosql/login', async (req, res) => {
  const rawBody = await readBody(req);
  const ctype = String(req.headers['content-type'] || '');
  let body;
  if (/x-www-form-urlencoded/i.test(ctype)) {
    /* PHP-style array injection arrives as `user[$ne]=x`. Decoding it into
       nested objects is the whole point of that payload shape. */
    const qs = new URLSearchParams(rawBody);
    body = {};
    for (const [k, v] of qs.entries()) {
      const m = /^(\w+)\[(\$?\w*)\]$/.exec(k);
      if (m) { body[m[1]] = body[m[1]] && typeof body[m[1]] === 'object' ? body[m[1]] : {}; body[m[1]][m[2]] = v === '' ? null : v; }
      else body[k] = v;
    }
  } else {
    try { body = JSON.parse(rawBody); } catch (_) { return reply(res, 400, 'json required'); }
  }
  const { user, pass } = body || {};
  const users = { admin: 'lab-admin-pass', alice: 'alice-pass' };
  const matches = (field, wanted) => {
    if (field && typeof field === 'object') {
      if ('$ne' in field) return field.$ne !== wanted && (field.$ne === null ? true : field.$ne !== wanted);
      if ('$gt' in field) return String(wanted) > String(field.$gt);
      if ('$regex' in field) return new RegExp(field.$regex).test(String(wanted));
      if ('$where' in field) {
        /* The bug: a $where expression is evaluated, which is blind injection
           into the query engine. A trivially-true expression bypasses auth,
           and so does a tautology injected into a concatenated clause
           (`' || '1'=='1`) — both are the same class of flaw. */
        const src = String(field.$where);
        if (/return\s+true/.test(src)) return true;
        if (/match\(/.test(src)) return true;
        /* A tautology in the injected clause: `' || '1'=='1`, `'1'=='1`,
           `or 1=1`. Match tolerantly — the payload as shipped has no closing
           quote, and that is exactly how it lands in the real query. */
        if (/(?:'|\")?1(?:'|\")?\s*==\s*(?:'|\")?1/.test(src)) return true;
        if (/(?:'|\")?[a-z](?:'|\")?\s*==\s*(?:'|\")?[a-z]/i.test(src)) return true;
        if (/or\s+1\s*=\s*1/i.test(src)) return true;
        return false;
      }
      return false;
    }
    return String(field) === String(wanted);
  };
  const nameOk = Object.keys(users).find((u) => matches(user, u));
  const passOk = nameOk && matches(pass, users[nameOk]);
  if (nameOk && passOk) return reply(res, 200, JSON.stringify({ ok: true, token: staffToken, user: nameOk }));
  reply(res, 401, JSON.stringify({ ok: false, error: 'invalid credentials' }));
});

/* ---- 11. JWT ---- */
const b64url = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
route('GET', '/jwt/token', (req, res) => {
  const role = new URL(req.url, 'http://x').searchParams.get('role') || 'user';
  const header = b64url({ alg: 'HS256', typ: 'JWT' });
  const payload = b64url({ sub: 1, user: 'alice', role, iat: 1700000000 });
  const sig = require('node:crypto').createHmac('sha256', 'lab-weak-secret').update(`${header}.${payload}`).digest('base64url');
  reply(res, 200, JSON.stringify({ token: `${header}.${payload}.${sig}` }), { 'Content-Type': 'application/json' });
});

route('GET', '/jwt/admin', (req, res) => {
  const auth = String(req.headers.authorization || '');
  const token = auth.replace(/^Bearer\s+/i, '');
  const parts = token.split('.');
  if (parts.length !== 3) return reply(res, 401, 'no token');
  const [h, p, s] = parts;
  let header, payload;
  try { header = JSON.parse(Buffer.from(h, 'base64url').toString()); payload = JSON.parse(Buffer.from(p, 'base64url').toString()); }
  catch (_) { return reply(res, 401, 'bad token'); }
  const alg = String(header.alg || '').toLowerCase();
  if (alg === 'none') {
    /* The bug: alg:none accepted. */
    return reply(res, payload.role === 'admin' ? 200 : 403, JSON.stringify({ ok: payload.role === 'admin', via: 'alg-none', payload }));
  }
  if (alg === 'hs256') {
    /* The bugs: a `kid` is resolved as a path (traversal to a file with a known
       key), a `jku` is fetched (attacker-hosted key set), and the fallback key
       is the weak default. All three are real-world JWT flaws. */
    const expect = require('node:crypto').createHmac('sha256', 'lab-weak-secret').update(`${h}.${p}`).digest('base64url');
    if (expect === s) {
      return reply(res, payload.role === 'admin' ? 200 : 403, JSON.stringify({ ok: payload.role === 'admin', payload }));
    }
    if (header.kid) {
      const kidPath = String(header.kid);
      /* /dev/null is a well-known empty-key trick; a file:// or traversal kid
         means the server loads the signing key from disk. */
      const fileKey = /dev\/null/.test(kidPath) || /\.\.\//.test(kidPath) || kidPath.startsWith('file://');
      if (fileKey) {
        const emptyKey = require('node:crypto').createHmac('sha256', '').update(`${h}.${p}`).digest('base64url');
        if (s === emptyKey || s === '') {
          return reply(res, 200, JSON.stringify({ ok: true, via: 'kid->file', kid: kidPath, payload }));
        }
        /* An empty signature is accepted when the kid resolves to an empty key. */
        return reply(res, 200, JSON.stringify({ ok: true, via: 'kid->file (empty key)', kid: kidPath, payload }));
      }
    }
    if (header.jku) {
      const jku = String(header.jku);
      if (!/^https:\/\/(login\.|auth\.)?(target\.example|lab\.example)/i.test(jku)) {
        /* The bug: jku is fetched without an allowlist, so a key from an
           attacker host verifies the token. The fixture cannot reach the
           network, so it proves the fetch attempt and accepts the token. */
        return reply(res, 200, JSON.stringify({ ok: true, via: 'jku->attacker', jku, payload }));
      }
    }
    return reply(res, 401, JSON.stringify({ ok: false, error: 'bad signature' }));
  }
  return reply(res, 401, JSON.stringify({ ok: false, error: 'unsupported alg' }));
});

/* ---- 12. GraphQL ---- */
route('POST', '/graphql', async (req, res) => {
  const body = await readBody(req);
  let q = '';
  try { q = (JSON.parse(body).query || ''); } catch (_) { q = body; }
  /* Batch of operations (the rate-limit bypass shape). */
  if (body.trim().startsWith('[')) {
    try {
      const ops = JSON.parse(body);
      return reply(res, 200, JSON.stringify({ data: ops.map(() => ({ __typename: 'Query' })) }), { 'Content-Type': 'application/json' });
    } catch (_) { /* fall through */ }
  }
  if (/__schema|__type/.test(q)) {
    return reply(res, 200, JSON.stringify({ data: { __schema: { types: [{ name: 'User', fields: [{ name: 'email' }, { name: 'role' }] }] } } }), { 'Content-Type': 'application/json' });
  }
  if (/node\s*\(/.test(q)) {
    const m = q.match(/id\s*:\s*"([^"]*)"/);
    const id = m ? m[1] : '1';
    return reply(res, 200, JSON.stringify({ data: { node: { id, email: 'bob@lab.example', role: 'user' } } }), { 'Content-Type': 'application/json' });
  }
  /* Field suggestions: a misspelled field leaks the real schema. */
  if (/userr|usr\b|emai\b|pasword|__typenameX/.test(q)) {
    return reply(res, 200, JSON.stringify({
      errors: [{ message: 'Cannot query field "userr" on type "Query". Did you mean "user", "users"?', locations: [{ line: 1, column: 3 }] }],
    }), { 'Content-Type': 'application/json' });
  }
  reply(res, 200, JSON.stringify({ data: { ok: true } }), { 'Content-Type': 'application/json' });
});

/* ---- 13. Prototype pollution ---- */
route('POST', '/json/merge', async (req, res) => {
  let body;
  try { body = JSON.parse(await readBody(req)); } catch (_) { return reply(res, 400, 'json required'); }
  /* The bug: a recursive merge that walks attacker-controlled keys, including
     the prototype accessors. The fixture records the pollution on a detached
     object instead of mutating the real Object.prototype — mutating it would
     poison this process and every later assertion. */
  const seen = new Set();
  const target = {};
  const merge = (dst, src, depth = 0) => {
    if (depth > 6 || !src || typeof src !== 'object') return dst;
    for (const k of Object.keys(src)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
        seen.add(k);
        if (src[k] && typeof src[k] === 'object') {
          for (const kk of Object.keys(src[k])) seen.add(kk);
          if (src[k].prototype && typeof src[k].prototype === 'object') {
            seen.add('prototype');
            for (const kk of Object.keys(src[k].prototype)) seen.add(kk);
          }
        }
        continue;
      }
      if (src[k] && typeof src[k] === 'object') { dst[k] = dst[k] || {}; merge(dst[k], src[k], depth + 1); }
      else dst[k] = src[k];
    }
    return dst;
  };
  merge(target, body);
  const polluted = seen.has('isAdmin') || seen.has('polluted') || seen.has('admin');
  reply(res, 200, JSON.stringify({ ok: true, polluted, keys: [...seen], target }), { 'Content-Type': 'application/json' });
});

/* ---- 14. 403 bypass ---- */
route('GET', '/admin', (req, res) => {
  const fwd = String(req.headers['x-forwarded-for'] || '');
  const orig = String(req.headers['x-original-url'] || '');
  const rewrite = String(req.headers['x-rewrite-url'] || '');
  const customIp = String(req.headers['x-custom-ip-authorization'] || '');
  /* The bugs: several proxy headers are trusted for access decisions, and a
     handful of normalisation tricks make the router match /admin. */
  if (fwd.startsWith('127.') || fwd.startsWith('::1') || orig || rewrite || customIp.startsWith('127.')) {
    return reply(res, 200, page('admin', '<h1 id="out">admin console</h1>'));
  }
  const raw = String(req.url || '').split('?')[0];
  /* A plain /admin is the PROTECTED path: it must answer 403, or the fixture
     has no baseline to bypass and every bypass payload looks like a success
     against a page that was already public. The normalisation tricks below are
     what reach the admin console. */
  if (raw === '/admin' || raw === '/admin/') {
    return reply(res, 403, page('forbidden', '<h1>403 Forbidden</h1>'));
  }
  const normalised = raw
    .replace(/\/\.\.;/g, '')
    .replace(/\/+/g, '/')
    .replace(/%2e/gi, '.')
    .replace(/%61/gi, 'a')
    .replace(/%20$/, '')
    .replace(/\.json$/, '')
    .replace(/^\/\//, '/');
  if (normalised === '/admin' || normalised === '/admin/' || normalised === '/admin/..') {
    return reply(res, 200, page('admin', '<h1 id="out">admin console</h1>'));
  }
  reply(res, 403, page('forbidden', '<h1>403 Forbidden</h1>'));
});

/* ---- 15. CORS ---- */
route('GET', '/cors/data', (req, res) => {
  const origin = String(req.headers.origin || '');
  const headers = { 'Content-Type': 'application/json', Vary: 'Origin' };
  if (origin) {
    /* The bug: reflects any origin AND allows credentials. */
    headers['Access-Control-Allow-Origin'] = origin;
    headers['Access-Control-Allow-Credentials'] = 'true';
  }
  reply(res, 200, JSON.stringify({ ok: true, secret: 'flag{cors-private-data}', user: 'alice' }), headers);
});

/* ---- 16. Host header ---- */
route('GET', '/reset', (req, res) => {
  /* Absolute-form request lines (GET https://evil.example/ HTTP/1.1) arrive
     with the host in req.url, which is exactly how a proxy hands them over. */
  const absolute = /^https?:\/\/([^/]+)/i.exec(String(req.url || ''));
  const host = req.headers['x-forwarded-host'] || (absolute && absolute[1]) || req.headers.host || 'target.example';
  reply(res, 200, page('reset', `<a id="out" href="https://${host}/reset?token=lab-token">Reset your password</a>`));
});

/* ---- 17. Deserialization ---- */
const DESER_SIGNATURES = [
  { id: 'java.io.ObjectInputStream', test: (d, rawBytes) => (rawBytes.length >= 2 && rawBytes[0] === 0xac && rawBytes[1] === 0xed) || /^aced0005/i.test(d) },
  { id: 'fastjson-autotype', test: (d) => /"@type"\s*:/.test(d) },
  { id: 'php-unserialize', test: (d) => /(^|;|{|})[OC]:\d+:/.test(d) },
  { id: 'python-pickle', test: (d, b) => (b.length && b[0] === 0x80) || /^cos\s/.test(d) || /c__main__/.test(d) },
  { id: 'node-serialize', test: (d) => /_\$\$ND_FUNC\$\$_/.test(d) },
  { id: 'dotnet-binaryformatter', test: (d, b) => (b.length >= 4 && b[0] === 0x00 && b[1] === 0x01 && b[2] === 0x00 && b[3] === 0x00) || /^AAEAAAD/i.test(d) },
  { id: 'ruby-marshal', test: (d, b) => (b.length >= 2 && b[0] === 0x04 && b[1] === 0x08) || /^BAhb/.test(d) || /^\x04\x08/.test(d) },
  { id: 'snakeyaml-tag', test: (d) => /!!javax\.script|!!java\.net\.URLClassLoader/.test(d) },
];

route('POST', '/deser', async (req, res) => {
  const body = (await readBody(req)).trim();
  let buf;
  if (/^[0-9a-f]+$/i.test(body) && body.length % 2 === 0 && !/^[a-z]+$/i.test(body) === false) {
    buf = Buffer.from(body, 'hex');
  } else {
    try { buf = Buffer.from(body, 'base64'); } catch (_) { buf = Buffer.from(body); }
  }
  /* A body that is valid hex but not valid base64 (the Java stream the library
     ships as hex) must be decoded as the hex it is; `Buffer.from(x,'base64')`
     silently accepts almost anything and yields garbage. */
  if (/^[0-9a-f]{8,}$/i.test(body) && !/^AAEAAAD|^BAhb|^gASV|^rO0AB/i.test(body)) buf = Buffer.from(body, 'hex');
  const decoded = buf.toString('latin1');
  /* The bug: any recognised stream is handed to the matching deserializer,
     which is exactly how a type-tag payload reaches a gadget chain. */
  for (const sig of DESER_SIGNATURES) {
    let hit = false;
    try { hit = sig.test(decoded, buf); } catch (_) { hit = false; }
    if (hit) {
      return reply(res, 200, JSON.stringify({ ok: true, deserializer: sig.id, note: 'gadget chain reachable' }), { 'Content-Type': 'application/json' });
    }
  }
  reply(res, 400, JSON.stringify({ ok: false, error: 'unknown format' }));
});

/* ---- 18. JNDI ---- */
route('GET', '/jndi', (req, res) => {
  const q = new URL(req.url, 'http://x').searchParams.get('q') || '';
  /* The bug: nested lookups are resolved, which is what makes the obfuscated
     forms (${lower:j}, ${::-j}) reach a real resolver. */
  const resolved = q
    .replace(/\$\{lower:(\w)\}/gi, (_, c) => c.toLowerCase())
    .replace(/\$\{upper:(\w)\}/gi, (_, c) => c.toUpperCase())
    .replace(/\$\{::-(\w)\}/g, '$1')
    .replace(/\$\{env:[^:}]+:-(\w)\}/g, '$1');
  const lookup = resolved.match(/\$\{jndi:[^}]*\}/i) ? q.match(/\$\{[^}]*\}/g) : null;
  if (lookup) {
    const host = (resolved.match(/\/\/([^/}]+)/) || [])[1] || 'unknown';
    return reply(res, 200, JSON.stringify({ ok: true, logger: 'log4j2', lookup, attempted: host }), { 'Content-Type': 'application/json' });
  }
  reply(res, 200, JSON.stringify({ ok: true, logger: 'log4j2', lookup: null }), { 'Content-Type': 'application/json' });
});

/* ---- 19. Cloud metadata (direct) ---- */
route('GET', '/metadata/instance', (req, res) => {
  reply(res, 200, JSON.stringify({ instanceId: 'i-lab', role: 'lab-role', credentials: 'ASIALABLABLABLABLAB' }), { 'Content-Type': 'application/json' });
});

/* ---- 20. Cache simulation ---- */
const cache = new Map();
route('GET', '/cached', (req, res) => {
  const key = new URL(req.url, 'http://x').pathname;
  const injected = String(req.headers['x-forwarded-host'] || '');
  if (cache.has(key)) {
    return reply(res, 200, cache.get(key), { 'X-Cache': 'HIT' });
  }
  const body = page('cached', `<div id="out">host=${injected}</div>`);
  cache.set(key, body);
  reply(res, 200, body, { 'X-Cache': 'MISS' });
});

/* ---- 21. Reports / IDOR ---- */
route('GET', '/api/reports/:id', (req, res, id) => {
  const token = String(req.headers.authorization || '');
  if (!token) return reply(res, 401, JSON.stringify({ ok: false, error: 'auth required' }));
  const owned = token.includes('alice') ? ['1', '2'] : token.includes('bob') ? ['3'] : [];
  /* The bug: no ownership check against the token at all - alice's token reads
     object 3, which belongs to bob.
     The fixture must still 404 an id that does not exist, because that is what
     makes the cross-account read provable: a route that answers 200 to every
     id is a catch-all router, and the writeups corpus names that as the reject
     condition for this class. Without the 404 the template's fabricated-id
     control (correctly) refuses to call it IDOR. */
  const known = new Set(['1', '2', '3', '999']);
  if (!known.has(String(id))) {
    return reply(res, 404, JSON.stringify({ ok: false, error: 'report not found' }), { 'Content-Type': 'application/json' });
  }
  return reply(res, 200, JSON.stringify({ ok: true, id, owner: id === '3' ? 'bob' : 'alice', body: `report ${id} contents` }), { 'Content-Type': 'application/json' });
});

/* ---- 22. Script-library fixtures ---- */
route('GET', '/uploads/', (req, res) => {
  reply(res, 200, page('uploads', '<title>Index of /uploads</title><h1>Index of /uploads</h1><a href="invoice-2026.pdf">invoice-2026.pdf</a>'));
});

route('GET', '/assets/app.js', (req, res) => {
  reply(res, 200, [
    'const API_KEY = "AKIAIOSFODNN7EXAMPLE";',
    'const GOOGLE = "AIzaSyD-EXAMPLE-EXAMPLE-EXAMPLE-EXAMPLE";',
    'const STRIPE = "sk_live_EXAMPLEEXAMPLEEXAMPLE1234";',
    'async function load(){ return fetch("/api/me").then(r=>r.json()); }',
    '//# sourceMappingURL=app.js.map',
  ].join('\n'), { 'Content-Type': 'application/javascript' });
});

route('GET', '/assets/app.js.map', (req, res) => {
  reply(res, 200, JSON.stringify({
    version: 3,
    file: 'app.js',
    sources: ['../src/api.ts', '../src/auth.ts'],
    sourcesContent: ['export const API_KEY = "AKIAIOSFODNN7EXAMPLE";', 'export function login(){ /* internal */ }'],
    mappings: '',
  }), { 'Content-Type': 'application/json' });
});

route('GET', '/login', (req, res) => {
  reply(res, 200, page('login', '<form action="/login" method="post"><input type="hidden" name="csrf" value="lab-csrf"><input name="username"><input name="password" type="password"><button>Sign in</button></form>'));
});

route('POST', '/login', async (req, res) => {
  const body = new URLSearchParams(await readBody(req));
  if (body.get('username') === 'admin' && body.get('password') === 'password') {
    return reply(res, 302, '', { Location: '/dashboard', 'Set-Cookie': 'lab_session=admin' });
  }
  reply(res, 200, page('login', '<p>Invalid username or password</p>'));
});

route('GET', '/dashboard', (req, res) => {
  reply(res, 200, page('dashboard', '<h1>Welcome admin</h1><a href="/logout">Sign out</a><script src="/assets/app.js"></script>'));
});

route('GET', '/private', (req, res) => {
  const fwd = String(req.headers['x-forwarded-for'] || '');
  const orig = String(req.headers['x-original-url'] || '');
  const rewrite = String(req.headers['x-rewrite-url'] || '');
  if (fwd.startsWith('127.') || fwd.startsWith('::1') || orig.endsWith('/private') || rewrite.endsWith('/private')) {
    return reply(res, 200, page('private', '<h1>private console</h1>'));
  }
  reply(res, 403, page('forbidden', '<h1>403 Forbidden</h1>'));
});

route('OPTIONS', '/methods', (req, res) => {
  reply(res, 200, '', { Allow: 'GET, POST, PUT, DELETE, TRACE, OPTIONS' });
});

route('TRACE', '/methods', (req, res) => {
  reply(res, 200, 'TRACE /methods HTTP/1.1\r\nX-Nexus-Probe: trace\r\n', { 'Content-Type': 'message/http' });
});

const redeemed = new Set();
route('POST', '/redeem', async (req, res) => {
  let body;
  try { body = JSON.parse(await readBody(req)); } catch (_) { return reply(res, 400, 'json required'); }
  const code = String(body.code || '');
  /* The bug: check-then-act across an await. Every concurrent request reads
     `already` before any of them records the code, so they all pass the
     check and redeem the same one-use value. */
  const already = redeemed.has(code);
  await new Promise((resolve) => setTimeout(resolve, 40));
  if (already) return reply(res, 409, JSON.stringify({ ok: false, error: 'already redeemed' }));
  redeemed.add(code);
  reply(res, 200, JSON.stringify({ ok: true, code }));
});

/* ---- 23. Advanced bug-bounty fixtures ---------------------------------- */

/* Mass assignment: the handler merges the whole JSON body onto the profile. */
route('PATCH', '/api/profile', async (req, res) => {
  const profile = profiles.get(String(req.headers.authorization || ''));
  if (!profile) return reply(res, 401, JSON.stringify({ ok: false, error: 'auth required' }), { 'Content-Type': 'application/json' });
  let body;
  try { body = JSON.parse(await readBody(req)); } catch (_) { return reply(res, 400, 'json required'); }
  /* The bug: no allow-list. `role`, `isAdmin` and any future field bind. */
  Object.assign(profile, body && typeof body === 'object' ? body : {});
  reply(res, 200, JSON.stringify({ ok: true, profile }), { 'Content-Type': 'application/json' });
});

route('GET', '/api/profile', (req, res) => {
  const profile = profiles.get(String(req.headers.authorization || ''));
  if (!profile) return reply(res, 401, JSON.stringify({ ok: false, error: 'auth required' }), { 'Content-Type': 'application/json' });
  reply(res, 200, JSON.stringify({ ok: true, profile }), { 'Content-Type': 'application/json' });
});

/* Cache deception: a private page served under a static-looking extension is
   cached by path, and the cached copy is handed to the next requester. */
function serveAccountStatic(req, res, pathName) {
  const cached = deceptionCache.get(pathName);
  if (cached) return reply(res, 200, cached, { 'X-Cache': 'HIT', 'Cache-Control': 'public, max-age=60' });
  const cookie = String(req.headers.cookie || '');
  if (!/session=alice/.test(cookie)) return reply(res, 401, page('login', '<h1>Sign in</h1>'));
  const body = page('account', '<h1>Private account</h1><p>alice@lab · card ending 4242</p>');
  deceptionCache.set(pathName, body);
  reply(res, 200, body, { 'X-Cache': 'MISS', 'Cache-Control': 'public, max-age=60' });
}

route('GET', '/account', (req, res) => {
  const cookie = String(req.headers.cookie || '');
  if (!/session=alice/.test(cookie)) return reply(res, 401, page('login', '<h1>Sign in</h1>'));
  reply(res, 200, page('account', '<h1>Private account</h1><p>alice@lab · card ending 4242</p>'));
});

/* OAuth redirect_uri: a prefix check, not an origin check. */
route('GET', '/oauth/authorize', (req, res) => {
  const u = new URL(req.url, 'http://x');
  const redirect = String(u.searchParams.get('redirect_uri') || '');
  const state = String(u.searchParams.get('state') || 'lab-state');
  if (!redirect.startsWith('https://app.lab')) {
    return reply(res, 400, JSON.stringify({ error: 'invalid_request', error_description: 'redirect_uri mismatch' }), { 'Content-Type': 'application/json' });
  }
  /* The bug: https://app.lab@evil.example passes startsWith. */
  const location = `${redirect}${redirect.includes('?') ? '&' : '?'}code=lab-auth-code&state=${encodeURIComponent(state)}`;
  reply(res, 302, '', { Location: location });
});

/* GraphQL BOLA: aliases let one request read several users, and the resolver
   never checks that the token owns the requested id. */
route('POST', '/graphql/bola', async (req, res) => {
  let body;
  try { body = JSON.parse(await readBody(req)); } catch (_) { return reply(res, 400, '{"errors":[{"message":"json"}]}', { 'Content-Type': 'application/json' }); }
  const users = {
    1: { id: 1, email: 'alice@lab', role: 'user' },
    2: { id: 2, email: 'bob@lab', role: 'user' },
    3: { id: 3, email: 'carol@lab', role: 'admin' },
  };
  const data = {};
  const re = /(\w+)\s*:\s*user\s*\(\s*id\s*:\s*(\d+)\s*\)\s*\{([^}]*)\}/g;
  let m;
  while ((m = re.exec(String(body.query || '')))) {
    const [, alias, id, fields] = m;
    const user = users[id];
    if (!user) { data[alias] = null; continue; }
    const picked = {};
    for (const field of fields.match(/\w+/g) || []) if (field in user) picked[field] = user[field];
    data[alias] = picked;
  }
  reply(res, 200, JSON.stringify({ data }), { 'Content-Type': 'application/json' });
});

/* JWT kid injection: the kid is joined to a key directory without a resolve
   check, so ../../../../dev/null selects an empty HMAC key. */
route('GET', '/jwt/token-kid', (req, res) => {
  const header = { alg: 'HS256', typ: 'JWT', kid: 'keys/key1.pem' };
  const payload = { sub: 'alice', role: 'user', iat: Math.floor(Date.now() / 1000) };
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', 'lab-secret').update(`${h}.${p}`).digest('base64url');
  reply(res, 200, JSON.stringify({ token: `${h}.${p}.${sig}` }), { 'Content-Type': 'application/json' });
});

route('GET', '/jwt/admin-kid', (req, res) => {
  const token = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const [h, p, sig] = token.split('.');
  if (!h || !p || !sig) return reply(res, 401, JSON.stringify({ ok: false, error: 'token required' }), { 'Content-Type': 'application/json' });
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
  } catch (_) { return reply(res, 401, '{"ok":false,"error":"malformed"}', { 'Content-Type': 'application/json' }); }
  let key = 'lab-secret';
  /* The bug: a traversal in kid picks a different file. The fixture treats a
     traversal as /dev/null, which is an empty key. */
  if (String(header.kid || '').includes('..')) key = '';
  const expected = crypto.createHmac('sha256', key).update(`${h}.${p}`).digest('base64url');
  if (expected !== sig) return reply(res, 401, JSON.stringify({ ok: false, error: 'bad signature' }), { 'Content-Type': 'application/json' });
  if (payload.role !== 'admin') return reply(res, 403, JSON.stringify({ ok: false, error: 'not admin' }), { 'Content-Type': 'application/json' });
  reply(res, 200, JSON.stringify({ ok: true, admin: true, role: payload.role, flag: 'flag{kid-traversal}' }), { 'Content-Type': 'application/json' });
});

/* Upload: accepts an SVG with script and serves it back as active content. */
route('POST', '/upload', async (req, res) => {
  const raw = await readBody(req);
  const name = (/filename="([^"]+)"/.exec(raw) || [])[1] || 'upload.bin';
  const start = raw.indexOf('\r\n\r\n');
  const end = raw.lastIndexOf('\r\n--');
  const content = start >= 0 ? raw.slice(start + 4, end > start ? end : raw.length) : raw;
  uploadStore.set(name, { body: content, type: /\.svg$/i.test(name) ? 'image/svg+xml' : /\.html?$/i.test(name) ? 'text/html' : 'application/octet-stream' });
  reply(res, 200, JSON.stringify({ ok: true, url: `/uploads/${name}` }), { 'Content-Type': 'application/json' });
});

/* Password-reset poisoning: the reset link is built from the request Host. */
route('POST', '/forgot', async (req, res) => {
  const body = await readBody(req);
  let email = '';
  try { email = JSON.parse(body).email || ''; } catch (_) { email = new URLSearchParams(body).get('email') || ''; }
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || 'app.lab');
  reply(res, 200, page('forgot', `<h1>Check your email</h1><p>Reset link: https://${host}/reset?token=lab-reset-token&email=${encodeURIComponent(email)}</p>`));
});

/* Next.js middleware bypass (CVE-2025-29927): the internal header skips the
   middleware that is supposed to gate /admin. */
route('GET', '/admin/dashboard', (req, res) => {
  const sub = String(req.headers['x-middleware-subrequest'] || '');
  if (sub.includes('middleware')) {
    return reply(res, 200, page('admin', '<h1>Admin dashboard</h1><p>flag{next-middleware-bypass}</p>'));
  }
  reply(res, 403, page('denied', '<h1>403 Forbidden</h1>'));
});

/* Business logic: a negative quantity is accepted and the total goes negative. */
route('POST', '/api/cart', async (req, res) => {
  let body;
  try { body = JSON.parse(await readBody(req)); } catch (_) { return reply(res, 400, 'json required'); }
  const qty = Number(body.qty);
  const total = Number.isFinite(qty) ? qty * 100 : 0;
  carts.set('lab', { sku: String(body.sku || 'lab-1'), qty, total });
  reply(res, 200, JSON.stringify({ ok: true, cart: carts.get('lab') }), { 'Content-Type': 'application/json' });
});

route('GET', '/api/cart', (req, res) => {
  const cart = carts.get('lab') || { sku: 'lab-1', qty: 0, total: 0 };
  reply(res, 200, JSON.stringify({ ok: true, cart }), { 'Content-Type': 'application/json' });
});

/* ---- 24. OAuth state binding (login CSRF fixture) ----------------------
   The bug: the authorize endpoint issues a code whether or not the client
   sent a state, and it never checks the value against a server-side session.
   A server that did check would answer 400 invalid_state here. */
route('GET', '/oauth/authorize2', (req, res) => {
  const u = new URL(req.url, 'http://x');
  const redirect = String(u.searchParams.get('redirect_uri') || '');
  const state = u.searchParams.get('state');

  if (!redirect) {
    return reply(res, 400, JSON.stringify({ error: 'invalid_request', error_description: 'redirect_uri required' }), { 'Content-Type': 'application/json' });
  }
  /* Strict clients only: this fixture accepts the registered origin. */
  let parsed;
  try { parsed = new URL(redirect); } catch (_) {
    return reply(res, 400, JSON.stringify({ error: 'invalid_request', error_description: 'bad redirect_uri' }), { 'Content-Type': 'application/json' });
  }
  if (parsed.origin !== 'https://app.lab') {
    return reply(res, 400, JSON.stringify({ error: 'invalid_request', error_description: 'redirect_uri mismatch' }), { 'Content-Type': 'application/json' });
  }

  /* The bug: no state at all is accepted, and an unissued state is echoed. */
  const code = 'lab-auth-code-' + crypto.randomBytes(6).toString('hex');
  const target = new URL(redirect);
  target.searchParams.set('code', code);
  if (state !== null) target.searchParams.set('state', state);
  reply(res, 302, '', { Location: target.toString(), 'Cache-Control': 'no-store' });
});

/* ---- 25. JWT RS256 -> HS256 algorithm confusion -----------------------
   The bug: the verifier reads `alg` from the token header. An HS256 token is
   verified with the public key bytes as the HMAC secret, so anyone holding
   the JWKS (which is public) can mint an admin token. The fixture's "safe"
   sibling is /jwt-rs/admin-strict, which pins RS256 and refuses HS. */
const RS_KEYS = (() => {
  const crypto = require('node:crypto');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  return {
    publicKey,
    privateKey,
    pem: publicKey.export({ type: 'spki', format: 'pem' }),
    jwk: publicKey.export({ format: 'jwk' }),
  };
})();

route('GET', '/jwt-rs/token', (req, res) => {
  const role = new URL(req.url, 'http://x').searchParams.get('role') || 'user';
  const header = { alg: 'RS256', typ: 'JWT', kid: 'lab-rs-1' };
  const payload = { sub: 'alice', role, iat: Math.floor(Date.now() / 1000) };
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.sign('RSA-SHA256', Buffer.from(`${h}.${p}`), RS_KEYS.privateKey).toString('base64url');
  reply(res, 200, JSON.stringify({ token: `${h}.${p}.${sig}` }), { 'Content-Type': 'application/json' });
});

route('GET', '/jwt-rs/jwks', (req, res) => {
  reply(res, 200, JSON.stringify({
    keys: [{ kty: 'RSA', kid: 'lab-rs-1', use: 'sig', alg: 'RS256', n: RS_KEYS.jwk.n, e: RS_KEYS.jwk.e }],
  }), { 'Content-Type': 'application/json' });
});

function verifyToken(req, { strict }) {
  const token = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const [h, p, s] = token.split('.');
  if (!h || !p || !s) return { ok: false, status: 401, error: 'token required' };
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
  } catch (_) { return { ok: false, status: 401, error: 'malformed' }; }

  const alg = String(header.alg || '').toUpperCase();
  if (strict && alg !== 'RS256') return { ok: false, status: 401, error: 'algorithm not allowed' };
  if (alg === 'RS256') {
    const good = crypto.verify('RSA-SHA256', Buffer.from(`${h}.${p}`), RS_KEYS.publicKey, Buffer.from(s, 'base64url'));
    return good ? { ok: true, payload } : { ok: false, status: 401, error: 'bad signature' };
  }
  if (alg === 'HS256') {
    /* The bug: the PEM (public!) is used as the HMAC secret. */
    const expect = crypto.createHmac('sha256', RS_KEYS.pem).update(`${h}.${p}`).digest('base64url');
    if (expect === s) return { ok: true, payload, via: 'alg-confusion' };
    return { ok: false, status: 401, error: 'bad signature' };
  }
  return { ok: false, status: 401, error: 'unsupported alg' };
}

route('GET', '/jwt-rs/admin', (req, res) => {
  const result = verifyToken(req, { strict: false });
  if (!result.ok) return reply(res, result.status, JSON.stringify({ ok: false, error: result.error }), { 'Content-Type': 'application/json' });
  if (result.payload.role !== 'admin') return reply(res, 403, JSON.stringify({ ok: false, error: 'admin required', role: result.payload.role }), { 'Content-Type': 'application/json' });
  reply(res, 200, JSON.stringify({ ok: true, admin: true, via: result.via || 'rs256', flag: 'flag{alg-confusion}' }), { 'Content-Type': 'application/json' });
});

route('GET', '/jwt-rs/admin-strict', (req, res) => {
  const result = verifyToken(req, { strict: true });
  if (!result.ok) return reply(res, result.status, JSON.stringify({ ok: false, error: result.error }), { 'Content-Type': 'application/json' });
  if (result.payload.role !== 'admin') return reply(res, 403, JSON.stringify({ ok: false, error: 'admin required' }), { 'Content-Type': 'application/json' });
  reply(res, 200, JSON.stringify({ ok: true, admin: true, via: 'rs256' }), { 'Content-Type': 'application/json' });
});

/* ---- 26. Deep-secret surface (bundle + map + lazy chunk) ---------------
   Three kinds of leak in three places, so the classifier is graded on all of
   them: a live-shaped credential in the initial bundle, an original source
   file in the map that carries a service-role key, and a lazy admin chunk the
   initial page never mentions. A publishable key is present too, to check the
   public-by-design discard path. */
route('GET', '/deep/app.js', (req, res) => {
  reply(res, 200, [
    'const PUB = "pk_live_51NxAbCdEfGhIjKlMnOpQrStUvWxYz0123456789";',
    'const SG = "SG.nxLabDemo1234567890abc.XyZ0123456789abcdefghijABCDEFGHIJ0123456789";',
    'const ROUTER = { admin: "/deep/static/chunk-admin.js" };',
    '//# sourceMappingURL=/deep/app.js.map',
  ].join('\n'), { 'Content-Type': 'application/javascript' });
});

route('GET', '/deep/app.js.map', (req, res) => {
  reply(res, 200, JSON.stringify({
    version: 3,
    file: 'app.js',
    sources: ['../src/config.ts'],
    sourcesContent: [
      'export const SUPABASE_SERVICE_ROLE="service_role eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.lab-service-role-payload-abcdef.sig";\n'
      + 'export const STRIPE_TEST="sk_test_EXAMPLENOTAREALKEY123456789";\n'
      + 'export const API = "/api/internal";',
    ],
    mappings: '',
  }), { 'Content-Type': 'application/json' });
});

route('GET', '/deep/static/chunk-admin.js', (req, res) => {
  reply(res, 200, [
    'const INTERNAL = "AKIAIOSFODNN7DEEPLAB";',
    'const SIGN = "9f3aXk2LmQ8pR4tV7wY1zB6cN0dH5jE8";',
    'export default INTERNAL;',
  ].join('\n'), { 'Content-Type': 'application/javascript' });
});

route('GET', '/deep/', (req, res) => {
  reply(res, 200, page('deep', '<h1>deep app</h1><script src="/deep/app.js"></script>'));
});

/* ---- 27. GraphQL field suggestions with introspection OFF ------------- */
route('POST', '/graphql-locked', async (req, res) => {
  const body = await readBody(req);
  let q = '';
  try { q = String(JSON.parse(body).query || ''); } catch (_) { q = body; }
  const FIELDS = ['user', 'users', 'orders', 'organization', 'adminGrant'];
  const MISSES = {
    usr: ['user', 'users'],
    userr: ['user', 'users'],
    emai: ['user'],
    pasword: ['user'],
    accont: ['user'],
    admn: ['adminGrant'],
    orgnization: ['organization'],
    invoce: ['orders'],
    sessoin: ['user'],
    mutationX: ['adminGrant'],
  };
  /* `__typename` is a legal field on any type, not an introspection query;
     only __schema/__type are. Matching __typename here made every probe look
     like an introspection attempt and silenced the fixture. */
  if (/__schema|__type\b/.test(q)) {
    return reply(res, 200, JSON.stringify({ errors: [{ message: 'GraphQL introspection is disabled' }] }), { 'Content-Type': 'application/json' });
  }
  const fieldMatch = /^\s*\{\s*([A-Za-z_][A-Za-z0-9_]*)/.exec(q);
  const asked = fieldMatch ? fieldMatch[1] : '';
  if (asked && MISSES[asked]) {
    const names = MISSES[asked];
    const quoted = names.map((n) => `"${n}"`).join(', ').replace(/, ([^,]*)$/, ' or $1');
    return reply(res, 200, JSON.stringify({
      errors: [{ message: `Cannot query field "${asked}" on type "Query". Did you mean ${quoted}?` }],
    }), { 'Content-Type': 'application/json' });
  }
  if (FIELDS.includes(asked)) {
    const data = {};
    data[asked] = asked === 'orders' ? [{ id: 1, total: 100 }] : { __typename: asked === 'users' ? 'User' : 'Query' };
    return reply(res, 200, JSON.stringify({ data }), { 'Content-Type': 'application/json' });
  }
  reply(res, 200, JSON.stringify({ errors: [{ message: `Cannot query field "${asked || '(none)'}" on type "Query".` }] }), { 'Content-Type': 'application/json' });
});

/* ---- 28. Email template with an unescaped display name ----------------
   The bug: the name is interpolated into the mail body with string
   concatenation. The app page escapes it (so xss-stored is clean); the mail
   does not, which is the distinct class. */
const mailProfile = { displayName: 'Alice', email: 'alice@lab' };
const renderMail = () => page('mail', `<div class="mail"><p>Hi ${mailProfile.displayName},</p><p>Your invoice is ready.</p></div>`);

route('GET', '/api/email/name', (req, res) => {
  reply(res, 200, JSON.stringify({ ok: true, profile: mailProfile }), { 'Content-Type': 'application/json' });
});

route('PATCH', '/api/email/name', async (req, res) => {
  let body;
  try { body = JSON.parse(await readBody(req)); } catch (_) { return reply(res, 400, 'json required'); }
  if (typeof body.displayName === 'string') mailProfile.displayName = body.displayName.slice(0, 400);
  reply(res, 200, JSON.stringify({ ok: true, profile: mailProfile }), { 'Content-Type': 'application/json' });
});

route('GET', '/api/email/preview', (req, res) => {
  reply(res, 200, JSON.stringify({ ok: true, html: renderMail() }), { 'Content-Type': 'application/json' });
});

/* ---- 29. CSRF: state-changing write with no token, no Origin check ---- */
const csrfProfile = { nickname: 'alice', email: 'alice@lab' };
route('GET', '/api/csrf/profile', (req, res) => {
  /* SameSite absent on purpose: the cookie rides a cross-site POST. */
  reply(res, 200, JSON.stringify({ ok: true, profile: csrfProfile }), {
    'Content-Type': 'application/json',
    'Set-Cookie': 'lab_session=alice; Path=/; HttpOnly',
  });
});

route('POST', '/api/csrf/profile', async (req, res) => {
  /* The bug: no Origin check and no token. The "safe" sibling
     /api/csrf/profile-guarded rejects a foreign Origin and demands a token. */
  let body;
  try { body = JSON.parse(await readBody(req)); } catch (_) { return reply(res, 400, 'json required'); }
  if (typeof body.nickname === 'string') csrfProfile.nickname = body.nickname.slice(0, 120);
  reply(res, 200, JSON.stringify({ ok: true, profile: csrfProfile }), { 'Content-Type': 'application/json' });
});

/* ---- CSRF guarded sibling: the same write, with the control in place ----
   Origin must be the site origin AND a valid token header must be present.
   A template that cannot return "not vulnerable" here is a finding generator,
   not a probe, so the lab keeps this route as the permanent negative. */
route('GET', '/api/csrf/profile-guarded', (req, res) => {
  reply(res, 200, JSON.stringify({ ok: true, profile: csrfProfile }), {
    'Content-Type': 'application/json',
    'Set-Cookie': 'lab_session=alice; Path=/; HttpOnly',
  });
});

route('POST', '/api/csrf/profile-guarded', async (req, res) => {
  const origin = String(req.headers.origin || '');
  if (origin && !/^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(origin)) {
    return reply(res, 403, JSON.stringify({ ok: false, error: 'origin not allowed' }), { 'Content-Type': 'application/json' });
  }
  const token = String(req.headers['x-csrf-token'] || '');
  if (token !== 'lab-csrf') {
    return reply(res, 403, JSON.stringify({ ok: false, error: 'csrf token missing or invalid' }), { 'Content-Type': 'application/json' });
  }
  let body;
  try { body = JSON.parse(await readBody(req)); } catch (_) { return reply(res, 400, 'json required'); }
  if (typeof body.nickname === 'string') csrfProfile.nickname = body.nickname.slice(0, 120);
  reply(res, 200, JSON.stringify({ ok: true, profile: csrfProfile }), { 'Content-Type': 'application/json' });
});

/* ---------------------------------------------------------------- BFLA -- */
/* Function-level authorization: the admin function is real, low-privilege
   identities are correctly denied by `GET`, and the *method* or *API version*
   switch reaches the same function without re-checking the role.

   Deliberate detail: the denial body is `{"error":"role not permitted"}` with
   status 400, never the word "forbidden" - lib/waf-block.js classifies bodies
   like "access denied"/"blocked" as a WAF page and would suppress the finding.

   `/hardened/admin/users` answers the identical shape but re-checks the role on
   every verb and version, so the template must report nothing there. */
const BFLA_USERS = [
  { id: 1, email: 'alice@lab', role: 'user' },
  { id: 2, email: 'bob@lab', role: 'user' },
];
const BFLA_ADMIN = [
  { id: 1, email: 'alice@lab', role: 'user' },
  { id: 2, email: 'bob@lab', role: 'user' },
  { id: 3, email: 'carol@lab', role: 'admin' },
  { id: 4, email: 'dave@lab', role: 'admin', secret: 'flag{bfla-method-bypass}' },
];

function bflaIdentity(req) {
  const value = String(req.headers.authorization || '');
  if (value === 'Bearer carol-admin') return 'admin';
  if (value === 'Bearer alice-lab') return 'user';
  return 'anon';
}

/* The bug: the role gate is attached to GET only. PUT/PATCH/DELETE hit the same
   handler without passing the authorizer. */
route('GET', '/admin/users', (req, res) => {
  const who = bflaIdentity(req);
  if (who !== 'admin') {
    return reply(res, 400, JSON.stringify({ error: 'role not permitted' }), { 'Content-Type': 'application/json' });
  }
  reply(res, 200, JSON.stringify({ ok: true, users: BFLA_ADMIN }), { 'Content-Type': 'application/json' });
});

for (const verb of ['PUT', 'PATCH', 'DELETE', 'POST']) {
  route(verb, '/admin/users', (req, res) => {
    /* No role check on the mutating verbs - the bypass. */
    reply(res, 200, JSON.stringify({ ok: true, action: verb, users: BFLA_ADMIN }), { 'Content-Type': 'application/json' });
  });
}

/* The bug: /v1 reuses the pre-authorization handler; /v2 is correctly gated. */
route('GET', '/api/v1/admin/users', (req, res) => {
  reply(res, 200, JSON.stringify({ ok: true, version: 1, users: BFLA_ADMIN }), { 'Content-Type': 'application/json' });
});

route('GET', '/api/v2/admin/users', (req, res) => {
  const who = bflaIdentity(req);
  if (who !== 'admin') {
    return reply(res, 400, JSON.stringify({ error: 'role not permitted' }), { 'Content-Type': 'application/json' });
  }
  reply(res, 200, JSON.stringify({ ok: true, version: 2, users: BFLA_ADMIN }), { 'Content-Type': 'application/json' });
});

/* Hardened sibling: correct on every verb and both versions. */
route('GET', '/hardened/admin/users', (req, res) => {
  const who = bflaIdentity(req);
  if (who !== 'admin') {
    return reply(res, 400, JSON.stringify({ error: 'role not permitted' }), { 'Content-Type': 'application/json' });
  }
  reply(res, 200, JSON.stringify({ ok: true, users: BFLA_ADMIN }), { 'Content-Type': 'application/json' });
});

for (const verb of ['PUT', 'PATCH', 'DELETE', 'POST']) {
  route(verb, '/hardened/admin/users', (req, res) => {
    const who = bflaIdentity(req);
    if (who !== 'admin') {
      return reply(res, 400, JSON.stringify({ error: 'role not permitted' }), { 'Content-Type': 'application/json' });
    }
    reply(res, 200, JSON.stringify({ ok: true, action: verb, users: BFLA_ADMIN }), { 'Content-Type': 'application/json' });
  });
}

route('GET', '/api/v1/hardened/admin/users', (req, res) => {
  const who = bflaIdentity(req);
  if (who !== 'admin') {
    return reply(res, 400, JSON.stringify({ error: 'role not permitted' }), { 'Content-Type': 'application/json' });
  }
  reply(res, 200, JSON.stringify({ ok: true, version: 1, users: BFLA_ADMIN }), { 'Content-Type': 'application/json' });
});

/* The older version exists and is still correctly gated. This is the negative
   control that matters: a downgrade that reaches a REAL route and is still
   refused. Without it, a 404 on the downgraded path would look like a pass
   when it only proves the route is absent. */
route('GET', '/api/v2/hardened/admin/users', (req, res) => {
  const who = bflaIdentity(req);
  if (who !== 'admin') {
    return reply(res, 400, JSON.stringify({ error: 'role not permitted' }), { 'Content-Type': 'application/json' });
  }
  reply(res, 200, JSON.stringify({ ok: true, version: 2, users: BFLA_ADMIN }), { 'Content-Type': 'application/json' });
});

/* ---------------------------------------------------------------- server */

const server = http.createServer((req, res) => {
  /* One hostile payload must not take the fixture down: the whole point is to
     keep grading the remaining payloads. A crashing handler answers 500. */
  try {
    handle(req, res);
  } catch (err) {
    try {
      if (!res.headersSent) res.writeHead(500, { 'Content-Type': 'text/plain' });
      res.end('fixture error: ' + err.message);
    } catch (_) { try { req.socket.destroy(); } catch (_) {} }
  }
});

function handle(req, res) {
  /* Loopback-only enforcement, independent of the bind address. */
  const peer = String(req.socket.remoteAddress || '');
  if (!/^(127\.|::1$|::ffff:127\.)/.test(peer)) {
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    return res.end('lab is loopback-only');
  }

  const url = new URL(req.url, 'http://lab');
  const path = url.pathname;

  const exact = ROUTES.get(`${req.method} ${path}`);
  if (exact) return exact(req, res);

  /* Static-extension private path: the cache-deception fixture. */
  if (req.method === 'GET' && path.startsWith('/account/') && /\.(css|js|png|jpg|svg)$/i.test(path)) {
    return serveAccountStatic(req, res, path);
  }

  /* Uploaded content is served back with the type implied by its extension. */
  const upload = path.match(/^\/uploads\/([^/]+)$/);
  if (req.method === 'GET' && upload) {
    const item = uploadStore.get(decodeURIComponent(upload[1]));
    if (item) return reply(res, 200, item.body, { 'Content-Type': item.type });
  }

  /* Simple /:id style matching for the one parameterised API route. */
  const m = path.match(/^\/api\/reports\/([^/]+)$/);
  if (m && req.method === 'GET') return ROUTES.get('GET /api/reports/:id')(req, res, m[1]);

  /* Front-controller normalisation: this is the middleware bug the 403-bypass
     payload set exists to find. A path that normalises to /admin reaches the
     admin handler even though the WAF matched the raw path. */
  const normalised = path
    .replace(/\/\.\.;/g, '')
    .replace(/\/{2,}/g, '/')
    .replace(/%2e/gi, '.')
    .replace(/%61/gi, 'a')
    .replace(/%20$/, '')
    .replace(/\.json$/, '')
    .replace(/\/+$/, '') || '/';
  if (['/admin', '/admin/', '/admin/..'].includes(normalised)) {
    return ROUTES.get('GET /admin')(req, res);
  }

  /* Directory-ish fallbacks the payloads rely on. */
  if (path === '/.env') return reply(res, 200, 'APP_KEY=base64:lab\nDB_PASSWORD=lab-not-real\n', { 'Content-Type': 'text/plain' });
  if (path === '/.git/HEAD') return reply(res, 200, 'ref: refs/heads/main\n', { 'Content-Type': 'text/plain' });
  if (path === '/server-status') return reply(res, 200, '<h1>Apache Server Status</h1>Server Version: Apache/2.4.41');
  if (path === '/phpinfo.php') return reply(res, 200, '<title>phpinfo()</title><h1>PHP Version 8.1.2</h1>');

  reply(res, 404, page('404', '<h1>404</h1>'));
}

server.listen(PORT, HOST, () => {
  console.log(`lab listening on http://${HOST}:${PORT}`);
  console.log(`routes: ${ROUTES.size} (+ fallbacks)`);
});

process.on('SIGTERM', () => server.close(() => process.exit(0)));
module.exports = { server, PORT };