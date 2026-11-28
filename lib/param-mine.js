'use strict';

/**
 * NEXUS-BOUNTY :: hidden parameter discovery
 * ---------------------------------------------------------------------------
 * `lib/inject.js` already seeds one family-shaped parameter per endpoint
 * (`?url=` for ssrf, `?q=` for xss, ...). That is how it tests a family on a
 * parameterless page - it does not discover anything. The parameter name comes
 * from a table, so a route that only reacts to `?redirect_uri=` or `?next=` or
 * `?order_id=` is never found unless the table happened to guess it, and an
 * endpoint with no parameters at all stays invisible to every family.
 *
 * This is the other direction: given an endpoint, find which parameter names
 * *the application actually reacts to*, then hand those to the probe stages.
 * It is the difference between "does this app use `q`" and "what does this app
 * key on".
 *
 * The measurement is a differential, which is why this is a detector and not a
 * fuzzer:
 *
 *   1. Fetch the endpoint with no extra parameter -> baseline.
 *   2. Fetch it with `?<candidate>=<canary>` for each candidate.
 *   3. A candidate counts only when the response CHANGES relative to baseline,
 *      and the change is not explained by a generic catch-all.
 *
 * A parameter that appears in the response is not necessarily processed - the
 * app may reflect every query key into a debug block. So the check is split:
 * reflected candidates are noted, and only candidates that changed the response
 * *shape* (status, length, or a structural marker) are promoted to discovered
 * parameters worth probing.
 *
 * Budget is the reason for the ranking: a real target gets 100 candidates at
 * most, sorted by how often the name appears in breach-derived wordlists for
 * this kind of endpoint, because 3000 requests per endpoint is a DoS.
 */

/**
 * Candidate names, ordered by how often they are the parameter that matters.
 *
 * Grouped so a caller can narrow the pass: `id`-shaped names for BOLA, `url`-
 * shaped for SSRF, `search`-shaped for injection. The default order interleaves
 * the groups so a small budget samples every class rather than exhausting one.
 */
const fs = require('node:fs');
const path = require('node:path');

const PARAM_GROUPS = {
  redirect: ['url', 'redirect', 'redirect_uri', 'redirect_url', 'next', 'return', 'returnUrl', 'return_to', 'continue', 'dest', 'destination', 'target', 'r', 'u', 'to', 'link', 'out', 'callback', 'callbackUrl', 'goto', 'forward'],
  id: ['id', 'user', 'user_id', 'uid', 'account', 'account_id', 'owner', 'owner_id', 'order', 'order_id', 'invoice', 'invoice_id', 'doc', 'document', 'file', 'file_id', 'item', 'item_id', 'key', 'token', 'uuid', 'guid', 'ref', 'reference', 'num', 'no'],
  search: ['q', 'query', 'search', 's', 'term', 'keyword', 'keywords', 'filter', 'name', 'title', 'text', 'input', 'value', 'data', 'body', 'content', 'message', 'comment'],
  file: ['file', 'path', 'filepath', 'filename', 'page', 'template', 'view', 'include', 'dir', 'folder', 'load', 'read', 'download', 'src', 'source'],
  misc: ['page', 'limit', 'offset', 'sort', 'order', 'dir', 'format', 'type', 'mode', 'action', 'method', 'lang', 'locale', 'currency', 'debug', 'test', 'admin', 'role', 'scope', 'state', 'code', 'error', 'msg', 'status', 'cmd', 'exec', 'ping', 'host', 'port', 'domain', 'site', 'api', 'version', 'v'],
};

/** Default cap. Every candidate is one request; 100 is the most a scan should spend here. */
const DEFAULT_MAX = 60;

/**
 * Interleaved candidate list, so a small budget covers every group.
 * @param {object} opts { max, groups }
 */
function candidates(opts = {}) {
  const max = Math.max(1, Math.min(400, Number(opts.max) || DEFAULT_MAX));
  /* An unknown group name must not empty the list: a caller that passes a typo
     would silently test nothing and report a clean endpoint. Fall back to every
     group when nothing valid was named. */
  const requested = Array.isArray(opts.groups) ? opts.groups.filter((g) => PARAM_GROUPS[g]) : [];
  const wanted = requested.length ? requested : Object.keys(PARAM_GROUPS);
  const lists = wanted.map((g) => PARAM_GROUPS[g].slice());
  /* Optional curated SecLists slice (config/.cache/seclists-params.json), appended
     as a tail group so built-in high-signal params always lead within the cap. */
  if (opts.includeSynced !== false) {
    try {
      const syncedFile = process.env.NEXUS_SECLISTS_PARAMS
        ? path.resolve(process.env.NEXUS_SECLISTS_PARAMS)
        : path.join(__dirname, '..', 'config', '.cache', 'seclists-params.json');
      if (fs.existsSync(syncedFile)) {
        const doc = JSON.parse(fs.readFileSync(syncedFile, 'utf8'));
        if (doc && Array.isArray(doc.params) && doc.params.length) {
          lists.push(doc.params.slice(0, 150));
        }
      }
    } catch (_) { /* ignore unreadable cache */ }
  }
  const out = [];
  const seen = new Set();
  let round = 0;
  /* Round-robin across groups: `url`, `id`, `q`, `page` before a second
     redirect name, so a 12-request pass is not all redirect candidates. */
  while (out.length < max && lists.some((l) => l.length)) {
    for (const list of lists) {
      if (out.length >= max) break;
      const name = list.shift();
      if (!name || seen.has(name)) continue;
      seen.add(name);
      out.push(name);
    }
    round += 1;
    if (round > 40) break;
  }
  return out;
}

/** A unique canary per candidate, so a reflection can be attributed to one name. */
function canary(name, salt = '') {
  return `nx${String(name).replace(/[^a-z0-9]/gi, '').slice(0, 8)}${salt}`.toLowerCase();
}

/**
 * Add a query parameter to a URL without disturbing existing ones.
 * Returns a new string, or null when the URL is unusable.
 */
function withParam(url, name, value) {
  try {
    const u = new URL(url);
    u.searchParams.set(name, value);
    return u.toString();
  } catch (_) {
    return null;
  }
}

/**
 * Classify one candidate's response against the baseline.
 *
 * Three outcomes, and the distinction is the point:
 *   ignored    same status and same body shape -> the app does not read it
 *   reflected  the canary came back -> the app echoes query keys; a lead, not
 *              a finding, because an echo is not processing
 *   processed  the response changed in a way an echo cannot explain: status
 *              differs, the body gained/lost a lot, or a structural marker moved
 */
function classify(baseline, res, canaryValue) {
  if (!res || res.error) return { kind: 'error', why: String(res && res.error || 'no response') };
  if (!baseline || baseline.error) return { kind: 'unknown', why: 'no baseline to compare against' };

  const body = String(res.body || '');
  const baseBody = String(baseline.body || '');
  const reflected = Boolean(canaryValue) && body.includes(canaryValue);

  /* Headers, not just the body. A redirect-shaped parameter (`next`,
     `redirect_uri`, `return`) answers 302 with an EMPTY body, so a status+body
     comparison sees the baseline and the probe as identical and the whole
     `redirect` group is undetectable - measured on the lab: /redirect?next=X
     returns 302/0 bytes whether X is sent or not, only Location moves. */
  const headerDelta = (() => {
    const baseLoc = String((baseline.location) ?? (baseline.headers && baseline.headers.location) ?? '');
    const probeLoc = String((res.location) ?? (res.headers && res.headers.location) ?? '');
    if (!baseLoc && !probeLoc) return null;
    /* The canary landing in Location proves the app wrote our value into it. */
    if (canaryValue && probeLoc.includes(canaryValue) && !baseLoc.includes(canaryValue)) {
      return { why: `Location ${baseLoc || '-'} → ${probeLoc}`, reflected: true };
    }
    if (baseLoc !== probeLoc) return { why: `Location ${baseLoc || '-'} → ${probeLoc}`, reflected: false };
    return null;
  })();
  if (headerDelta) {
    return { kind: 'processed', why: headerDelta.why, reflected: reflected || headerDelta.reflected };
  }

  if (Number(res.status) !== Number(baseline.status)) {
    return { kind: 'processed', why: `status ${baseline.status} → ${res.status}`, reflected };
  }

  /* Length delta that an echo cannot produce: the canary is ~12 bytes, so a
     change under 32 bytes is consistent with reflection alone. */
  const delta = Math.abs(body.length - baseBody.length);
  const ratio = delta / Math.max(1, Math.max(body.length, baseBody.length));
  if (delta >= 32 && ratio >= 0.02) {
    return { kind: 'processed', why: `body ${baseBody.length} → ${body.length} bytes`, reflected };
  }

  if (reflected) return { kind: 'reflected', why: 'canary echoed into the body', reflected: true };
  if (body === baseBody) return { kind: 'ignored', why: 'response identical' };
  return { kind: 'ignored', why: `differs by ${delta} byte(s), within noise` };
}

/**
 * Run the pass over one endpoint.
 *
 * @param {object} input
 * @param {string} input.url
 * @param {Function} input.http    async (url) => { ok, status, body }
 * @param {number} [input.max]     candidate cap
 * @param {string[]} [input.groups]
 * @param {Function} [input.log]
 * @returns {Promise<object>} { url, baseline, found: [{name,kind,why}], tested }
 */
async function discover({ url, http, max, groups, log = () => {} } = {}) {
  const list = candidates({ max, groups });
  const result = { url, baseline: null, found: [], tested: 0 };

  /* A baseline is usable if the request completed, not if it was 2xx. A 302 or
     a 401 is a perfectly good baseline - what matters is comparing the same
     request with and without a candidate parameter. Requiring `ok` skipped
     every endpoint behind auth or a redirect, which is most of a real app. */
  const baseline = await http(url).catch(() => null);
  if (!baseline || baseline.error || baseline.status === 0) {
    log(`${url} · no baseline, parameter discovery skipped`);
    return result;
  }
  result.baseline = { status: baseline.status, length: String(baseline.body || '').length, location: String(baseline.location || '') };

  for (const name of list) {
    /* Skip a name the URL already carries: the probed value would be lost to
       the existing one and the change attributed to the wrong parameter. */
    try {
      if (new URL(url).searchParams.has(name)) continue;
    } catch (_) { /* unparseable, the caller already validated it */ }

    const value = canary(name);
    const probeUrl = withParam(url, name, value);
    if (!probeUrl) continue;
    const res = await http(probeUrl).catch(() => null);
    result.tested += 1;
    const verdict = classify(baseline, res, value);
    if (verdict.kind === 'processed') {
      result.found.push({ name, kind: 'processed', why: verdict.why, reflected: verdict.reflected });
    } else if (verdict.kind === 'reflected') {
      /* Kept separately: the caller decides whether a reflected-name-only
         parameter is worth probing, and most of the time it is a debug echo. */
      result.found.push({ name, kind: 'reflected', why: verdict.why, reflected: true });
    }
    if (res && res.error) break; // egress died; stop spending
  }

  return result;
}

/** The names worth handing to the probe stages. Processed first. */
function probeable(discovery) {
  const found = (discovery && discovery.found) || [];
  return [...found.filter((f) => f.kind === 'processed'), ...found.filter((f) => f.kind === 'reflected')]
    .map((f) => f.name);
}

/**
 * Bounded hidden-parameter discovery over a ranked endpoint list.
 *
 * This lives here, not in a caller, because two callers need it and the last
 * time a discovery step had two implementations it ran in neither: the block
 * sat in the active-probe stage, which only executes when `activeProbe` is on,
 * so a default scan never mined anything and the ranked list stayed at whatever
 * the crawler happened to link.
 *
 * Returns both halves a caller needs: which names were found per endpoint, and
 * the URLs to add to the pool so downstream stages see the new surface. The
 * caller supplies its own `http` client so its egress and identity rules apply.
 *
 * @param {object} input
 * @param {string[]} input.urls     ranked endpoints (query-less ones are the point)
 * @param {Function} input.http     async (url) => { ok, status, body }
 * @param {number}   [input.max]    candidates per endpoint
 * @param {number}   [input.targets] endpoints to spend on
 * @param {Function} [input.log]
 * @returns {Promise<{found: Array, additive: string[], tested: number}>}
 */
async function surface({ urls = [], http, max = 10, targets = 2, log = () => {} } = {}) {
  /* Fail closed: without a client there is nothing to compare against, and
     letting it throw would turn a caller's wiring mistake into a crashed stage
     instead of a skipped discovery. */
  if (typeof http !== 'function') return { found: [], additive: [], tested: 0, skipped: 'no http client' };
  const picked = [...new Set(urls.filter(Boolean))].slice(0, Math.max(1, Number(targets) || 2));
  const found = [];
  const additive = [];
  for (const endpoint of picked) {
    const result = await discover({ url: endpoint, max, http, log });
    const names = probeable(result);
    if (!names.length) continue;
    found.push({ endpoint, names, baseline: result.baseline, tested: result.tested });
    /* One URL per discovered name, not just the first: a name that is processed
       is the whole reason to spend the request, and dropping the rest loses the
       id-shaped surface to a redirect-shaped one. */
    for (const name of names) {
      const next = withParam(endpoint, name, '1');
      if (next) additive.push(next);
    }
  }
  return { found, additive, tested: found.length };
}

module.exports = {
  PARAM_GROUPS,
  DEFAULT_MAX,
  candidates,
  canary,
  withParam,
  classify,
  discover,
  probeable,
  surface,
};