'use strict';

/**
 * NEXUS-BOUNTY :: scan pre-flight
 * ---------------------------------------------------------------------------
 * 26 scans on the operator's DB died at `init` and 19 at `httpx`. Each one had
 * already been given a 20-minute budget before anything checked whether the
 * run could possibly work.
 *
 * Pre-flight answers the cheap questions BEFORE the budget is committed:
 * are the binaries this plan needs actually installed, is the target in scope,
 * does it resolve, and is there anywhere for the results to go.
 *
 * Two rules:
 *
 *   1. Only BLOCK on a condition that makes the run pointless. A missing
 *      optional tool is a warning; a missing nuclei when nuclei is the only
 *      remaining stage is a blocker.
 *   2. Every check reports what it actually observed. "preflight failed" with
 *      no reason is the same non-answer as "scan failed".
 */

const dns = require('node:dns').promises;

const SEVERITY = { block: 'block', warn: 'warn', ok: 'ok' };

/**
 * Which tools does this plan actually need?
 * A URL target with subfinder/dnsx skipped needs neither.
 */
function requiredTools(options = {}, targetKind = 'domain') {
  const skip = new Set((options.skipStages || []).map((s) => String(s).toLowerCase()));
  const need = [];
  if (targetKind === 'domain' && !skip.has('subfinder')) need.push('subfinder');
  if (targetKind === 'domain' && !skip.has('dnsx')) need.push('dnsx');
  if (!skip.has('httpx')) need.push('httpx');
  if (!skip.has('katana')) need.push('katana');
  /* Nuclei runs unless explicitly skipped; the library stage can carry a scan
     on its own, so a missing nuclei is only fatal when the library is off. */
  if (!skip.has('nuclei')) need.push('nuclei');
  return need;
}

/**
 * @param {object} input
 * @param {object[]} input.tools      toolReport() rows { tool, available, detail }
 * @param {object}   input.options    scan options
 * @param {string}   input.target     apex or URL
 * @param {Function} [input.resolve]  async hostname -> addresses (injectable for tests)
 * @param {boolean}  [input.scopeOk]  caller's scope verdict; false is a blocker
 * @param {string}   [input.scopeReason]
 * @param {boolean}  [input.writable] log dir writable
 * @param {boolean}  [input.mockTools] mock CLIs are in use; real DNS is not required
 */
async function preflight({
  tools = [],
  options = {},
  target = '',
  resolve = null,
  scopeOk = true,
  scopeReason = '',
  writable = true,
  targetKind = 'domain',
  mockTools = false,
} = {}) {
  const checks = [];
  const add = (id, status, detail, remedy = '') => checks.push({ id, status, detail, remedy });

  /* ---- scope: a refused target can never produce a result ------------- */
  if (!scopeOk) {
    add('scope', SEVERITY.block, scopeReason || 'target is outside the allowed scope',
      'Add the host to the imported engagement, or pick an in-scope target.');
  } else {
    add('scope', SEVERITY.ok, 'target accepted by the scope gate');
  }

  /* ---- binaries -------------------------------------------------------- */
  const need = requiredTools(options, targetKind);
  const byName = new Map(tools.map((t) => [String(t.tool), t]));
  const skip = new Set((options.skipStages || []).map((s) => String(s).toLowerCase()));
  const libraryOn = options.libraryStage !== false;
  const missing = [];
  for (const name of need) {
    const row = byName.get(name);
    if (row && row.available) continue;
    missing.push(name);
  }
  for (const name of missing) {
    /* Nuclei missing but the library stage runs: the scan still has detectors. */
    const fatal = !(name === 'nuclei' && libraryOn)
      && !(name === 'katana' && (options.libraryStage !== false || !skip.has('nuclei')));
    add(`tool:${name}`, fatal ? SEVERITY.block : SEVERITY.warn,
      byName.get(name)?.detail || `${name} is not installed`,
      `Install ${name} or pin its path in config/tools.json.`);
  }
  if (!missing.length) add('tools', SEVERITY.ok, `${need.length} required tool(s) present`);

  /* Every remaining stage skipped means there is nothing to run. */
  const allStages = ['subfinder', 'dnsx', 'httpx', 'katana', 'nuclei'];
  const nothingLeft = allStages.every((s) => skip.has(s)) && !libraryOn && options.activeProbe !== true;
  if (nothingLeft) {
    add('plan', SEVERITY.block, 'every stage is skipped and no detector stage is enabled',
      'Enable at least one stage, the library, or the active probe.');
  }

  /* ---- resolution ------------------------------------------------------ */
  let hostname = '';
  try {
    hostname = /^https?:\/\//i.test(target) ? new URL(target).hostname : String(target).split('/')[0];
  } catch (_) { hostname = String(target); }

  if (hostname && scopeOk) {
    /* Mock CLIs answer from fixtures and never touch the network, so a
       .invalid fixture host is expected. Downgrade to a warning there rather
       than blocking every harness — real scans still block. */
    const dnsStatus = mockTools ? SEVERITY.warn : SEVERITY.block;
    const resolver = resolve || (async (h) => {
      const lookup = await dns.lookup(h, { all: true });
      return lookup.map((r) => r.address);
    });
    try {
      const addresses = await resolver(hostname);
      if (Array.isArray(addresses) && addresses.length) {
        add('dns', SEVERITY.ok, `${hostname} → ${addresses.slice(0, 3).join(', ')}`);
      } else {
        add('dns', dnsStatus, `${hostname} resolved to nothing`,
          'The name does not exist or this resolver cannot see it. Check the host or add seed URLs.');
      }
    } catch (err) {
      add('dns', dnsStatus, `${hostname} did not resolve: ${String(err.code || err.message || err).slice(0, 80)}`,
        'Check the hostname, the network path, or supply seed URLs for a host that only resolves internally.');
    }
  }

  /* ---- output ---------------------------------------------------------- */
  if (!writable) {
    add('logdir', SEVERITY.block, 'the log directory is not writable',
      'Fix permissions or set NEXUS_LOG_DIR to a writable path.');
  }

  const blockers = checks.filter((c) => c.status === SEVERITY.block);
  const warnings = checks.filter((c) => c.status === SEVERITY.warn);
  return {
    ok: blockers.length === 0,
    blockers,
    warnings,
    checks,
    /* One sentence the operator can act on, naming the first blocker. */
    summary: blockers.length
      ? `${blockers.length} blocker(s): ${blockers.map((b) => b.detail).join('; ').slice(0, 300)}`
      : warnings.length
        ? `ready with ${warnings.length} warning(s)`
        : 'ready',
  };
}

module.exports = { preflight, requiredTools, SEVERITY };