'use strict';

/**
 * NEXUS-BOUNTY :: nuclei WAF gate
 * ---------------------------------------------------------------------------
 * A nuclei match is a string that appeared in a response. On a WAF-protected
 * host that response is frequently the WAF's block/challenge page, not the
 * application — so the "finding" is the firewall talking. The sibling control
 * (lib/nuclei-control) catches catch-all routers, but CVE/injection templates
 * get no sibling, and a block page can still slip through as a candidate.
 *
 * This gate probes the matched endpoint and asks lib/waf-block whether the
 * answer is a block/challenge. If it is, the match is filtered before it ever
 * becomes a finding. The verdict is cached per endpoint for the life of the
 * scan, so a host that answers 50 matches with the same block page is probed
 * once, not 50 times.
 *
 * It never invents a block: only lib/waf-block's signatures decide. A probe
 * that fails (timeout, network) is treated as "not blocked" so a flaky probe
 * can never bury a real finding.
 */

const wafBlock = require('./waf-block');

/**
 * @param {object} input
 * @param {Function} input.http  (url) => { ok, status, body, headers }
 * @param {Map} [input.cache]    optional shared endpoint->verdict cache
 */
function createWafGate({ http, cache = new Map() } = {}) {
  return {
    /** @returns {Promise<{blocked:boolean, reason:string}>} */
    async check(endpoint) {
      const key = String(endpoint || '');
      if (!key) return { blocked: false, reason: '' };
      if (cache.has(key)) return cache.get(key);
      let verdict = { blocked: false, reason: '' };
      if (typeof http === 'function') {
        try {
          const res = await http(key);
          if (res && res.ok !== false && wafBlock.isBlocked(res)) {
            verdict = { blocked: true, reason: wafBlock.blockReason(res) || 'block/challenge response' };
          }
        } catch (_) { /* a failed probe is not evidence of a block */ }
      }
      cache.set(key, verdict);
      return verdict;
    },
    get size() { return cache.size; },
  };
}

module.exports = { createWafGate };