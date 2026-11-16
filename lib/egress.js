'use strict';

/**
 * NEXUS-BOUNTY :: proxy egress interpretation
 * ---------------------------------------------------------------------------
 * Before the first target packet, the scan asks an IP echo service what address
 * the proxy exits from. That check exists to catch a dead proxy or one that
 * denies CONNECT - not to require the echo service itself to be healthy.
 *
 * A real scan was blocked because api.ipify.org answered 429: the request had
 * clearly travelled through the SOCKS listener (the listener logged the
 * CONNECT and the TLS handshake completed), but the scan aborted with
 * "proxy egress check failed: HTTP 429". A rate-limited echo service is not a
 * broken proxy.
 *
 * Policy:
 *   - 2xx with an IP        -> ok, exit IP known
 *   - 2xx without an IP     -> fail: the service answered but the check is blind
 *   - 429 / 5xx             -> ok, exit IP unknown (the tunnel worked; the
 *                              service is rate-limiting or down)
 *   - any other status      -> fail closed (auth wall, wrong proxy, block page)
 *
 * Keeping this pure makes the policy testable without intercepting TLS.
 */

/** @returns {{ok: boolean, ip?: string|null, status?: number, note?: string, error?: string}} */
function interpretEcho(status, text) {
  const code = Number(status) || 0;
  if (code === 429 || code >= 500) {
    return { ok: true, ip: null, status: code, note: 'echo service unavailable' };
  }
  if (code < 200 || code >= 300) {
    return { ok: false, error: `HTTP ${code}` };
  }
  let ip = '';
  try {
    ip = String(JSON.parse(String(text || '')).ip || '').trim();
  } catch (_) {
    ip = String(text || '').trim();
  }
  if (!ip) return { ok: false, error: 'empty egress response' };
  return { ok: true, ip, status: code };
}

module.exports = { interpretEcho };
