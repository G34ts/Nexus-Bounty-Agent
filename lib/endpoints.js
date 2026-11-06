'use strict';

/**
 * Endpoint -> hostname extraction for scanner output.
 *
 * nuclei reports `matched-at` in three different shapes depending on the
 * protocol layer:
 *
 *   https://api.example.com/v1/users      (http templates)
 *   api.example.com:8443                  (network/TCP templates)
 *   api.example.com                       (dns templates)
 *
 * `new URL('api.example.com:8443')` does **not** throw - it parses
 * `api.example.com:` as a scheme and returns an empty hostname. Every
 * network-layer finding was therefore dropped by the scope validator, and the
 * catch-all around the parse loop made it look like the scan found nothing.
 * This helper is the single place that decides what the hostname is.
 */

const SCHEME_RE = /^[a-z][a-z0-9+.-]*:\/\//i;

/** Strip userinfo, port, path, query and IPv6 brackets. Returns '' if unsure. */
function endpointHost(endpoint) {
  const raw = String(endpoint || '').trim();
  if (!raw) return '';

  if (SCHEME_RE.test(raw)) {
    try {
      return new URL(raw).hostname.replace(/^\[|\]$/g, '');
    } catch (_) {
      /* fall through to the manual parse */
    }
  }

  const authority = raw.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split('/')[0].split('?')[0].split('#')[0];
  const withoutUser = authority.includes('@') ? authority.slice(authority.lastIndexOf('@') + 1) : authority;

  /* Bracketed IPv6: [::1]:8080 -> ::1 */
  const v6 = withoutUser.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (v6) return v6[1];

  const withoutPort = withoutUser.replace(/:\d+$/, '');
  return withoutPort.trim();
}

module.exports = { endpointHost };