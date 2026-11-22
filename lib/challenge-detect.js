'use strict';

/**
 * NEXUS-BOUNTY :: is this response an application answer, or an edge denial?
 * ---------------------------------------------------------------------------
 * Used by the pipeline before a host is handed to katana/nuclei. httpx records
 * a title, a server header and a status, and none of them is sufficient: an
 * edge that strips its headers and denies with a JSON body looks like a normal
 * 403 to every one of those checks.
 *
 * Measured on m.dana.id (2026-11-22): 403, content_type=application/json, no
 * server header, no challenge title, body
 *   {"errorCode":"AE15002058022999","location":"AKAMAI",
 *    "errorMessage":"0.<hex>.<epoch>.<hex> : <ip>"}
 * detectChallenge() returned not-blocked, the host stayed in live.txt, and
 * nuclei spent 2,702 requests collecting 403s.
 *
 * The rule that keeps this honest: a body is only read for a vendor when the
 * status is a denial. A 200 that happens to contain the word AKAMAI is an
 * application response, not a block page.
 */

const CHALLENGE_TITLE = /just a moment|attention required|checking your browser|verifying you are human|enable javascript and cookies|access denied|request blocked|cf-error|ddos protection/i;
const CHALLENGE_VENDOR = /cloudflare|akamai|imperva|incapsula|sucuri|barracuda|aws ?waf|azure front door|fastly/i;

function detectChallenge(rec) {
  const status = Number(rec.status_code ?? rec.status ?? 0);
  const cdn = String(rec.cdn_name || rec.webserver || '');
  const server = String((rec.header && (rec.header.server || rec.header.Server)) || rec.webserver || '');
  const title = String(rec.title || '');
  const mitigated = Boolean(rec.header && rec.header['cf-mitigated']);
  const denied = status === 403 || status === 429 || status === 503;

  if (mitigated) return { blocked: true, kind: 'cf-mitigated' };
  if (CHALLENGE_TITLE.test(title) && denied) return { blocked: true, kind: 'challenge-page' };
  if (/just a moment|checking your browser|verifying you are human/i.test(title)) {
    return { blocked: true, kind: 'challenge-page' };
  }
  if (denied && CHALLENGE_VENDOR.test(`${cdn} ${server}`)) return { blocked: true, kind: 'waf-block' };
  /* An edge that strips Server/Set-Cookie and denies in a JSON body. Measured on
     m.dana.id: 403, no server header, no challenge title, and
     {"location":"AKAMAI","errorMessage":"0.<hex>.<epoch>.<hex> : <ip>"}. httpx
     recorded content_type=application/json, so the HTML title check never ran
     and the host was written to live.txt as scannable - nuclei then spent 2,702
     requests getting 403s. Only a DENIED status may be read this way, so a
     normal JSON API response is never classified as a block. */
  if (denied) {
    const bodyVendor = edgeBodyVendor(rec);
    if (bodyVendor) return { blocked: true, kind: `body:${bodyVendor}` };
  }
  return { blocked: false };
}

/** Vendor named inside a block body, for an edge that hides its headers. */
function edgeBodyVendor(rec) {
  if (rec.body_vendor) return String(rec.body_vendor);
  const sample = [rec.body_preview, rec.body, rec.snippet].filter((v) => typeof v === 'string').join('\n');
  const body = sample.slice(0, 4000);
  if (!body) return '';
  if (/\b0\.[0-9a-f]{6,10}\.\d{10}\.[0-9a-f]{6,10}\b|"location"\s*:\s*"AKAMAI"/i.test(body)) return 'Akamai';
  if (/incapsula incident id/i.test(body)) return 'Imperva';
  if (/request (?:was )?rejected[\s\S]{0,80}support id/i.test(body)) return 'F5';
  if (/"cf-error-details"|error\s*code:\s*1\d{3}/i.test(body)) return 'Cloudflare';
  return '';
}

module.exports = { detectChallenge, edgeBodyVendor, CHALLENGE_TITLE, CHALLENGE_VENDOR };
