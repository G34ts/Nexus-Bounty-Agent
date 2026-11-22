'use strict';

/**
 * What is standing in front of the application, and what does its block page
 * look like?
 *
 * The two questions belong together. A scan that only reads `Server:` says
 * "nginx" when the request never reached nginx, and a block page that answers
 * 200 with a 700-byte body (Imperva) is invisible to a status-code check. This
 * template records both: the vendor hints from headers and cookies, and the
 * exact status/length/marker set the edge returns when it refuses a request.
 *
 * It sends a clean request first and the probe second, deliberately: if the
 * probe came first and the edge blocked it, the engine would treat the whole
 * run as tainted and suppress every finding in it.
 */

const VENDORS = [
  { name: 'Cloudflare', test: (h) => Boolean(h['cf-ray'] || h['cf-cache-status'] || /cloudflare/i.test(h.server || '')) },
  { name: 'Akamai', test: (h) => Boolean(h['x-akamai-transformed'] || /akamai/i.test(`${h.server || ''} ${h['x-cache'] || ''}`)) },
  { name: 'F5 BIG-IP ASM', test: (h, c) => Boolean(h['x-wa-info'] || /bigip|f5/i.test(h.server || '') || /BIGipServer/i.test(c)) },
  { name: 'Imperva / Incapsula', test: (h, c) => Boolean(h['x-iinfo'] || /incap|imperva/i.test(c) || /incapsula/i.test(h.server || '')) },
  { name: 'Sucuri', test: (h) => Boolean(h['x-sucuri-id'] || /sucuri/i.test(h.server || '')) },
  { name: 'AWS WAF / CloudFront', test: (h) => Boolean(h['x-amzn-requestid'] || h['x-amz-cf-id'] || /awselb|cloudfront/i.test(h.server || '')) },
  { name: 'Azure Front Door / App Gateway', test: (h) => Boolean(h['x-azure-ref'] || /azure/i.test(h.server || '')) },
  { name: 'Fastly', test: (h) => Boolean(h['x-fastly-request-id'] || h['x-served-by']) },
  { name: 'Varnish', test: (h) => Boolean(h['x-varnish'] || /varnish/i.test(h.server || '')) },
  { name: 'Citrix NetScaler', test: (h, c) => Boolean(h.nsession || /netscaler/i.test(h.server || '')) },
  { name: 'Fortinet FortiWeb', test: (h) => /fortiweb/i.test(h.server || '') },
  { name: 'Barracuda', test: (h) => /barra/i.test(h.server || '') },
  { name: 'ModSecurity / CRS', test: (h, c, b) => /mod_security|modsecurity|NOYB/i.test(`${h.server || ''} ${String(b || '').slice(0, 2000)}`) },
];

/* An edge that names itself in a JSON body instead of a header. Measured on
   m.dana.id: Server and Set-Cookie stripped, 403 with
   {"errorCode":"AE15002058022999","location":"AKAMAI","errorMessage":"0.a60e0317.1795347644.4b9cb1ef : <ip>"}
   - the `0.<hex>.<epoch>.<hex>` string is Akamai's reference id. Without this
   the fingerprint said "blocks a benign XSS probe without naming itself" and
   bumped severity to Med for what is a working defensive control. */
const BODY_VENDORS = [
  { name: 'Akamai', test: (b) => /"location"\s*:\s*"AKAMAI"|\b0\.[0-9a-f]{6,10}\.\d{10}\.[0-9a-f]{6,10}\b/.test(b) },
  { name: 'Cloudflare', test: (b) => /"cf-error-details"|error\s*code:\s*1\d{3}/i.test(b) },
  { name: 'F5 BIG-IP ASM', test: (b) => /request (?:was )?rejected.*support id/i.test(b) },
  { name: 'Imperva / Incapsula', test: (b) => /incapsula incident id/i.test(b) },
];

/** The reference id / block header values an edge returns, for the evidence. */
function bodyReferenceId(body) {
  const m = /\b0\.[0-9a-f]{6,10}\.\d{10}\.[0-9a-f]{6,10}\b/i.exec(String(body || ''))
    || /\bAE\d{10,}\b/.exec(String(body || ''));
  return m ? m[0] : '';
}

/** Hints that only count when the request was BLOCKED: a JSON error field that
 *  names an edge vendor is a block page's self-identification, but the same
 *  string on a 200 is just a field in an application response. */
function blockedVendors(body) {
  const text = String(body || '');
  return BODY_VENDORS.filter((v) => { try { return v.test(text); } catch (_) { return false; } }).map((v) => v.name);
}

const BLOCK_MARKERS = /request rejected|access denied|web page blocked|incident id|support id|reference #|attention required|security policy|unusual traffic|cf-error-details|the requested url was rejected/i;
const BLOCK_STATUS = new Set([403, 406, 419, 429, 432, 501, 999]);

module.exports = {
  blockedVendors, bodyReferenceId,
  id: 'waf-fingerprint',
  name: 'WAF / edge fingerprint and block signature',
  category: 'Recon',
  severity: 'Low',
  description: 'Reads the vendor hints an edge leaves (cf-ray, x-iinfo, x-wa-info, BIGipServer cookies, x-sucuri-id, x-azure-ref) and then sends one benign XSS-shaped probe to capture the exact block response: status, body length and marker text. A soft block that answers 200 with a small error page is recorded as a block, not as a pass.',
  tags: ['waf', 'edge', 'fingerprint', 'recon', 'block-page'],
  params: [
    { name: 'path', label: 'Endpoint path', default: '/', placeholder: '/search' },
    { name: 'param', label: 'Parameter to probe', default: 'q', help: 'Query parameter the probe payload is sent in' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/');
    const param = String(ctx.params.param || 'q');

    const baseline = await ctx.http(path);
    if (!baseline.ok) {
      ctx.log(`baseline failed: ${baseline.error}`);
      return;
    }
    const headers = baseline.headers || {};
    const cookies = (baseline.setCookie || []).join('; ');
    const vendors = VENDORS.filter((v) => {
      try { return v.test(headers, cookies, baseline.body); } catch (_) { return false; }
    }).map((v) => v.name);

    ctx.log(`baseline ${baseline.status} · server=${headers.server || '-'} · vendor=${vendors.join(', ') || 'none identified'}`);

    /* One probe shaped like the cheapest rule every ruleset has. The marker
       makes the block page distinguishable from a page that merely echoes. */
    const marker = ctx.marker('nxwaf');
    const payload = `<script>${marker}</script>`;
    const joined = path.includes('?') ? '&' : '?';
    const probe = await ctx.http(`${path}${joined}${encodeURIComponent(param)}=${encodeURIComponent(payload)}`);

    const body = String(probe.body || '');
    const markerHit = BLOCK_MARKERS.exec(body);
    const blocked = Boolean(probe.blocked) || Boolean(markerHit) || BLOCK_STATUS.has(probe.status);
    /* The edge may name itself only once it has decided to block, so this runs
       after `blocked` is known and never on the clean baseline. */
    const namedByBody = blocked ? blockedVendors(body) : [];
    for (const name of namedByBody) if (!vendors.includes(name)) vendors.push(name);
    ctx.log(`probe → ${probe.status} · ${body.length} B · blocked=${blocked}${probe.blockReason ? ` · ${probe.blockReason}` : ''}${markerHit ? ` · marker "${markerHit[0]}"` : ''}`);

    if (!vendors.length && !blocked) {
      ctx.log('no edge signature and no block observed; nothing to report');
      return;
    }

    /* A block is a control working, never a vulnerability. Severity was Med for
       an unidentified WAF and Low when the vendor was named - the same
       observation, graded by how loudly the edge advertised itself. Both are
       recon notes: Low is the ceiling whether or not the vendor is identified. */
    ctx.finding({
      severity: 'Low',
      title: vendors.length
        ? `Edge fingerprint: ${vendors.join(', ')}${blocked ? ' (blocks a benign XSS probe)' : ''}`
        : 'Edge blocks a benign XSS probe without naming itself',
      endpoint: baseline.url,
      confidence: 'confirmed',
      evidence: {
        vendors,
        namedByBody,
        referenceId: bodyReferenceId(body),
        server: headers.server || '',
        cookies: cookies.slice(0, 300),
        probeStatus: probe.status,
        probeBlocked: blocked,
        probeLength: body.length,
        probeMarker: markerHit ? markerHit[0] : '',
        blockReason: probe.blockReason || '',
        blockSample: body.slice(0, 400),
      },
      note: blocked
        ? `The edge answered the probe with ${probe.status} and a ${body.length}-byte body. Record that any later comparison in this scan has to subtract it, not rely on its length alone. A blocked probe is a control working, not a vulnerability.`
        : 'Vendor identified from response headers; the probe was not blocked.',
    });
  },
};
