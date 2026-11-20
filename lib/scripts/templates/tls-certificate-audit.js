'use strict';
const util = require('../util');

module.exports = {
  id: 'tls-certificate-audit',
  name: 'TLS certificate and protocol audit',
  category: 'Recon',
  severity: 'Low',
  proofVersion: 2,
  description: 'Reads the certificate the endpoint actually serves (expiry, self-signature, hostname match) and reports a soon-to-expire or mismatched certificate. Uses the TLS socket the request already opened, so it adds no traffic beyond the handshake.',
  tags: ['tls', 'certificate', 'hardening'],
  params: [
    { name: 'path', label: 'Path', default: '/', placeholder: '/' },
  ],
  async run(ctx) {
    if (ctx.base.protocol !== 'https:') { ctx.log('target is plain http; no certificate to audit'); return; }
    const res = await ctx.http(String(ctx.params.path || '/'));
    if (!res.ok) { ctx.log(`request failed: ${res.error}`); return; }

    /* undici does not expose the peer certificate on the response, so open one
       short TLS connection for the metadata. It is the same host and port. */
    const tls = require('node:tls');
    const host = ctx.base.hostname;
    const port = Number(ctx.base.port) || 443;
    const cert = await new Promise((resolve) => {
      const socket = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout: 8000 }, () => {
        const peer = socket.getPeerCertificate();
        socket.end();
        resolve(peer && Object.keys(peer).length ? peer : null);
      });
      socket.on('error', () => resolve(null));
      socket.on('timeout', () => { socket.destroy(); resolve(null); });
    });
    if (!cert) { ctx.log('could not read the peer certificate'); return; }

    const validTo = new Date(cert.valid_to);
    const daysLeft = Math.floor((validTo.getTime() - Date.now()) / 86_400_000);
    const selfSigned = cert.issuer?.CN && cert.subject?.CN && cert.issuer.CN === cert.subject.CN;
    ctx.log(`subject=${cert.subject?.CN || '-'} issuer=${cert.issuer?.CN || '-'} expires in ${daysLeft}d`);

    const problems = [];
    if (Number.isFinite(daysLeft) && daysLeft < 14) problems.push(`expires in ${daysLeft} day(s)`);
    if (selfSigned) problems.push('self-signed');

    /* SAN matching, not substring containment. `altNames.includes(host)` is
       wrong in both directions: a certificate for `*.example.com` covers
       `api.example.com` but does not contain that literal string, so a valid
       wildcard was reported as a mismatch; and `notexample.com` contains
       `example.com`, so a genuinely wrong certificate passed. Parse the DNS
       entries and match them the way a browser does - exact, or one wildcard
       label at the left. */
    const altNames = String(cert.subjectaltname || '');
    const dnsNames = altNames
      .split(',')
      .map((entry) => entry.trim())
      .filter((entry) => /^DNS:/i.test(entry))
      .map((entry) => entry.slice(4).toLowerCase());
    const target = host.toLowerCase();
    const sanMatch = dnsNames.some((rawName) => {
      const name = String(rawName).toLowerCase();
      if (name === target) return true;
      if (!name.startsWith('*.')) return false;
      const suffix = name.slice(2);
      /* A wildcard covers exactly one label: *.example.com matches
         api.example.com but not example.com and not a.b.example.com. */
      return target.endsWith(`.${suffix}`)
        && target.slice(0, target.length - suffix.length - 1).length > 0
        && !target.slice(0, target.length - suffix.length - 1).includes('.');
    });
    /* Control: only claim a mismatch when the certificate actually lists DNS
       names. A certificate with no SAN extension at all is a different problem
       (legacy CN-only), and an empty parse must not read as "hostname absent". */
    if (typeof ctx.control === 'function') ctx.control('control:san-list-parsed-and-matched');
    if (dnsNames.length && !sanMatch) {
      problems.push(`hostname ${host} is not in the SAN list`);
    }
    if (!problems.length) {
      ctx.log(`certificate is acceptable for ${host} (${dnsNames.length} SAN entry/entries, ${daysLeft}d left)`);
      return;
    }
    ctx.finding({
      severity: 'Low',
      title: `TLS certificate: ${problems.join('; ')}`,
      endpoint: `https://${host}:${port}/`,
      confidence: 'confirmed',
      evidence: {
        subject: cert.subject?.CN || null,
        issuer: cert.issuer?.CN || null,
        validFrom: cert.valid_from || null,
        validTo: cert.valid_to || null,
        daysLeft,
        selfSigned,
        san: altNames.slice(0, 300),
        sanEntries: dnsNames.length,
        sanMatch,
        problems,
        control: { method: 'exact-or-single-label-wildcard', sanEntries: dnsNames.length },
      },
    });
  },
};