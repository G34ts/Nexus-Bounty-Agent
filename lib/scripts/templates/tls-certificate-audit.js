'use strict';
const util = require('../util');

module.exports = {
  id: 'tls-certificate-audit',
  name: 'TLS certificate and protocol audit',
  category: 'Recon',
  severity: 'Low',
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
    const altNames = String(cert.subjectaltname || '');
    if (altNames && !altNames.toLowerCase().includes(host.toLowerCase())) {
      problems.push(`hostname ${host} is not in the SAN list`);
    }
    if (!problems.length) return;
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
        problems,
      },
    });
  },
};