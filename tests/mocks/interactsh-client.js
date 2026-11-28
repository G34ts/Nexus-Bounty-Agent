#!/usr/bin/env node
'use strict';
const args = process.argv.slice(2);
if (args.includes('-version')) {
  console.log('[INF] Current Version: v1.2.4');
  process.exit(0);
}
console.log('[INF] Listing 1 payload for OOB testing');
console.log('[INF] c8mock1234567890ab.oast.fun');

const nonce = process.env.MOCK_INTERACTSH_NONCE || '';
setTimeout(() => {
  if (nonce) {
    console.log(JSON.stringify({
      protocol: 'http',
      'full-id': `${nonce}.c8mock1234567890ab.oast.fun`,
      'remote-address': '203.0.113.55',
      'raw-request': `GET /callback?auth=Bearer_secret_xyz123456789 HTTP/1.1\r\nHost: ${nonce}.c8mock1234567890ab.oast.fun\r\n`,
      timestamp: new Date().toISOString(),
    }));
  }
}, 120);

/* Stay alive until killed by poller.stop() */
const keepAlive = setInterval(() => {}, 60_000);
process.on('SIGTERM', () => { clearInterval(keepAlive); process.exit(0); });
process.on('SIGINT', () => { clearInterval(keepAlive); process.exit(0); });
