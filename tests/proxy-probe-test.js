'use strict';

/**
 * The proxy option has to be real, not decorative. This starts a loopback
 * target and a loopback HTTP proxy, runs one XSS family through
 * `runProbe({proxy})`, and asserts the request reached the target via the
 * proxy (the proxy counter, not just the finding, is the proof).
 */

const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const { runProbe } = require('../lib/inject');

const listen = (server, port) => new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
const close = (server) => new Promise((resolve) => server.close(resolve));

(async () => {
  let proxied = 0;
  const target = http.createServer((req, res) => {
    const incoming = new URL(req.url, 'http://target.invalid');
    const q = incoming.searchParams.get('q') || '';
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(`<html><body>${q}</body></html>`);
  });

  const proxy = http.createServer((req, res) => {
    proxied += 1;
    let url;
    try { url = new URL(req.url); } catch (_) { res.writeHead(400).end('absolute-form required'); return; }
    const upstream = http.request({
      hostname: url.hostname,
      port: url.port,
      path: `${url.pathname}${url.search}`,
      method: req.method,
      headers: { ...req.headers, host: url.host },
    }, (reply) => {
      res.writeHead(reply.statusCode || 502, reply.headers);
      reply.pipe(res);
    });
    upstream.on('error', () => res.writeHead(502).end('proxy upstream error'));
    req.pipe(upstream);
  });

  /* undici's ProxyAgent tunnels with CONNECT even for http:// URLs. A proxy
     that only answers absolute-form GET would look like a dead proxy here. */
  proxy.on('connect', (req, clientSocket, head) => {
    proxied += 1;
    const [host, port] = String(req.url || '').split(':');
    const upstream = net.connect(Number(port) || 80, host, () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length) upstream.write(head);
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });
    upstream.on('error', () => clientSocket.destroy());
  });

  try {
    await listen(target, 3301);
    await listen(proxy, 3302);
    const result = await runProbe({
      targets: [{ url: 'http://127.0.0.1:3301/xss?q=hello' }],
      families: ['xss'],
      maxRequests: 12,
      perFamily: 3,
      rateLimit: 0,
      proxy: 'http://127.0.0.1:3302',
      log: () => {},
    });
    assert.equal(result.findings.length, 1, `findings=${result.findings.length} requests=${result.requests} proxied=${proxied} rows=${JSON.stringify(result.scripts)}`);
    assert.ok(result.requests > 0, `requests=${result.requests}`);
    assert.ok(proxied >= result.requests, `proxy saw ${proxied}, probe sent ${result.requests}`);
    console.log('NEXUS proxy probe test');
    console.log(`  PASS  request reached the target through the proxy  (${proxied} proxied, ${result.requests} sent)`);
    console.log(`  PASS  the proxied request still proved the class  (${result.findings[0].family})`);
    console.log('\n  2 passed, 0 failed');
  } catch (err) {
    console.error('NEXUS proxy probe test');
    console.error(`  FAIL  ${err.message}`);
    process.exitCode = 1;
  } finally {
    await close(proxy).catch(() => {});
    await close(target).catch(() => {});
  }
})();