'use strict';

/**
 * NEXUS-BOUNTY :: script-engine egress through SOCKS5
 * ---------------------------------------------------------------------------
 * `tests/proxy-dial-test.js` covers the HTTP CONNECT path; `tests/socks5-probe-test.js`
 * covers the family prober. The script engine's raw-socket path (plain HTTP and
 * the synchronous last-byte burst) had no SOCKS5 coverage after the dialer
 * changed - the handoff named it as an unverified operational risk.
 *
 * The check is adversarial rather than trusting: the target URL points at a
 * DECOY listener, and the SOCKS server ignores the requested port and forwards
 * to the REAL lab. If any request escapes the proxy it hits the decoy and finds
 * nothing; only proxied traffic can produce a lab hit. Port-forwarding removes
 * the "both paths look the same" ambiguity of asserting on request counts.
 *
 * Set NEXUS_BROWSER_E2E=1 to also drive the real browser launcher through the
 * same SOCKS listener (Chromium ignores the implicit loopback bypass because we
 * pass --proxy-bypass-list=<-loopback>).
 *
 * Run: node tests/proxy-egress-test.js
 *      NEXUS_BROWSER_E2E=1 node tests/proxy-egress-test.js
 */

const net = require('node:net');
const http = require('node:http');

const engine = require('../lib/scripts/engine');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}

/**
 * RFC 1928 server: CONNECT only, no auth. Every tunnel is opened to
 * `127.0.0.1:forwardPort`, whatever host:port the client asked for.
 */
function startSocks(forwardPort) {
  const state = { connects: [], clients: 0 };
  const server = net.createServer((socket) => {
    state.clients += 1;
    let stage = 'greeting';
    let buffer = Buffer.alloc(0);
    socket.on('error', () => { /* clients hang up after the run */ });
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      step();
    });

    function step() {
      if (stage === 'greeting') {
        if (buffer.length < 2) return;
        const count = buffer[1];
        if (buffer.length < 2 + count) return;
        buffer = buffer.subarray(2 + count);
        socket.write(Buffer.from([0x05, 0x00]));
        stage = 'request';
        step();
        return;
      }
      if (stage !== 'request') return;
      if (buffer.length < 5) return;
      const atyp = buffer[3];
      let host;
      let offset;
      if (atyp === 0x01) {
        if (buffer.length < 8) return;
        host = [...buffer.subarray(4, 8)].join('.');
        offset = 8;
      } else if (atyp === 0x03) {
        const len = buffer[4];
        if (buffer.length < 5 + len + 2) return;
        host = buffer.subarray(5, 5 + len).toString('utf8');
        offset = 5 + len;
      } else {
        socket.end(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        return;
      }
      const port = buffer.readUInt16BE(offset);
      buffer = buffer.subarray(offset + 2);
      state.connects.push({ host, port });
      const upstream = net.connect({ host: '127.0.0.1', port: forwardPort }, () => {
        socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        if (buffer.length) upstream.write(buffer);
        buffer = Buffer.alloc(0);
        socket.pipe(upstream);
        upstream.pipe(socket);
      });
      upstream.on('error', () => socket.destroy());
      stage = 'tunnel';
    }
  });
  return { server, state };
}

function startHttp(label) {
  const state = { hits: 0, paths: [] };
  const server = http.createServer((req, res) => {
    state.hits += 1;
    state.paths.push(req.url);
    res.writeHead(200, { 'content-type': 'text/plain', 'x-listener': label });
    res.end('ok');
  });
  return { server, state };
}

const TEMPLATE = {
  id: 'egress-probe',
  name: 'egress probe',
  severity: 'Low',
  category: 'Recon',
  params: [],
  async run(ctx) {
    await ctx.http(ctx.target);
    await ctx.burst([ctx.target, ctx.target]);
  },
};

async function main() {
  const decoy = startHttp('decoy');
  const lab = startHttp('lab');
  const decoyPort = await listen(decoy.server);
  const labPort = await listen(lab.server);
  const socks = startSocks(labPort);
  const socksPort = await listen(socks.server);

  const result = await engine.runTemplate(TEMPLATE, {
    target: `http://127.0.0.1:${decoyPort}/probe?id=1`,
    proxy: `socks5://127.0.0.1:${socksPort}`,
    maxRequests: 5,
    timeoutMs: 4000,
    runTimeoutMs: 15_000,
  });

  check('the engine run completed without findings', Array.isArray(result.findings) && result.findings.length === 0,
    `${result.findings ? result.findings.length : 'no'} finding(s)`);
  check('the plain request and the burst both reached the lab through SOCKS',
    lab.state.hits >= 3, `lab hits=${lab.state.hits}`);
  check('no request escaped to the decoy port',
    decoy.state.hits === 0, `decoy hits=${decoy.state.hits}`);
  check('the SOCKS server saw one CONNECT per path',
    socks.state.connects.length >= 2, `${socks.state.connects.length} connect(s)`);
  check('the tunnel asked for the decoy endpoint, not the lab',
    socks.state.connects.every((c) => c.port === decoyPort),
    socks.state.connects.map((c) => `${c.host}:${c.port}`).join(',') || 'none');
  check('every request arrived at the lab', lab.state.paths.every((p) => p.startsWith('/probe')),
    lab.state.paths.join(','));

  /* ------------------------------------------------------------ browser */
  if (process.env.NEXUS_BROWSER_E2E === '1') {
    const launcher = require('../lib/browser');
    const before = { lab: lab.state.hits, decoy: decoy.state.hits };
    let browser = null;
    try {
      const started = await launcher.launch({
        proxy: `socks5://127.0.0.1:${socksPort}`,
        context: {
          args: [
            '--disable-blink-features=AutomationControlled',
            '--no-sandbox',
            /* Chromium bypasses loopback proxies by default; this removes the
               implicit bypass so the request actually goes through SOCKS. */
            '--proxy-bypass-list=<-loopback>',
          ],
        },
      });
      if (started.error) throw new Error(started.error);
      browser = started.browser;
      const context = await browser.newContext();
      const page = await context.newPage();
      await page.goto(`http://127.0.0.1:${decoyPort}/browser`, { waitUntil: 'domcontentloaded', timeout: 20_000 });
      await page.waitForTimeout(500);
      await browser.close();
      browser = null;
      check('the browser reached the lab through SOCKS',
        lab.state.hits > before.lab, `lab ${before.lab} -> ${lab.state.hits}`);
      check('the browser did not escape the proxy',
        decoy.state.hits === before.decoy, `decoy ${before.decoy} -> ${decoy.state.hits}`);
    } catch (err) {
      if (browser) await browser.close().catch(() => {});
      check('the browser launched and navigated through SOCKS', false, String(err.message || err).slice(0, 200));
    }
  } else {
    console.log('  SKIP  browser egress (set NEXUS_BROWSER_E2E=1 to run it)');
  }

  socks.server.close();
  decoy.server.close();
  lab.server.close();

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
}

main().catch((err) => {
  console.error(err.stack || err.message);
  process.exit(1);
});
