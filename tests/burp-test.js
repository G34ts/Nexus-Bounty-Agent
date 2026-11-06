'use strict';
/**
 * Burp bridge tests.
 *
 * Burp is not installed on every box, so the transport and the three feature
 * wrappers are exercised against the mock MCP server, which uses the extension's
 * real tool names and wire format. Covers: handshake, capability discovery,
 * proxy history (+regex), Repeater, Intruder, intercept, and the unconfigured path.
 */

const assert = require('node:assert');
const { BurpBridge, capabilities, parseHistory, TOOLS } = require('../lib/burp');
const mock = require('./mocks/mock-burp-mcp');

let passed = 0;
let failed = 0;

async function check(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.log(`  FAIL  ${name} -> ${err.message}`);
  }
}

(async () => {
  const srv = await mock.start();

  await check('unconfigured bridge reports the reason and fails closed', async () => {
    const bridge = new BurpBridge({ configured: false });
    assert.equal(bridge.status().configured, false);
    await assert.rejects(() => bridge.connect(), (err) => err.code === 'NOT_CONFIGURED');
  });

  const bridge = new BurpBridge({ url: srv.url, configured: true }, 5000);

  await check('connects, discovers the endpoint, initialises', async () => {
    const status = await bridge.connect();
    assert.equal(status.connected, true);
    assert.equal(status.transport, 'sse');
    assert.equal(status.server.name, 'mock-burp');
  });

  await check('capabilities are derived from the advertised tool names', async () => {
    const tools = await bridge.listTools();
    const caps = capabilities(tools);
    assert.equal(caps.proxy.available, true);
    assert.equal(caps.proxy.history, true);
    assert.equal(caps.proxy.intercept, true);
    assert.equal(caps.repeater.available, true);
    assert.equal(caps.intruder.available, true);
    // a capability the mock does not advertise must read as false, not guessed
    const sparse = capabilities([{ name: TOOLS.proxy.history }]);
    assert.equal(sparse.proxy.available, true);
    assert.equal(sparse.repeater.available, false);
    assert.equal(sparse.intruder.available, false);
  });

  await check('proxy history returns parsed rows', async () => {
    const result = await bridge.callTool(TOOLS.proxy.history, { count: 10, offset: 0 });
    const rows = parseHistory(result);
    assert.equal(rows.length, 4);
    assert.equal(rows[0].url, 'http://192.168.3.2/login.php');
    assert.equal(rows[0].statusCode, 200);
  });

  await check('proxy history honours offset and count', async () => {
    const result = await bridge.callTool(TOOLS.proxy.history, { count: 2, offset: 2 });
    const rows = parseHistory(result);
    assert.equal(rows.length, 2);
    assert.ok(rows[0].url.includes('xss_r'));
  });

  await check('proxy history regex filters server-side', async () => {
    const result = await bridge.callTool(TOOLS.proxy.historyRegex, { regex: 'login', count: 10, offset: 0 });
    const rows = parseHistory(result);
    assert.equal(rows.length, 2);
    assert.ok(rows.every((row) => row.url.includes('login')));
  });

  await check('a bad regex surfaces as a JSON-RPC error', async () => {
    await assert.rejects(
      () => bridge.callTool(TOOLS.proxy.historyRegex, { regex: '[unclosed', count: 5, offset: 0 }),
      (err) => /bad regex/.test(err.message)
    );
  });

  await check('intercept toggles through to Burp', async () => {
    await bridge.callTool(TOOLS.proxy.intercept, { intercepting: true });
    assert.equal(srv.state.intercepting, true);
    await bridge.callTool(TOOLS.proxy.intercept, { intercepting: false });
    assert.equal(srv.state.intercepting, false);
  });

  await check('Repeater receives the raw request verbatim', async () => {
    const raw = 'GET /vulnerabilities/xss_r/?name=<script> HTTP/1.1\r\nHost: 192.168.3.2\r\nCookie: PHPSESSID=abc\r\n\r\n';
    await bridge.callTool(TOOLS.repeater.http1, {
      content: raw, targetHostname: '192.168.3.2', targetPort: 80, usesHttps: false, tabName: 'nexus-xss',
    });
    const tab = srv.state.repeater.at(-1);
    assert.equal(tab.tabName, 'nexus-xss');
    assert.equal(tab.content, raw);
    assert.equal(tab.host, '192.168.3.2');
    assert.equal(tab.port, 80);
  });

  await check('Intruder receives the same request shape', async () => {
    const raw = 'POST /login.php HTTP/1.1\r\nHost: 192.168.3.2\r\n\r\nusername=§admin§&password=password';
    await bridge.callTool(TOOLS.intruder.send, {
      content: raw, targetHostname: '192.168.3.2', targetPort: 80, usesHttps: false, tabName: 'nexus-login',
    });
    const job = srv.state.intruder.at(-1);
    assert.equal(job.tabName, 'nexus-login');
    assert.ok(job.content.includes('§admin§'));
  });

  await check('an unknown tool is rejected, not silently ignored', async () => {
    await assert.rejects(() => bridge.callTool('burp_does_not_exist', {}), (err) => /unknown tool/.test(err.message));
  });

  await check('an empty tool name fails before touching the wire', async () => {
    await assert.rejects(() => bridge.callTool('', {}), (err) => err.code === 'BAD_REQUEST');
  });

  await check('tool list is cached until an explicit refresh', async () => {
    const first = await bridge.listTools();
    const second = await bridge.listTools();
    assert.strictEqual(first, second);
    const refreshed = await bridge.listTools({ refresh: true });
    assert.notStrictEqual(first, refreshed);
  });

  await check('history parsing tolerates a plain-text block', async () => {
    const rows = parseHistory({ content: [{ type: 'text', text: 'HTTP history access denied by Burp Suite' }] });
    assert.equal(rows.length, 1);
    assert.ok(rows[0].raw.includes('denied'));
  });

  bridge.close();
  await srv.close();

  console.log(`\n  ${passed} passed, ${failed} failed`);
  process.exitCode = failed ? 1 : 0;
})().catch((err) => {
  console.error('  harness error:', err);
  process.exit(1);
});