'use strict';
/**
 * Burp bridge tests.
 *
 * Burp is not installed on every box, so the transport is exercised against the
 * mock MCP server (same SSE + JSON-RPC wire format as the official extension).
 * The point is to prove the client half: handshake, endpoint discovery, tool
 * listing, tool invocation, error propagation and the unconfigured path.
 */

const assert = require('node:assert');
const { BurpBridge } = require('../lib/burp');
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
    const status = bridge.status();
    assert.equal(status.configured, false);
    await assert.rejects(() => bridge.connect(), (err) => err.code === 'NOT_CONFIGURED');
  });

  const bridge = new BurpBridge({ url: srv.url, configured: true }, 5000);

  await check('connects, discovers endpoint, initialises', async () => {
    const status = await bridge.connect();
    assert.equal(status.connected, true);
    assert.equal(status.transport, 'sse');
    assert.equal(status.server.name, 'mock-burp');
  });

  await check('lists the tools Burp advertises', async () => {
    const tools = await bridge.listTools();
    assert.equal(tools.length, 4);
    assert.ok(tools.some((tool) => tool.name === 'burp_get_scanner_issues'));
  });

  await check('calls a tool and returns its content', async () => {
    const result = await bridge.callTool('burp_get_proxy_history', { limit: 2 });
    const rows = JSON.parse(result.content[0].text);
    assert.equal(rows.length, 2);
    assert.equal(rows[0].url, 'http://192.168.3.2/login.php');
  });

  await check('propagates a JSON-RPC error from the server', async () => {
    await assert.rejects(
      () => bridge.callTool('burp_does_not_exist', {}),
      (err) => /unknown tool/.test(err.message)
    );
  });

  await check('rejects an empty tool name before touching the wire', async () => {
    await assert.rejects(() => bridge.callTool('', {}), (err) => err.code === 'BAD_REQUEST');
  });

  await check('caches the tool list until refresh', async () => {
    const first = await bridge.listTools();
    const second = await bridge.listTools();
    assert.strictEqual(first, second);
    const refreshed = await bridge.listTools({ refresh: true });
    assert.notStrictEqual(first, refreshed);
  });

  bridge.close();
  await srv.close();

  console.log(`\n  ${passed} passed, ${failed} failed`);
  process.exitCode = failed ? 1 : 0;
})().catch((err) => {
  console.error('  harness error:', err);
  process.exit(1);
});