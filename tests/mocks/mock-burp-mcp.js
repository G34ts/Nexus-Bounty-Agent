'use strict';

/**
 * Mock Burp MCP server.
 *
 * Speaks the same wire format as Burp's official MCP Server extension: an SSE
 * stream at /sse that advertises a POST endpoint, then JSON-RPC 2.0 over that
 * endpoint with replies delivered on the stream. Used by tests/burp-test.js so
 * the bridge is exercised end to end without Burp installed.
 */

const http = require('node:http');

const TOOLS = [
  {
    name: 'burp_get_proxy_history',
    description: 'Return recent proxy history entries',
    inputSchema: { type: 'object', properties: { limit: { type: 'number' } } },
  },
  {
    name: 'burp_get_sitemap',
    description: 'Return the target sitemap',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'burp_get_scanner_issues',
    description: 'Return scanner issues',
    inputSchema: { type: 'object', properties: { severity: { type: 'string' } } },
  },
  {
    name: 'burp_send_to_repeater',
    description: 'Send a raw request to Repeater',
    inputSchema: { type: 'object', properties: { request: { type: 'string' } } },
  },
];

function start({ port = 0 } = {}) {
  const streams = new Set();

  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');

    if (req.method === 'GET' && url.pathname === '/sse') {
      res.writeHead(200, {
        'content-type': 'text/event-stream',
        'cache-control': 'no-cache',
        connection: 'keep-alive',
      });
      streams.add(res);
      res.write(`event: endpoint\ndata: /messages?sessionId=${streams.size}\n\n`);
      req.on('close', () => streams.delete(res));
      return;
    }

    if (req.method === 'POST' && url.pathname === '/messages') {
      let body = '';
      req.on('data', (chunk) => { body += chunk; });
      req.on('end', () => {
        let msg;
        try { msg = JSON.parse(body); } catch (_) {
          res.writeHead(400).end('bad json');
          return;
        }
        res.writeHead(202).end('accepted');

        const reply = (result, error) => {
          const frame = { jsonrpc: '2.0', id: msg.id };
          if (error) frame.error = error; else frame.result = result;
          const payload = `event: message\ndata: ${JSON.stringify(frame)}\n\n`;
          for (const stream of streams) stream.write(payload);
        };

        if (msg.id == null) return; // notification

        switch (msg.method) {
          case 'initialize':
            reply({ protocolVersion: '2024-11-05', serverInfo: { name: 'mock-burp', version: '1.0.0' }, capabilities: { tools: {} } });
            break;
          case 'tools/list':
            reply({ tools: TOOLS });
            break;
          case 'tools/call': {
            const name = msg.params?.name;
            const args = msg.params?.arguments || {};
            if (!TOOLS.some((tool) => tool.name === name)) {
              reply(null, { code: -32601, message: `unknown tool: ${name}` });
              break;
            }
            if (name === 'burp_get_proxy_history') {
              reply({
                content: [{
                  type: 'text',
                  text: JSON.stringify([
                    { method: 'GET', url: 'http://192.168.3.2/login.php', status: 200 },
                    { method: 'POST', url: 'http://192.168.3.2/vulnerabilities/xss_r/', status: 200, blocked: true },
                  ].slice(0, args.limit || 10)),
                }],
              });
              break;
            }
            if (name === 'burp_get_scanner_issues') {
              reply({ content: [{ type: 'text', text: JSON.stringify([{ severity: 'medium', name: 'Directory listing' }]) }] });
              break;
            }
            reply({ content: [{ type: 'text', text: `mock:${name}` }] });
            break;
          }
          default:
            reply(null, { code: -32601, message: `unknown method: ${msg.method}` });
        }
      });
      return;
    }

    res.writeHead(404).end('not found');
  });

  return new Promise((resolve) => {
    server.listen(port, '127.0.0.1', () => {
      const actual = server.address().port;
      resolve({
        port: actual,
        url: `http://127.0.0.1:${actual}/sse`,
        close: () => new Promise((done) => {
          for (const stream of streams) stream.end();
          server.close(done);
        }),
      });
    });
  });
}

module.exports = { start, TOOLS };

if (require.main === module) {
  start({ port: Number(process.env.PORT) || 9876 }).then((srv) => {
    console.log(`mock burp mcp on ${srv.url}`);
  });
}