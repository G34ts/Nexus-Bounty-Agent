'use strict';

/**
 * Mock Burp MCP server.
 *
 * Speaks the same wire format and the same tool names as Burp's official MCP
 * Server extension (PortSwigger/mcp-server): an SSE stream at /sse that
 * advertises a POST endpoint, then JSON-RPC 2.0 over that endpoint with replies
 * delivered on the stream. Tool names are the snake_case of the Kotlin parameter
 * classes, because that is how the extension derives them.
 *
 * Used by tests/burp-test.js so the bridge and the three feature wrappers
 * (proxy history, Repeater, Intruder) are exercised without Burp installed.
 */

const http = require('node:http');

const TOOLS = [
  { name: 'get_proxy_http_history', description: 'Displays items within the proxy HTTP history', inputSchema: { type: 'object', properties: { count: { type: 'number' }, offset: { type: 'number' } } } },
  { name: 'get_proxy_http_history_regex', description: 'Displays items matching a regex within the proxy HTTP history', inputSchema: { type: 'object', properties: { regex: { type: 'string' }, count: { type: 'number' }, offset: { type: 'number' } } } },
  { name: 'get_proxy_websocket_history', description: 'Displays items within the proxy WebSocket history', inputSchema: { type: 'object' } },
  { name: 'set_proxy_intercept_state', description: 'Enables or disables Burp Proxy Intercept', inputSchema: { type: 'object', properties: { intercepting: { type: 'boolean' } } } },
  { name: 'create_repeater_tab', description: 'Creates an HTTP/1.1 Repeater tab', inputSchema: { type: 'object' } },
  { name: 'create_repeater_tab_http2', description: 'Creates an HTTP/2 Repeater tab', inputSchema: { type: 'object' } },
  { name: 'send_to_intruder', description: 'Sends an HTTP request to Intruder', inputSchema: { type: 'object' } },
  { name: 'send_http1_request', description: 'Issues an HTTP/1.1 request and returns the response', inputSchema: { type: 'object' } },
  { name: 'url_encode', description: 'URL encodes the input string', inputSchema: { type: 'object', properties: { content: { type: 'string' } } } },
];

const HISTORY = [
  { method: 'GET', url: 'http://192.168.3.2/login.php', statusCode: 200, mimeType: 'HTML', host: '192.168.3.2', raw: 'GET /login.php HTTP/1.1\r\nHost: 192.168.3.2\r\n\r\n' },
  { method: 'POST', url: 'http://192.168.3.2/login.php', statusCode: 302, mimeType: 'HTML', host: '192.168.3.2', raw: 'POST /login.php HTTP/1.1\r\nHost: 192.168.3.2\r\n\r\nusername=admin' },
  { method: 'GET', url: 'http://192.168.3.2/vulnerabilities/xss_r/?name=hello', statusCode: 200, mimeType: 'HTML', host: '192.168.3.2' },
  { method: 'GET', url: 'http://192.168.3.2/config/', statusCode: 200, mimeType: 'HTML', host: '192.168.3.2' },
];

function start({ port = 0 } = {}) {
  const streams = new Set();
  const calls = [];   // every tools/call the bridge made, for assertions
  const state = { intercepting: false, repeater: [], intruder: [], sent: [] };

  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');

    if (req.method === 'GET' && url.pathname === '/__calls') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ calls, state }));
      return;
    }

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
            calls.push({ name, args });
            if (!TOOLS.some((tool) => tool.name === name)) {
              reply(null, { code: -32601, message: `unknown tool: ${name}` });
              break;
            }
            const text = (value) => reply({ content: [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value) }] });

            if (name === 'get_proxy_http_history') {
              text(HISTORY.slice(args.offset || 0, (args.offset || 0) + (args.count || 50)));
              break;
            }
            if (name === 'get_proxy_http_history_regex') {
              let re;
              try { re = new RegExp(args.regex, 'i'); } catch (_) {
                reply(null, { code: -32602, message: 'bad regex' });
                break;
              }
              text(HISTORY.filter((row) => re.test(row.url)));
              break;
            }
            if (name === 'set_proxy_intercept_state') {
              state.intercepting = Boolean(args.intercepting);
              text(`Proxy intercept ${state.intercepting ? 'enabled' : 'disabled'}`);
              break;
            }
            if (name === 'create_repeater_tab' || name === 'create_repeater_tab_http2') {
              state.repeater.push({ tool: name, tabName: args.tabName || null, host: args.targetHostname, port: args.targetPort, https: args.usesHttps, content: args.content });
              text({ ok: true, tab: args.tabName || '(unnamed)' });
              break;
            }
            if (name === 'send_to_intruder') {
              state.intruder.push({ tabName: args.tabName || null, host: args.targetHostname, port: args.targetPort, https: args.usesHttps, content: args.content });
              text({ ok: true, queued: true });
              break;
            }
            if (name === 'send_http1_request') {
              state.sent.push(args);
              text('HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok');
              break;
            }
            text(`mock:${name}`);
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
        base: `http://127.0.0.1:${actual}`,
        state,
        calls,
        close: () => new Promise((done) => {
          for (const stream of streams) stream.end();
          server.close(done);
        }),
      });
    });
  });
}

module.exports = { start, TOOLS, HISTORY };

if (require.main === module) {
  start({ port: Number(process.env.PORT) || 9876 }).then((srv) => {
    console.log(`mock burp mcp on ${srv.url}`);
  });
}