'use strict';

/**
 * Burp Suite bridge.
 *
 * Burp does not expose a plain REST API in the Community/Professional desktop
 * build; the supported automation surface is the official MCP Server extension
 * (BApp), which speaks JSON-RPC 2.0 over Server-Sent Events. Everything Burp can
 * do from a client — proxy history, sitemap, scanner issues, Repeater, Intruder,
 * sending requests — is published there as a tool, so this module is an MCP
 * client and nothing more: whatever Burp advertises, /api/burp/tools lists and
 * /api/burp/call can invoke.
 *
 * Two transports are supported:
 *   sse    GET <url> -> event stream, POST back to the advertised endpoint
 *          (this is how the Burp extension works: http://127.0.0.1:9876/sse)
 *   stdio  spawn a command and speak newline-delimited JSON-RPC (useful for a
 *          wrapper, a proxy, or the mock in tests/burp-test.js)
 *
 * Configuration, in order of precedence:
 *   BURP_MCP_URL / BURP_MCP_CMD environment variables
 *   config/burp.json  { "url": "http://127.0.0.1:9876/sse" }  or  { "cmd": "..." , "args": [] }
 */

const { spawn } = require('node:child_process');
const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');

const DEFAULT_TIMEOUT = 20_000;
const CONFIG_PATH = path.join(__dirname, '..', 'config', 'burp.json');

function loadConfig() {
  let file = {};
  try {
    file = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
  } catch (_) {
    file = {};
  }
  const url = process.env.BURP_MCP_URL || file.url || '';
  const cmd = process.env.BURP_MCP_CMD || file.cmd || '';
  const args = Array.isArray(file.args) ? file.args : [];
  return {
    url: String(url),
    cmd: String(cmd),
    args,
    features: file.features || null,
    source: fs.existsSync(CONFIG_PATH) ? path.relative(path.join(__dirname, '..'), CONFIG_PATH) : null,
    configured: Boolean(url || cmd),
  };
}

/* ------------------------------------------------------------------ transport */

class SseTransport {
  constructor(url, timeout) {
    this.url = url;
    this.timeout = timeout;
    this.res = null;
    this.endpoint = null;
    this.pending = new Map();
    this.nextId = 1;
    this.buffer = '';
    this.event = '';
    this.closed = false;
    this.ready = null;
  }

  _request(target, method, body) {
    return new Promise((resolve, reject) => {
      const lib = target.startsWith('https:') ? https : http;
      const req = lib.request(target, {
        method,
        headers: body
          ? { 'content-type': 'application/json', accept: 'application/json, text/event-stream' }
          : { accept: 'text/event-stream' },
      }, (res) => resolve(res));
      req.on('error', reject);
      if (body) req.write(body);
      req.end();
    });
  }

  connect() {
    if (this.ready) return this.ready;
    this.ready = new Promise((resolve, reject) => {
      const lib = this.url.startsWith('https:') ? https : http;
      const req = lib.get(this.url, { headers: { accept: 'text/event-stream' } }, (res) => {
        if (res.statusCode !== 200) {
          reject(new Error(`SSE handshake failed: HTTP ${res.statusCode}`));
          res.resume();
          return;
        }
        this.res = res;
        res.setEncoding('utf8');
        res.on('data', (chunk) => this._onData(chunk));
        res.on('end', () => this._failAll(new Error('SSE stream closed')));
        res.on('error', (err) => this._failAll(err));
        resolve(); // headers arrived: the stream is open, endpoint follows
      });
      req.on('error', reject);
    });
    return this.ready;
  }

  _onData(chunk) {
    this.buffer += chunk;
    let index;
    while ((index = this.buffer.indexOf('\n')) >= 0) {
      const line = this.buffer.slice(0, index).replace(/\r$/, '');
      this.buffer = this.buffer.slice(index + 1);
      if (line === '') {
        this._dispatch();
        this.event = '';
        continue;
      }
      if (line.startsWith('event:')) this.event = line.slice(6).trim();
      else if (line.startsWith('data:')) {
        const data = line.slice(5).trim();
        if (this.event === 'endpoint' || (!this.event && data.startsWith('/'))) {
          this.endpoint = new URL(data, this.url).toString();
        } else if (this.event === 'message' || this.event === '') {
          this._onMessage(data);
        }
      }
    }
  }

  _dispatch() {
    /* endpoint is consumed by _ensureEndpoint; nothing to fire here */
  }

  _onMessage(raw) {
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch (_) {
      return;
    }
    if (msg.id != null && this.pending.has(msg.id)) {
      const { resolve, reject, timer } = this.pending.get(msg.id);
      clearTimeout(timer);
      this.pending.delete(msg.id);
      if (msg.error) reject(Object.assign(new Error(msg.error.message || 'MCP error'), { code: msg.error.code, data: msg.error.data }));
      else resolve(msg.result);
      return;
    }
    if (typeof this.onNotification === 'function' && msg.method) this.onNotification(msg);
  }

  _failAll(err) {
    for (const { reject, timer } of this.pending.values()) {
      clearTimeout(timer);
      reject(err);
    }
    this.pending.clear();
  }

  async _ensureEndpoint() {
    if (this.endpoint) return;
    const deadline = Date.now() + this.timeout;
    while (!this.endpoint) {
      if (Date.now() > deadline) throw new Error('MCP endpoint not advertised by server');
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
  }

  async request(method, params) {
    await this._ensureEndpoint();
    const id = this.nextId++;
    const payload = JSON.stringify({ jsonrpc: '2.0', id, method, params: params || {} });
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP request timed out: ${method}`));
      }, this.timeout);
      this.pending.set(id, { resolve, reject, timer });
      this._request(this.endpoint, 'POST', payload)
        .then((res) => {
          res.resume();
          if (res.statusCode >= 300) {
            clearTimeout(timer);
            this.pending.delete(id);
            reject(new Error(`MCP POST failed: HTTP ${res.statusCode}`));
          }
        })
        .catch((err) => {
          clearTimeout(timer);
          this.pending.delete(id);
          reject(err);
        });
    });
  }

  notify(method, params) {
    const payload = JSON.stringify({ jsonrpc: '2.0', method, params: params || {} });
    this._request(this.endpoint, 'POST', payload).then((res) => res.resume()).catch(() => {});
  }

  close() {
    this.closed = true;
    try { this.res?.destroy(); } catch (_) { /* already gone */ }
  }
}

class StdioTransport {
  constructor(cmd, args, timeout) {
    this.cmd = cmd;
    this.args = args || [];
    this.timeout = timeout;
    this.child = null;
    this.pending = new Map();
    this.nextId = 1;
    this.buffer = '';
  }

  connect() {
    this.child = spawn(this.cmd, this.args, { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    this.child.stdout.setEncoding('utf8');
    this.child.stdout.on('data', (chunk) => this._onData(chunk));
    this.child.on('error', (err) => this._failAll(err));
    this.child.on('exit', (code) => this._failAll(new Error(`MCP process exited with code ${code}`)));
    return Promise.resolve();
  }

  _onData(chunk) {
    this.buffer += chunk;
    let index;
    while ((index = this.buffer.indexOf('\n')) >= 0) {
      const line = this.buffer.slice(0, index).trim();
      this.buffer = this.buffer.slice(index + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch (_) { continue; }
      if (msg.id != null && this.pending.has(msg.id)) {
        const { resolve, reject, timer } = this.pending.get(msg.id);
        clearTimeout(timer);
        this.pending.delete(msg.id);
        if (msg.error) reject(Object.assign(new Error(msg.error.message || 'MCP error'), { code: msg.error.code }));
        else resolve(msg.result);
      }
    }
  }

  _failAll(err) {
    for (const { reject, timer } of this.pending.values()) {
      clearTimeout(timer);
      reject(err);
    }
    this.pending.clear();
  }

  request(method, params) {
    const id = this.nextId++;
    const payload = JSON.stringify({ jsonrpc: '2.0', id, method, params: params || {} }) + '\n';
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP request timed out: ${method}`));
      }, this.timeout);
      this.pending.set(id, { resolve, reject, timer });
      this.child.stdin.write(payload);
    });
  }

  notify(method, params) {
    try {
      this.child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params: params || {} }) + '\n');
    } catch (_) { /* process gone */ }
  }

  close() {
    try { this.child?.kill(); } catch (_) { /* already gone */ }
  }
}

/* --------------------------------------------------------------------- bridge */

class BurpBridge {
  constructor(config, timeout = DEFAULT_TIMEOUT) {
    this.config = config || loadConfig();
    this.timeout = timeout;
    this.transport = null;
    this.connected = false;
    this.serverInfo = null;
    this.toolsCache = null;
    this.lastError = null;
  }

  status() {
    return {
      configured: Boolean(this.config.configured),
      transport: this.config.url ? 'sse' : (this.config.cmd ? 'stdio' : null),
      endpoint: this.config.url || this.config.cmd || null,
      connected: this.connected,
      server: this.serverInfo,
      tools: this.toolsCache ? this.toolsCache.length : 0,
      lastError: this.lastError,
    };
  }

  async connect() {
    if (this.connected) return this.status();
    if (!this.config.configured) {
      const err = new Error('Burp MCP is not configured: set BURP_MCP_URL (http://127.0.0.1:9876/sse) or config/burp.json');
      err.code = 'NOT_CONFIGURED';
      throw err;
    }
    this.transport = this.config.url
      ? new SseTransport(this.config.url, this.timeout)
      : new StdioTransport(this.config.cmd, this.config.args, this.timeout);

    try {
      await this.transport.connect();
      const init = await this.transport.request('initialize', {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'nexus-bounty-agent', version: '0.6.0' },
      });
      this.transport.notify('notifications/initialized', {});
      this.serverInfo = init?.serverInfo || null;
      this.connected = true;
      this.lastError = null;
      return this.status();
    } catch (err) {
      this.lastError = err.message;
      this.close();
      throw err;
    }
  }

  async listTools({ refresh = false } = {}) {
    if (this.toolsCache && !refresh) return this.toolsCache;
    await this.connect();
    const result = await this.transport.request('tools/list', {});
    this.toolsCache = Array.isArray(result?.tools) ? result.tools : [];
    return this.toolsCache;
  }

  async callTool(name, args = {}) {
    if (!name) {
      const err = new Error('tool name is required');
      err.code = 'BAD_REQUEST';
      throw err;
    }
    await this.connect();
    return this.transport.request('tools/call', { name, arguments: args });
  }

  close() {
    this.transport?.close();
    this.transport = null;
    this.connected = false;
  }
}

/* --------------------------------------------------------------- tool contract
   PortSwigger's MCP extension derives each tool name from its Kotlin parameter
   class (McpTool.kt: I::class.simpleName.toLowerSnakeCase()), so these are stable:
     SendHttp1Request          -> send_http1_request
     SendHttp2Request          -> send_http2_request
     CreateRepeaterTab         -> create_repeater_tab
     CreateRepeaterTabHttp2    -> create_repeater_tab_http2
     SendToIntruder            -> send_to_intruder
     GetProxyHttpHistory       -> get_proxy_http_history
     GetProxyHttpHistoryRegex  -> get_proxy_http_history_regex
     GetProxyWebsocketHistory  -> get_proxy_websocket_history
   Verified against PortSwigger/mcp-server at the commit pinned in ASSETS.md.

   The three features the console exposes map onto them like this:
     Proxy     history (paginated + regex) and intercept on/off
     Repeater  create a tab from a raw request, so a candidate is one click from
               a human editing it
     Intruder  hand a request over for payload-position work
--------------------------------------------------------------------------- */

const TOOLS = {
  proxy: {
    history: 'get_proxy_http_history',
    historyRegex: 'get_proxy_http_history_regex',
    websocketHistory: 'get_proxy_websocket_history',
    intercept: 'set_proxy_intercept_state',
  },
  repeater: {
    http1: 'create_repeater_tab',
    http2: 'create_repeater_tab_http2',
    send: 'send_http1_request',
  },
  intruder: {
    send: 'send_to_intruder',
  },
  utility: {
    urlEncode: 'url_encode',
    urlDecode: 'url_decode',
    base64Encode: 'base64_encode',
    base64Decode: 'base64_decode',
  },
};

/**
 * Which of the three features are actually available, given what Burp reported.
 * A missing tool is reported as available:false with the reason, never silently
 * assumed to work.
 */
function capabilities(tools) {
  const names = new Set((tools || []).map((tool) => tool.name));
  const has = (name) => names.has(name);
  const pick = (group) => Object.entries(group).reduce((acc, [key, name]) => {
    acc[key] = has(name);
    return acc;
  }, {});
  return {
    proxy: { ...pick(TOOLS.proxy), available: has(TOOLS.proxy.history) },
    repeater: { ...pick(TOOLS.repeater), available: has(TOOLS.repeater.http1) },
    intruder: { ...pick(TOOLS.intruder), available: has(TOOLS.intruder.send) },
    utility: pick(TOOLS.utility),
  };
}

/** Normalise the paginated history payload into rows the UI can render. */
function parseHistory(result) {
  const blocks = Array.isArray(result?.content) ? result.content : [];
  const rows = [];
  for (const block of blocks) {
    if (block.type !== 'text' || typeof block.text !== 'string') continue;
    const text = block.text.trim();
    if (!text) continue;
    // The extension returns one JSON object per block, or a JSON array.
    try {
      const parsed = JSON.parse(text);
      if (Array.isArray(parsed)) rows.push(...parsed);
      else rows.push(parsed);
      continue;
    } catch (_) {
      rows.push({ raw: text });
    }
  }
  return rows;
}

/** One shared bridge per process: the socket/child is expensive to rebuild. */
let shared = null;
function bridge() {
  const config = loadConfig();
  if (!shared || JSON.stringify(shared.config) !== JSON.stringify(config)) {
    shared?.close();
    shared = new BurpBridge(config);
  }
  return shared;
}

module.exports = {
  BurpBridge, bridge, loadConfig, SseTransport, StdioTransport, CONFIG_PATH,
  TOOLS, capabilities, parseHistory,
};