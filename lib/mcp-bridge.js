'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX MCP bridge
 * ---------------------------------------------------------------------------
 * A small, read-only MCP server that exposes Nexus's evidence ledger to an
 * external planner (ARTEX) over Streamable HTTP.
 *
 * Deliberately narrow:
 *   - nine read-only tools: scan list, findings, coverage, candidates, reconstruct,
 *     surface, target profile, finding repro, and verified payload pack
 *   - no start_scan, no review writes, no shell, no arbitrary URL fetch
 *   - Bearer token, timing-safe compare, session required after initialize
 *   - the transport is request/response JSON-RPC; SSE is not implemented
 *
 * The tool handlers live in server.js because they need the same ledger code
 * the console uses. This module owns the protocol, auth, sessions and audit,
 * so it can be tested without booting a target or a scan.
 */

const crypto = require('node:crypto');

const PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];
const DEFAULT_PROTOCOL = '2024-11-05';
const MAX_BODY_BYTES = 256 * 1024;
const SESSION_TTL_MS = 30 * 60 * 1000;
const MAX_SESSIONS = 100;
const MAX_CALLS = 50;
const DEFAULT_RATE_LIMIT = 120;

function rpcError(id, code, message) {
  return {
    jsonrpc: '2.0',
    id: id === undefined ? null : id,
    error: { code, message: String(message || 'error').slice(0, 500) },
  };
}

function bearer(header) {
  const match = /^Bearer\s+(.+)$/i.exec(String(header || ''));
  return match ? match[1].trim() : '';
}

function timingEqual(a, b) {
  const left = Buffer.from(String(a || ''));
  const right = Buffer.from(String(b || ''));
  if (!left.length || left.length !== right.length) return false;
  try {
    return crypto.timingSafeEqual(left, right);
  } catch (_) {
    return false;
  }
}

function pickProtocol(requested) {
  const value = String(requested || '');
  return PROTOCOL_VERSIONS.includes(value) ? value : DEFAULT_PROTOCOL;
}

function create({ token = null, version = '0.0.0', tools = [], now = Date.now, audit = () => {}, rateLimitPerMin = DEFAULT_RATE_LIMIT } = {}) {
  const defs = new Map();
  for (const tool of tools) {
    if (!tool || !tool.name || typeof tool.handler !== 'function') continue;
    defs.set(String(tool.name), tool);
  }

  const sessions = new Map();
  const calls = [];
  let rateWindow = 0;
  let rateCount = 0;

  function checkRateLimit() {
    const limit = Number(rateLimitPerMin);
    if (!Number.isFinite(limit) || limit <= 0) return true;
    const win = Math.floor(now() / 60000);
    if (win !== rateWindow) {
      rateWindow = win;
      rateCount = 1;
      return true;
    }
    rateCount += 1;
    return rateCount <= limit;
  }

  function closeSession(sessionId) {
    const sid = String(sessionId || '');
    if (!sid) return false;
    return sessions.delete(sid);
  }

  function prune() {
    const cutoff = now() - SESSION_TTL_MS;
    for (const [id, session] of sessions) {
      if (session.seen < cutoff) sessions.delete(id);
    }
    while (sessions.size >= MAX_SESSIONS) {
      const oldest = [...sessions.entries()].sort((a, b) => a[1].seen - b[1].seen)[0];
      if (!oldest) break;
      sessions.delete(oldest[0]);
    }
  }

  function record(entry) {
    calls.unshift(entry);
    if (calls.length > MAX_CALLS) calls.length = MAX_CALLS;
    try {
      audit('mcp.tool', {
        tool: entry.tool,
        scanId: entry.scanId,
        ok: entry.ok,
        ms: entry.ms,
      });
    } catch (_) { /* audit is best effort; never fail a tool call on it */ }
  }

  function status() {
    prune();
    return {
      enabled: Boolean(token),
      protocol: DEFAULT_PROTOCOL,
      protocols: PROTOCOL_VERSIONS.slice(),
      sessions: sessions.size,
      tools: [...defs.values()].map((tool) => ({
        name: tool.name,
        description: tool.description || '',
        readOnly: tool.readOnly !== false,
        inputSchema: tool.inputSchema || { type: 'object', properties: {} },
      })),
      calls: calls.slice(0, 20),
      maxBodyBytes: MAX_BODY_BYTES,
    };
  }

  async function handle({ authorization = '', body = null, sessionId = '' } = {}) {
    if (!token) {
      return { status: 404, body: rpcError(null, -32000, 'ARTEX bridge is disabled: set ARTEX_BRIDGE_TOKEN') };
    }
    if (!timingEqual(bearer(authorization), token)) {
      return { status: 401, body: rpcError(null, -32001, 'unauthorized') };
    }
    if (!checkRateLimit()) {
      return {
        status: 429,
        headers: { 'Retry-After': '60' },
        body: rpcError(null, -32002, 'rate limit exceeded'),
      };
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return { status: 400, body: rpcError(null, -32600, 'invalid request') };
    }

    const hasId = Object.prototype.hasOwnProperty.call(body, 'id');
    const id = hasId ? body.id : null;
    const method = String(body.method || '');
    if (!method) return { status: 200, body: rpcError(id, -32600, 'missing method') };

    if (method === 'initialize') {
      prune();
      const sid = crypto.randomBytes(24).toString('hex');
      sessions.set(sid, { created: now(), seen: now() });
      return {
        status: 200,
        sessionId: sid,
        headers: { 'Mcp-Session-Id': sid },
        body: {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: pickProtocol(body.params && body.params.protocolVersion),
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: 'nexus-bounty-agent', version: String(version) },
          },
        },
      };
    }

    const sid = String(sessionId || '');
    if (method === 'notifications/initialized') {
      if (sid && sessions.has(sid)) sessions.get(sid).seen = now();
      return { status: 202, body: null };
    }

    if (!sid || !sessions.has(sid)) {
      return { status: 400, body: rpcError(id, -32000, 'initialize first') };
    }
    /* SESSION_TTL_MS is enforced on the request path, not only when a new
       session is created. prune() used to run on initialize/status alone, so a
       client that stopped calling kept a usable session for ever: the TTL was
       decorative and an abandoned token stayed live. A session past the cutoff
       is dropped and this request is refused, so the client re-initializes. */
    const session = sessions.get(sid);
    if (session.seen < now() - SESSION_TTL_MS) {
      sessions.delete(sid);
      return { status: 400, body: rpcError(id, -32000, 'session expired; initialize again') };
    }
    session.seen = now();

    if (!hasId && method.startsWith('notifications/')) {
      return { status: 202, body: null };
    }

    if (method === 'ping') {
      return { status: 200, body: { jsonrpc: '2.0', id, result: {} } };
    }

    if (method === 'tools/list') {
      return {
        status: 200,
        body: {
          jsonrpc: '2.0',
          id,
          result: {
            tools: [...defs.values()].map((tool) => ({
              name: tool.name,
              description: tool.description || '',
              inputSchema: tool.inputSchema || { type: 'object', properties: {} },
            })),
          },
        },
      };
    }

    if (method !== 'tools/call') {
      return { status: 200, body: rpcError(id, -32601, `method not found: ${method}`) };
    }

    const params = body.params && typeof body.params === 'object' ? body.params : {};
    const name = String(params.name || '');
    const tool = defs.get(name);
    if (!tool) {
      return { status: 200, body: rpcError(id, -32602, `unknown tool: ${name}`) };
    }

    const args = params.arguments && typeof params.arguments === 'object' ? params.arguments : {};
    const scanId = args.scanId ? String(args.scanId).slice(0, 160) : null;
    const ref = scanId
      || (args.findingId != null ? `finding:${String(args.findingId).slice(0, 40)}` : null)
      || (args.target ? `target:${String(args.target).slice(0, 100)}` : null)
      || (args.family ? `family:${String(args.family).slice(0, 60)}` : null);
    const started = now();
    try {
      const result = await tool.handler(args);
      record({ at: new Date(now()).toISOString(), tool: name, scanId, ref, ok: true, ms: now() - started });
      return {
        status: 200,
        body: {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(result) }],
            isError: false,
          },
        },
      };
    } catch (err) {
      const code = String(err && err.code || 'TOOL_ERROR').slice(0, 80);
      const detail = String(err && err.message || err || 'tool failed').slice(0, 500);
      record({ at: new Date(now()).toISOString(), tool: name, scanId, ref, ok: false, ms: now() - started });
      return {
        status: 200,
        body: {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify({ error: code, detail }) }],
            isError: true,
          },
        },
      };
    }
  }

  return { handle, status, closeSession };
}

module.exports = { create, bearer, timingEqual, pickProtocol, PROTOCOL_VERSIONS, DEFAULT_PROTOCOL, MAX_BODY_BYTES, DEFAULT_RATE_LIMIT };