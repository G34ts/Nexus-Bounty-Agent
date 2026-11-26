'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4.1 Target Recon Scratchpad tests
 * ---------------------------------------------------------------------------
 * Verifies:
 *   1. PUT /api/targets/:id/notes enforces X-Nexus-Token (401 without token).
 *   2. Secret redaction via lib/redact.js before saving to SQLite (Bearer/JWT/Cookie).
 *   3. 8 KB size limit enforcement (413 NOTES_TOO_LARGE).
 *   4. GET /api/targets/:id/notes round-trips scrubbed notes cleanly.
 *   5. Operator notes surface automatically inside MCP `nexus_target_profile`
 *      so every ARTEX task inherits operator intuition.
 *
 * Run: node tests/target-notes-test.js
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-target-notes-'));
const DB = path.join(TMP, 'notes.db');
const LOGS = path.join(TMP, 'logs');
fs.mkdirSync(LOGS, { recursive: true });

process.env.NEXUS_DB_PATH = DB;
process.env.NEXUS_LOG_DIR = LOGS;

const store = require('../database/db');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

function reqJson(port, method, pathname, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = typeof body === 'string' ? body : (body === undefined ? null : JSON.stringify(body));
    const hdrs = { ...headers };
    if (payload !== null) {
      if (!hdrs['content-type']) hdrs['content-type'] = 'application/json';
      hdrs['content-length'] = Buffer.byteLength(payload);
    }
    const req = http.request({ host: '127.0.0.1', port, path: pathname, method, headers: hdrs }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(text); } catch (_) { json = null; }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function waitHealth(port) {
  return new Promise((resolve, reject) => {
    let n = 0;
    const tick = () => {
      n += 1;
      reqJson(port, 'GET', '/api/health').then((r) => {
        if (r.status === 200) return resolve();
        if (n > 60) return reject(new Error('nexus server did not become healthy'));
        setTimeout(tick, 150);
      }).catch(() => {
        if (n > 60) return reject(new Error('nexus server did not become healthy'));
        setTimeout(tick, 150);
      });
    };
    tick();
  });
}

(async () => {
  const target = store.createTarget({ apexDomain: 'scratchpad.test' });
  const API_TOKEN = 'notes-api-token-41';
  const BRIDGE_TOKEN = 'notes-bridge-token-41';
  const port = 39800 + Math.floor(Math.random() * 400);

  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      NEXUS_API_TOKEN: API_TOKEN,
      ARTEX_BRIDGE_TOKEN: BRIDGE_TOKEN,
      NEXUS_DB_PATH: DB,
      NEXUS_LOG_DIR: LOGS,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    await waitHealth(port);
    const authHdr = { 'X-Nexus-Token': API_TOKEN };

    const unauth = await reqJson(port, 'PUT', `/api/targets/${target.id}/notes`, { notes: 'hello' });
    check('PUT /api/targets/:id/notes enforces X-Nexus-Token (401)', unauth.status === 401, `HTTP ${unauth.status}`);

    const tooBig = await reqJson(port, 'PUT', `/api/targets/${target.id}/notes`, { notes: 'A'.repeat(9000) }, authHdr);
    check('PUT /api/targets/:id/notes rejects payloads > 8 KB with 413 NOTES_TOO_LARGE',
      tooBig.status === 413 && tooBig.json?.error === 'NOTES_TOO_LARGE',
      `HTTP ${tooBig.status}`,
    );

    const saved = await reqJson(port, 'PUT', `/api/targets/${target.id}/notes`, {
      notes: 'Tenant header X-Org-Id. Test accounts: user_A / user_B. Accidental Authorization: Bearer SUPERSECRET_TOKEN_999',
    }, authHdr);
    check('PUT /api/targets/:id/notes scrubs Bearer tokens and persists note',
      saved.status === 200
      && saved.json?.ok === true
      && saved.json?.redacted === true
      && saved.json.notes.includes('X-Org-Id')
      && !saved.text.includes('SUPERSECRET_TOKEN_999'),
    );

    const fetched = await reqJson(port, 'GET', `/api/targets/${target.id}/notes`);
    check('GET /api/targets/:id/notes returns scrubbed note without leaking secret',
      fetched.status === 200
      && fetched.json?.notes.includes('Tenant header X-Org-Id')
      && !fetched.text.includes('SUPERSECRET_TOKEN_999'),
    );

    /* Verify surfaced in MCP nexus_target_profile */
    const mcpInit = await reqJson(port, 'POST', '/mcp', {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
    }, { Authorization: `Bearer ${BRIDGE_TOKEN}`, Accept: 'application/json, text/event-stream' });
    const sessionId = mcpInit.headers['mcp-session-id'];
    check('MCP initialize succeeds', mcpInit.status === 200 && Boolean(sessionId));

    const mcpCall = await reqJson(port, 'POST', '/mcp', {
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'nexus_target_profile', arguments: { target: 'scratchpad.test' } },
    }, {
      Authorization: `Bearer ${BRIDGE_TOKEN}`,
      'mcp-session-id': sessionId,
      Accept: 'application/json, text/event-stream',
    });
    const textContent = mcpCall.json?.result?.content?.[0]?.text || '';
    let parsedProfile = null;
    try { parsedProfile = JSON.parse(textContent); } catch (_) { parsedProfile = null; }
    check('MCP nexus_target_profile surfaces operatorNotes (scrubbed)',
      mcpCall.status === 200
      && parsedProfile
      && typeof parsedProfile.operatorNotes === 'string'
      && parsedProfile.operatorNotes.includes('Tenant header X-Org-Id')
      && !textContent.includes('SUPERSECRET_TOKEN_999'),
    );
  } finally {
    try { child.kill(); } catch (_) {}
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) {}
  }

  console.log(`\nTarget recon scratchpad: ${passed} passed, ${failures.length} failed.`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
