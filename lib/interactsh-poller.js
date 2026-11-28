'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4 Live OOB Callback Poller (projectdiscovery/interactsh)
 * ---------------------------------------------------------------------------
 * Wraps `interactsh-client -json` as a supervised optional child process
 * (`shell: false`, cleaned up via `killTree`), capturing the assigned OOB
 * domain and forwarding every DNS/HTTP/SMTP interaction directly into
 * `lib/oob-inbox.js` for automatic `nx<hex>` correlation.
 */

const { spawn } = require('node:child_process');

function extractDomainFromLine(line) {
  const s = String(line || '').trim();
  if (!s) return '';
  /* Typical interactsh-client banner: "[INF] c8abcdef1234567890.oast.fun" or bare domain line */
  const m = s.match(/\b([a-z0-9]{12,40}\.[a-z0-9.-]+\.[a-z]{2,})\b/i);
  if (!m) return '';
  const dom = m[1].toLowerCase();
  if (/^(?:github|projectdiscovery|interactsh)\./i.test(dom)) return '';
  return dom;
}

function createInteractshPoller({
  resolveTool,
  oobInbox,
  killTree = null,
  onEvent = null,
  audit = null,
} = {}) {
  let child = null;
  let state = {
    running: false,
    pid: null,
    domain: null,
    server: null,
    startedAt: null,
    stoppedAt: null,
    eventsIngested: 0,
    correlatedEvents: 0,
    lastEventAt: null,
    lastError: null,
  };

  function status() {
    const tool = typeof resolveTool === 'function' ? resolveTool('interactsh-client') : { ok: false, reason: 'resolver unavailable' };
    return {
      ...state,
      binaryAvailable: Boolean(tool && tool.ok),
      binaryVersion: (tool && tool.version) || null,
      binaryDetail: (tool && (tool.ok ? tool.cmd : tool.reason)) || null,
    };
  }

  function handleJsonInteraction(rec) {
    if (!rec || typeof rec !== 'object' || !oobInbox || typeof oobInbox.recordCallback !== 'function') return;
    const protocol = String(rec.protocol || 'dns').toLowerCase();
    const fullId = String(rec['full-id'] || rec.fullId || rec['unique-id'] || rec.qname || '').trim();
    const rawReq = String(rec['raw-request'] || rec.rawRequest || '');
    const methodMatch = rawReq.match(/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)/i);
    const recorded = oobInbox.recordCallback({
      token: fullId,
      protocol,
      method: methodMatch ? methodMatch[1].toUpperCase() : null,
      host: fullId,
      path: methodMatch ? methodMatch[2] : null,
      sourceIp: rec['remote-address'] || rec.remoteAddress || null,
      body: rawReq.slice(0, 2000),
      receivedAt: rec.timestamp || new Date().toISOString(),
    });
    state.eventsIngested += 1;
    if (recorded && recorded.event && recorded.event.correlated) {
      state.correlatedEvents += 1;
    }
    state.lastEventAt = new Date().toISOString();
    if (typeof onEvent === 'function') {
      try { onEvent(recorded); } catch (_) {}
    }
    if (typeof audit === 'function' && recorded && recorded.event) {
      try {
        audit('oob.interactsh.event', {
          id: recorded.event.id,
          protocol: recorded.event.protocol,
          correlated: recorded.event.correlated,
        });
      } catch (_) {}
    }
  }

  function start({ server = '', token = '', pollIntervalSec = 5 } = {}) {
    if (state.running && child && child.exitCode === null) {
      return { ok: true, alreadyRunning: true, status: status() };
    }
    const tool = typeof resolveTool === 'function' ? resolveTool('interactsh-client') : null;
    if (!tool || !tool.ok || !tool.cmd) {
      const detail = (tool && tool.reason) || 'interactsh-client is not installed';
      state.lastError = detail;
      return { ok: false, error: 'INTERACTSH_UNAVAILABLE', detail, status: status() };
    }

    const srv = String(server || process.env.NEXUS_INTERACTSH_SERVER || '').trim();
    const tok = String(token || process.env.NEXUS_INTERACTSH_TOKEN || '').trim();
    const pi = Math.max(2, Math.min(60, Number(pollIntervalSec) || 5));

    const args = [
      ...(Array.isArray(tool.baseArgs) ? tool.baseArgs : []),
      '-json',
      '-pi', String(pi),
      ...(srv ? ['-server', srv] : []),
      ...(tok ? ['-token', tok] : []),
    ];

    try {
      child = spawn(tool.cmd, args, {
        shell: false,
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      state.lastError = err.message;
      return { ok: false, error: 'INTERACTSH_SPAWN_FAILED', detail: err.message, status: status() };
    }

    state = {
      running: true,
      pid: child.pid,
      domain: null,
      server: srv || 'default-public-oast',
      startedAt: new Date().toISOString(),
      stoppedAt: null,
      eventsIngested: 0,
      correlatedEvents: 0,
      lastEventAt: null,
      lastError: null,
    };

    let outBuf = '';
    let errBuf = '';

    const processLine = (rawLine) => {
      const line = String(rawLine || '').trim();
      if (!line) return;
      if (line[0] === '{') {
        try {
          const rec = JSON.parse(line);
          if (rec.domain && !state.domain) state.domain = String(rec.domain).toLowerCase();
          if (rec.protocol || rec['full-id'] || rec.fullId) handleJsonInteraction(rec);
          return;
        } catch (_) { /* fall through */ }
      }
      if (!state.domain) {
        const dom = extractDomainFromLine(line);
        if (dom) state.domain = dom;
      }
    };

    child.stdout.on('data', (chunk) => {
      outBuf += chunk.toString('utf8');
      const lines = outBuf.split(/\r?\n/);
      outBuf = lines.pop() || '';
      for (const l of lines) processLine(l);
    });

    child.stderr.on('data', (chunk) => {
      errBuf += chunk.toString('utf8');
      const lines = errBuf.split(/\r?\n/);
      errBuf = lines.pop() || '';
      for (const l of lines) processLine(l);
    });

    child.on('error', (err) => {
      state.lastError = err.message;
      state.running = false;
      state.pid = null;
      state.stoppedAt = new Date().toISOString();
    });

    child.on('close', (code) => {
      if (outBuf) processLine(outBuf);
      if (errBuf) processLine(errBuf);
      if (code && code !== 0 && state.running) {
        state.lastError = `interactsh-client exited with code ${code}`;
      }
      state.running = false;
      state.pid = null;
      state.stoppedAt = new Date().toISOString();
      child = null;
    });

    return { ok: true, started: true, status: status() };
  }

  function stop() {
    if (child && child.exitCode === null) {
      const pid = child.pid;
      state.running = false;
      try {
        if (typeof killTree === 'function') killTree(pid);
        else child.kill('SIGKILL');
      } catch (_) { /* already dead */ }
    }
    state.running = false;
    state.pid = null;
    state.stoppedAt = new Date().toISOString();
    child = null;
    return { ok: true, stopped: true, status: status() };
  }

  return {
    start,
    stop,
    status,
    getActiveDomain: () => (state.running ? state.domain : null),
  };
}

module.exports = { createInteractshPoller, extractDomainFromLine };
