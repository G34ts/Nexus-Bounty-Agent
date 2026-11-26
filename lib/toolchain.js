'use strict';

/**
 * NEXUS-BOUNTY :: External Binary Discovery, Identity Check & Process Tree Kill
 * Extracted from server.js (Phase 3B).
 */

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

function createToolchain({ ROOT }) {
const toolCache = new Map();
let toolsConfigCache = null;

/**
 * config/tools.json lets you pin absolute binaries without editing PATH:
 *   { "subfinder": "C:/tools/subfinder.exe", "httpx": "...", "nuclei": "..." }
 * Precedence: NEXUS_BIN_* env var > config/tools.json > PATH lookup.
 */
function toolConfig() {
  if (toolsConfigCache) return toolsConfigCache;
  toolsConfigCache = {};
  try {
    const file = path.join(ROOT, 'config', 'tools.json');
    if (fs.existsSync(file)) {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (parsed && typeof parsed === 'object') toolsConfigCache = parsed;
    }
  } catch (err) {
    console.warn(`[tools] config/tools.json is invalid: ${err.message}`);
  }
  return toolsConfigCache;
}

function resolveTool(name) {
  if (toolCache.has(name)) return toolCache.get(name);
  const result = discoverTool(name);
  toolCache.set(name, result);
  return result;
}

function discoverTool(name) {
  const envKey = `NEXUS_BIN_${name.toUpperCase()}`;
  const fromEnv = process.env[envKey];
  const configured = typeof fromEnv === 'string' && fromEnv ? fromEnv : toolConfig()[name];
  const source = fromEnv ? envKey : 'config/tools.json';

  if (configured !== undefined && configured !== null && configured !== '') {
    if (typeof configured !== 'string') {
      return { ok: false, reason: `${source} entry for ${name} must be a string` };
    }
    const resolved = path.isAbsolute(configured) ? configured : path.join(ROOT, configured);
    if (!fs.existsSync(resolved)) {
      return { ok: false, reason: `${source} points at a missing file: ${resolved}` };
    }
    const inMocks = resolved.replace(/\\/g, '/').includes('/tests/mocks/');
    if (inMocks && process.env.NEXUS_ALLOW_MOCK_TOOLS !== '1') {
      return { ok: false, reason: 'mock tool refused: set NEXUS_ALLOW_MOCK_TOOLS=1 for local tests only' };
    }
    const isJs = /\.(c|m)?js$/i.test(resolved);
    const spec = {
      ok: true,
      cmd: isJs ? process.execPath : resolved,
      baseArgs: isJs ? [resolved] : [],
      label: name,
      version: null,
      source,
    };
    if (inMocks) return spec;
    const identity = toolIdentity(spec.cmd, name);
    return identity.ok ? { ...spec, version: identity.version } : { ok: false, reason: identity.detail };
  }

  const probe = spawnSync(process.platform === 'win32' ? 'where' : 'which', [name], {
    encoding: 'utf8',
    windowsHide: true,
  });
  if (probe.status === 0 && String(probe.stdout || '').trim()) {
    const binary = String(probe.stdout).split(/\r?\n/)[0].trim();
    const identity = toolIdentity(binary, name);
    return identity.ok
      ? { ok: true, cmd: binary, baseArgs: [], label: name, version: identity.version, source: 'PATH' }
      : { ok: false, reason: identity.detail };
  }
  return { ok: false, reason: `${name} is not installed or not on PATH` };
}

/**
 * `httpx` is also the name of a popular Python HTTP client, so a bare PATH hit
 * is not proof that we found ProjectDiscovery's scanner. Every binary must
 * answer `-version` with a version banner and must not print usage text.
 * Set NEXUS_SKIP_TOOL_IDENTITY=1 only if you know why you need to.
 */
function toolIdentity(binary, name) {
  if (process.env.NEXUS_SKIP_TOOL_IDENTITY === '1') return { ok: true, version: null };

  const probe = spawnSync(binary, ['-version'], {
    encoding: 'utf8',
    timeout: 10000,
    windowsHide: true,
  });
  if (probe.error) {
    return { ok: false, detail: `${name}: could not run -version (${probe.error.code || probe.error.message})` };
  }
  const text = `${probe.stdout || ''}\n${probe.stderr || ''}`;

  // argparse-style CLIs (the Python httpx) answer with a usage dump, not a version.
  if (/^\s*usage:/im.test(text) || /no such option/i.test(text)) {
    return { ok: false, detail: `${binary} is not a ${name} CLI (prints usage, not a version banner)` };
  }

  const match =
    text.match(/(?:current|engine)?\s*version[:\s]+v?(\d+\.\d+(?:\.\d+)?)/i) ||
    text.match(/\bv(\d+\.\d+\.\d+)\b/);

  if (!match) {
    const first = text.split(/\r?\n/).map((l) => l.trim()).find(Boolean) || 'no output';
    return {
      ok: false,
      detail: `${binary} is not ProjectDiscovery ${name} (reports: "${first.slice(0, 90)}")`,
    };
  }
  return { ok: true, version: `v${match[1]}` };
}

const TOOLCHAIN = [
  { name: 'subfinder', role: 'subdomain enumeration' },
  { name: 'dnsx', role: 'DNS resolution filter' },
  { name: 'httpx', role: 'live HTTP probe' },
  { name: 'katana', role: 'crawl / endpoint discovery' },
  { name: 'nuclei', role: 'template scanning' },
];

function toolReport() {
  return TOOLCHAIN.map((entry) => {
    const r = resolveTool(entry.name);
    return {
      tool: entry.name,
      role: entry.role,
      available: r.ok,
      version: r.version || null,
      detail: r.ok ? `${r.cmd}${r.version ? ` (${r.version})` : ''}` : r.reason,
    };
  });
}

/**
 * Kill a process *tree*.
 * POSIX: children are spawned detached => own process group => kill(-pid).
 * Windows: taskkill /T /F is the only reliable way to reap grandchildren.
 */
function killTree(pid, signal = 'SIGKILL') {
  if (!pid || pid <= 0) return false;
  try {
    if (process.platform === 'win32') {
      const res = spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], {
        windowsHide: true,
        encoding: 'utf8',
      });
      return res.status === 0;
    }
    try {
      process.kill(-pid, signal);
      return true;
    } catch (_) {
      process.kill(pid, signal);
      return true;
    }
  } catch (err) {
    console.error(`[proc] failed to kill pid ${pid}: ${err.message}`);
    return false;
  }
}

  return {
    TOOLCHAIN,
    toolCache,
    toolConfig,
    resolveTool,
    discoverTool,
    toolIdentity,
    toolReport,
    killTree,
  };
}

module.exports = { createToolchain };
