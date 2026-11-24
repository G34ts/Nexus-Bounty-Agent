'use strict';

/**
 * NEXUS-BOUNTY :: operator profile & guardrail snapshot routes
 */

const fs = require('node:fs');
const path = require('node:path');

const OPERATOR_FIELDS = {
  handle: 40,
  name: 80,
  role: 40,
  engagement: 80,
  program: 120,
  timezone: 40,
  notes: 400,
};

const DEFAULT_OPERATOR = {
  handle: 'operator',
  name: 'Local operator',
  role: 'Security engineer',
  engagement: 'Unassigned engagement',
  program: '—',
  timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
  notes: '',
};

function registerProfileRoutes(app, {
  ROOT,
  BIND,
  PORT,
  SCOPE,
  REDACTION_RULES,
  MAX_CONCURRENT_SCANS,
  SCAN_TIMEOUT_MS,
  API_TOKEN,
  LOG_DIR,
  store,
  toolReport,
  hunt,
  clean,
}) {
  const OPERATOR_FILE = path.join(ROOT, 'config', 'operator.json');

  function readOperator() {
    try {
      const raw = JSON.parse(fs.readFileSync(OPERATOR_FILE, 'utf8'));
      const sanitized = {};
      for (const [key, max] of Object.entries(OPERATOR_FIELDS)) {
        sanitized[key] = typeof raw[key] === 'string' ? raw[key].slice(0, max) : DEFAULT_OPERATOR[key];
      }
      return { ...DEFAULT_OPERATOR, ...sanitized };
    } catch (_) {
      return { ...DEFAULT_OPERATOR };
    }
  }

  function writeOperator(current, patch) {
    const next = { ...current };
    for (const [key, max] of Object.entries(OPERATOR_FIELDS)) {
      if (!(key in patch)) continue;
      const value = patch[key];
      if (typeof value !== 'string') {
        const err = new Error(`${key} must be a string`);
        err.code = 'INVALID_FIELD';
        throw err;
      }
      next[key] = clean(value).slice(0, max);
    }
    const tmp = `${OPERATOR_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, `${JSON.stringify(next, null, 2)}\n`, 'utf8');
    fs.renameSync(tmp, OPERATOR_FILE);
    return next;
  }

  app.get('/api/profile', (req, res) => {
    res.json({
      ok: true,
      operator: readOperator(),
      guardrails: {
        bind: `${BIND}:${PORT}`,
        loopbackOnly: ['127.0.0.1', '::1', 'localhost'].includes(BIND),
        outOfScope: SCOPE.outOfScope.length,
        blockedCidrs: SCOPE.blockedCidrs.length,
        redactionRules: REDACTION_RULES.length,
        shellExecution: false,
        maxConcurrentScans: MAX_CONCURRENT_SCANS,
        scanTimeoutMs: SCAN_TIMEOUT_MS,
        tokenRequired: Boolean(API_TOKEN),
      },
      storage: {
        database: { driver: store.driver, path: store.path },
        logs: LOG_DIR,
        reports: path.join(ROOT, 'security-reports'),
      },
      tools: toolReport(),
      counts: hunt.counts(),
      uptimeSec: Math.round(process.uptime()),
    });
  });

  app.patch('/api/profile', (req, res) => {
    const patch = req.body || {};
    const unknown = Object.keys(patch).filter((k) => !(k in OPERATOR_FIELDS));
    if (unknown.length) {
      return res.status(400).json({ ok: false, error: 'UNKNOWN_FIELD', detail: unknown.join(', ') });
    }
    try {
      const operator = writeOperator(readOperator(), patch);
      store.audit('profile.updated', { fields: Object.keys(patch) });
      res.json({ ok: true, operator });
    } catch (err) {
      if (err.code === 'INVALID_FIELD') {
        return res.status(400).json({ ok: false, error: err.code, detail: err.message });
      }
      throw err;
    }
  });
}

module.exports = { registerProfileRoutes };
