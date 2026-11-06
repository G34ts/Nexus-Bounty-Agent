'use strict';

/**
 * NEXUS-BOUNTY :: database layer
 *
 * Primary driver : better-sqlite3 (synchronous, fast, well understood)
 * Fallback driver: node:sqlite (built into Node >= 22.5) so the platform still
 *                  boots on machines where the native addon cannot be compiled.
 *
 * Both drivers are exposed through the same tiny interface:
 *   db.prepare(sql).run(...) | .get(...) | .all(...)
 *   db.exec(sql) | db.pragma(str) | db.transaction(fn) | db.close()
 */

const path = require('node:path');
const fs = require('node:fs');

const DB_PATH = process.env.NEXUS_DB_PATH
  ? path.resolve(process.env.NEXUS_DB_PATH)
  : path.join(__dirname, 'nexus.db');

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

/* ------------------------------------------------------------------ *
 * Parameter normalisation
 * better-sqlite3 tolerates booleans/undefined; node:sqlite does not.
 * ------------------------------------------------------------------ */
function normalizeParams(params) {
  return params.map((p) => {
    if (p === undefined) return null;
    if (typeof p === 'boolean') return p ? 1 : 0;
    if (p instanceof Date) return p.toISOString();
    if (typeof p === 'bigint') return p;
    return p;
  });
}

function wrapNodeSqlite(raw) {
  const stmt = (sql) => {
    const prepared = raw.prepare(sql);
    return {
      run: (...args) => prepared.run(...normalizeParams(args)),
      get: (...args) => prepared.get(...normalizeParams(args)),
      all: (...args) => prepared.all(...normalizeParams(args)),
      iterate: (...args) => prepared.iterate(...normalizeParams(args)),
    };
  };
  return {
    prepare: stmt,
    exec: (sql) => raw.exec(sql),
    pragma: (text) => {
      try {
        raw.exec(`PRAGMA ${text}`);
      } catch (_) {
        /* pragmas are best-effort */
      }
    },
    transaction: (fn) => (...args) => {
      raw.exec('BEGIN IMMEDIATE');
      try {
        const out = fn(...args);
        raw.exec('COMMIT');
        return out;
      } catch (err) {
        try {
          raw.exec('ROLLBACK');
        } catch (_) {}
        throw err;
      }
    },
    close: () => raw.close(),
  };
}

function openDatabase() {
  try {
    const Database = require('better-sqlite3');
    const raw = new Database(DB_PATH);
    raw.pragma('journal_mode = WAL');
    raw.pragma('synchronous = NORMAL');
    raw.pragma('foreign_keys = ON');
    raw.pragma('busy_timeout = 5000');
    return { db: raw, driver: 'better-sqlite3' };
  } catch (err) {
    const { DatabaseSync } = require('node:sqlite');
    const raw = new DatabaseSync(DB_PATH);
    const db = wrapNodeSqlite(raw);
    db.pragma('journal_mode = WAL');
    db.pragma('foreign_keys = ON');
    db.pragma('busy_timeout = 5000');
    return {
      db,
      driver: 'node:sqlite',
      driverNote: `better-sqlite3 unavailable (${err.message.split('\n')[0]}) - using Node built-in SQLite`,
    };
  }
}

const { db, driver, driverNote } = openDatabase();

/* ------------------------------------------------------------------ *
 * Schema
 * ------------------------------------------------------------------ */
db.exec(`
CREATE TABLE IF NOT EXISTS targets (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  apex_domain      TEXT    NOT NULL UNIQUE,
  wildcard_scope   INTEGER NOT NULL DEFAULT 0 CHECK (wildcard_scope IN (0, 1)),
  blacklist_cidrs  TEXT    NOT NULL DEFAULT '[]',
  default_ports    TEXT    NOT NULL DEFAULT '',
  created_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS findings (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  target_id  INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  severity   TEXT    NOT NULL CHECK (severity IN ('Critical', 'High', 'Med', 'Low')),
  title      TEXT    NOT NULL,
  endpoint   TEXT    NOT NULL,
  verified   INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0, 1)),
  raw_proof  TEXT,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS scans (
  id          TEXT PRIMARY KEY,
  target_id   INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  status      TEXT NOT NULL DEFAULT 'queued'
                CHECK (status IN ('queued', 'running', 'completed', 'failed', 'killed')),
  stage       TEXT NOT NULL DEFAULT 'init',
  started_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  finished_at DATETIME,
  killed_by   TEXT
);

CREATE TABLE IF NOT EXISTS scan_events (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id    TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  stage      TEXT NOT NULL DEFAULT 'init',
  stream     TEXT NOT NULL DEFAULT 'stdout',
  line       TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  event      TEXT NOT NULL,
  detail     TEXT,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_findings_target   ON findings(target_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_scans_target      ON scans(target_id);
CREATE INDEX IF NOT EXISTS idx_events_scan       ON scan_events(scan_id);
`);

/* Existing databases predate default_ports; add it in place instead of asking
   the operator to delete their scan history. */
try {
  const columns = db.prepare('PRAGMA table_info(targets)').all().map((column) => column.name);
  if (!columns.includes('default_ports')) {
    db.exec("ALTER TABLE targets ADD COLUMN default_ports TEXT NOT NULL DEFAULT ''");
  }
} catch (err) {
  console.warn(`[db] could not add targets.default_ports: ${err.message}`);
}

/* Findings gained scan attribution. Without it a report can only filter by
   target + timestamp, and the rule packs cannot answer "did this pack hit?" */
try {
  const columns = db.prepare('PRAGMA table_info(findings)').all().map((column) => column.name);
  if (!columns.includes('scan_id')) db.exec('ALTER TABLE findings ADD COLUMN scan_id TEXT');
  if (!columns.includes('template_id')) db.exec('ALTER TABLE findings ADD COLUMN template_id TEXT');
  if (!columns.includes('tags')) db.exec('ALTER TABLE findings ADD COLUMN tags TEXT');
  db.exec('CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id)');
} catch (err) {
  console.warn(`[db] could not add findings scan attribution: ${err.message}`);
}

/* The agent loop keeps its own record: each iteration is a decision, not just
   another scan, and the operator needs to see why the loop stopped. */
db.exec(`
CREATE TABLE IF NOT EXISTS agent_runs (
  id          TEXT PRIMARY KEY,
  target_id   INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  status      TEXT NOT NULL DEFAULT 'running'
                CHECK (status IN ('running', 'completed', 'failed', 'killed')),
  goal        TEXT NOT NULL DEFAULT 'balanced',
  iterations  INTEGER NOT NULL DEFAULT 0,
  started_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  finished_at DATETIME,
  summary     TEXT
);

CREATE TABLE IF NOT EXISTS agent_steps (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id     TEXT NOT NULL REFERENCES agent_runs(id) ON DELETE CASCADE,
  iteration  INTEGER NOT NULL,
  scan_id    TEXT,
  decision   TEXT NOT NULL,
  rationale  TEXT NOT NULL,
  hits       INTEGER NOT NULL DEFAULT 0,
  critical   INTEGER NOT NULL DEFAULT 0,
  high       INTEGER NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_agent_steps_run ON agent_steps(run_id);
`);

/* ------------------------------------------------------------------ *
 * Prepared statements
 * ------------------------------------------------------------------ */
const q = {
  insertTarget: db.prepare(
    `INSERT INTO targets (apex_domain, wildcard_scope, blacklist_cidrs, default_ports)
     VALUES (?, ?, ?, ?) RETURNING id`
  ),
  getTargetByDomain: db.prepare(`SELECT * FROM targets WHERE apex_domain = ?`),
  getTargetById: db.prepare(`SELECT * FROM targets WHERE id = ?`),
  listTargets: db.prepare(`SELECT * FROM targets ORDER BY created_at DESC, id DESC`),

  insertFinding: db.prepare(
    `INSERT INTO findings (target_id, scan_id, severity, title, endpoint, verified, raw_proof, template_id, tags)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`
  ),
  getFinding: db.prepare(`SELECT * FROM findings WHERE id = ?`),
  findingsByScan: db.prepare(
    `SELECT * FROM findings WHERE scan_id = ? ORDER BY
       CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Med' THEN 2 ELSE 3 END,
       id DESC`
  ),
  scanCounts: db.prepare(
    `SELECT severity, COUNT(*) AS n FROM findings WHERE scan_id = ? GROUP BY severity`
  ),
  findingsByTarget: db.prepare(
    `SELECT * FROM findings WHERE target_id = ? ORDER BY
       CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Med' THEN 2 ELSE 3 END,
       id DESC`
  ),
  listFindings: db.prepare(
    `SELECT f.*, t.apex_domain FROM findings f
       JOIN targets t ON t.id = f.target_id
      ORDER BY CASE f.severity
                 WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Med' THEN 2 ELSE 3 END,
               f.id DESC
      LIMIT ?`
  ),
  markVerified: db.prepare(`UPDATE findings SET verified = ? WHERE id = ?`),
  findingCounts: db.prepare(`SELECT severity, COUNT(*) AS n FROM findings GROUP BY severity`),

  insertScan: db.prepare(`INSERT INTO scans (id, target_id, status) VALUES (?, ?, 'queued')`),
  markScanRunning: db.prepare(`UPDATE scans SET status = 'running' WHERE id = ?`),
  updateScanStage: db.prepare(`UPDATE scans SET stage = ? WHERE id = ?`),
  finishScan: db.prepare(
    `UPDATE scans SET status = ?, stage = ?, finished_at = CURRENT_TIMESTAMP, killed_by = ? WHERE id = ?`
  ),
  getScan: db.prepare(`SELECT * FROM scans WHERE id = ?`),
  listScans: db.prepare(`SELECT s.*, t.apex_domain FROM scans s
       JOIN targets t ON t.id = s.target_id
      ORDER BY s.started_at DESC LIMIT ?`),

  insertEvent: db.prepare(
    `INSERT INTO scan_events (scan_id, stage, stream, line) VALUES (?, ?, ?, ?)`
  ),
  eventsByScan: db.prepare(
    `SELECT stage, stream, line, created_at FROM scan_events WHERE scan_id = ? ORDER BY id LIMIT ?`
  ),

  insertAudit: db.prepare(`INSERT INTO audit_log (event, detail) VALUES (?, ?)`),
  listAudit: db.prepare(`SELECT * FROM audit_log ORDER BY id DESC LIMIT ?`),

  insertAgentRun: db.prepare(
    `INSERT INTO agent_runs (id, target_id, goal) VALUES (?, ?, ?) RETURNING id`
  ),
  bumpAgentRun: db.prepare(`UPDATE agent_runs SET iterations = iterations + 1 WHERE id = ?`),
  finishAgentRun: db.prepare(
    `UPDATE agent_runs SET status = ?, finished_at = CURRENT_TIMESTAMP, summary = ? WHERE id = ?`
  ),
  getAgentRunRow: db.prepare(`SELECT * FROM agent_runs WHERE id = ?`),
  listAgentRuns: db.prepare(`SELECT * FROM agent_runs ORDER BY started_at DESC, id DESC LIMIT ?`),
  insertAgentStep: db.prepare(
    `INSERT INTO agent_steps (run_id, iteration, scan_id, decision, rationale, hits, critical, high)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ),
  agentSteps: db.prepare(`SELECT * FROM agent_steps WHERE run_id = ? ORDER BY id`),
  reapAgentRuns: db.prepare(
    `UPDATE agent_runs SET status = 'failed', finished_at = CURRENT_TIMESTAMP,
            summary = 'Interrupted by a server restart before the loop finished.'
      WHERE status = 'running'`
  ),
};

/* ------------------------------------------------------------------ *
 * Public API
 * ------------------------------------------------------------------ */
let sanitizer = (text) => text;

const api = {
  driver,
  driverNote,
  path: DB_PATH,
  raw: db,

  /**
   * server.js injects the redaction engine here at boot. Keeping it injected
   * (instead of duplicated regexes) means no caller can write an audit row
   * that bypasses masking.
   */
  setSanitizer(fn) {
    if (typeof fn === 'function') sanitizer = fn;
  },

  createTarget({ apexDomain, wildcardScope = false, blacklistCidrs = [], defaultPorts = '' }) {
    const blacklist =
      typeof blacklistCidrs === 'string' ? blacklistCidrs : JSON.stringify(blacklistCidrs);
    const ports = String(defaultPorts || '')
      .split(',')
      .map((port) => port.trim())
      .filter(Boolean)
      .join(',');
    const row = q.insertTarget.get(apexDomain.toLowerCase(), wildcardScope ? 1 : 0, blacklist, ports);
    return api.getTarget(row.id);
  },

  getTargetByDomain(domain) {
    return q.getTargetByDomain.get(String(domain || '').toLowerCase());
  },

  getTarget(id) {
    return q.getTargetById.get(Number(id));
  },

  listTargets() {
    return q.listTargets.all();
  },

  addFinding({
    targetId,
    scanId = null,
    severity,
    title,
    endpoint,
    verified = false,
    rawProof = '',
    templateId = null,
    tags = null,
  }) {
    const row = q.insertFinding.get(
      Number(targetId),
      scanId ? String(scanId) : null,
      severity,
      String(title).slice(0, 500),
      String(endpoint).slice(0, 2048),
      verified ? 1 : 0,
      rawProof ? String(rawProof).slice(0, 65536) : null,
      templateId ? String(templateId).slice(0, 200) : null,
      tags ? String(tags).slice(0, 1000) : null
    );
    return api.getFinding(row.id);
  },

  findingsForScan(scanId) {
    return q.findingsByScan.all(String(scanId));
  },

  severityCountsForScan(scanId) {
    const out = { Critical: 0, High: 0, Med: 0, Low: 0 };
    for (const row of q.scanCounts.all(String(scanId))) out[row.severity] = row.n;
    return out;
  },

  getFinding(id) {
    return q.getFinding.get(Number(id));
  },

  findingsForTarget(targetId) {
    return q.findingsByTarget.all(Number(targetId));
  },

  listFindings(limit = 200) {
    return q.listFindings.all(Number(limit));
  },

  setVerified(id, value) {
    return q.markVerified.run(value ? 1 : 0, Number(id));
  },

  severityCounts() {
    const out = { Critical: 0, High: 0, Med: 0, Low: 0 };
    for (const row of q.findingCounts.all()) out[row.severity] = row.n;
    return out;
  },

  createScan(id, targetId) {
    q.insertScan.run(id, Number(targetId));
    return api.getScan(id);
  },

  /* A scan used to sit at 'queued' in SQLite for its whole life: the in-memory
     object said running, the API said queued, and the UI's scan list was wrong. */
  markScanRunning(id) {
    q.markScanRunning.run(id);
  },

  setScanStage(id, stage) {
    q.updateScanStage.run(String(stage), id);
  },

  finishScan(id, status, stage = 'done', killedBy = null) {
    q.finishScan.run(String(status), String(stage), killedBy, id);
  },

  getScan(id) {
    return q.getScan.get(id);
  },

  listScans(limit = 50) {
    return q.listScans.all(Number(limit));
  },

  /** Batched insert of terminal lines (already redacted by caller). */
  addEvents(scanId, stage, entries) {
    if (!entries.length) return;
    const tx = db.transaction((rows) => {
      for (const e of rows) q.insertEvent.run(scanId, stage, e.stream, e.line);
    });
    tx(entries);
  },

  getEvents(scanId, limit = 2000) {
    return q.eventsByScan.all(scanId, Number(limit));
  },

  audit(event, detail) {
    const raw =
      typeof detail === 'string' ? detail : JSON.stringify(detail ?? {}, null, 0);
    const payload = sanitizer(raw);
    q.insertAudit.run(String(event), String(payload).slice(0, 8192));
    return payload;
  },

  listAudit(limit = 200) {
    return q.listAudit.all(Number(limit));
  },

  /* ---------------------------------------------------------- agent loop */
  createAgentRun({ id, targetId, goal = 'balanced' }) {
    q.insertAgentRun.get(String(id), Number(targetId), String(goal));
    return api.getAgentRun(id);
  },

  getAgentRun(id) {
    const run = q.getAgentRunRow.get(String(id));
    if (!run) return null;
    return { ...run, steps: q.agentSteps.all(String(id)) };
  },

  listAgentRuns(limit = 20) {
    return q.listAgentRuns.all(Number(limit));
  },

  addAgentStep({ runId, iteration, scanId = null, decision, rationale, hits = 0, critical = 0, high = 0 }) {
    q.insertAgentStep.run(
      String(runId),
      Number(iteration),
      scanId ? String(scanId) : null,
      String(decision).slice(0, 120),
      String(rationale).slice(0, 2000),
      Number(hits) || 0,
      Number(critical) || 0,
      Number(high) || 0
    );
    q.bumpAgentRun.run(String(runId));
    return api.getAgentRun(runId);
  },

  reapAgentRuns() {
    return q.reapAgentRuns.run().changes;
  },

  finishAgentRun(id, status, summary) {
    q.finishAgentRun.run(String(status), String(summary || '').slice(0, 4000), String(id));
    return api.getAgentRun(id);
  },

  close() {
    try {
      db.close();
    } catch (_) {}
  },
};

module.exports = api;