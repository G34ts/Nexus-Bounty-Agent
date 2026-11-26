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

/* Finding identity lives in lib/lifecycle so the store, the API and the tests
   all agree on what "the same finding" means. Required here (not injected)
   because addFinding cannot insert a row without a fingerprint. */
const lifecycle = require('../lib/lifecycle');
const threatMap = require('../lib/threat-map');
const evidenceSummary = require('../lib/evidence-summary');
const reasonCodes = require('../lib/reason-codes');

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
  killed_by   TEXT,
  options_json TEXT
);

/* Assets were broadcast over the WebSocket and then forgotten: the console saw
   them, SQLite never did. That made continuous delta monitoring impossible -
   there was nothing to diff a second scan against. One row per (target, kind,
   value), with first_seen/last_seen so a caller can answer "what appeared or
   vanished since scan N" without keeping a second snapshot table. */
CREATE TABLE IF NOT EXISTS assets (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  target_id   INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  kind        TEXT NOT NULL,
  value       TEXT NOT NULL,
  meta        TEXT,
  first_scan  TEXT,
  last_scan   TEXT,
  first_seen  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (target_id, kind, value)
);
CREATE INDEX IF NOT EXISTS idx_assets_target_kind ON assets(target_id, kind);

/* ---- target traits -------------------------------------------------------
   What a host has already demonstrated: its WAF shape, which parameter names
   it keys on, how it refuses auth. Observations, not findings - a trait can
   reorder work but can never allow or deny a request.

   Keyed on the normalized host rather than target_id so www.x and api.x share
   what they actually share, while target_id keeps the provenance of the
   scan that observed it. expires_at matters: a WAF or a deployment changes,
   and permanent memory is how a scanner develops blind spots. */
CREATE TABLE IF NOT EXISTS target_traits (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  host            TEXT NOT NULL,
  target_id       INTEGER REFERENCES targets(id) ON DELETE SET NULL,
  trait           TEXT NOT NULL,
  value           TEXT,
  confidence      TEXT NOT NULL DEFAULT 'observed',
  source_scan_id  TEXT,
  source_event_id INTEGER,
  first_seen      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expires_at      DATETIME,
  UNIQUE (host, trait, value)
);
CREATE INDEX IF NOT EXISTS idx_traits_host ON target_traits(host, trait);
CREATE INDEX IF NOT EXISTS idx_traits_expiry ON target_traits(expires_at);

/* ---- asset edges ---------------------------------------------------------
   The asset table holds nodes; this holds how they were reached. Without it
   nothing knows that /api/orders/123 came from /account, so sibling-deviation
   ranking has no parent to group by.

   An edge is only written after the caller's scope gate accepted BOTH ends,
   and relation is a closed vocabulary so a query never has to guess. */
CREATE TABLE IF NOT EXISTS asset_edges (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id       TEXT,
  target_id     INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  from_asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  to_asset_id   INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  relation      TEXT NOT NULL,
  source        TEXT,
  confidence    TEXT NOT NULL DEFAULT 'observed',
  meta          TEXT,
  created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (target_id, from_asset_id, to_asset_id, relation)
);
CREATE INDEX IF NOT EXISTS idx_edges_from ON asset_edges(from_asset_id);
CREATE INDEX IF NOT EXISTS idx_edges_to ON asset_edges(to_asset_id);
CREATE INDEX IF NOT EXISTS idx_edges_scan ON asset_edges(scan_id);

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
  if (!columns.includes('operator_notes')) {
    db.exec("ALTER TABLE targets ADD COLUMN operator_notes TEXT NOT NULL DEFAULT ''");
  }
  if (!columns.includes('operator_notes_updated_at')) {
    db.exec('ALTER TABLE targets ADD COLUMN operator_notes_updated_at TEXT');
  }
} catch (err) {
  console.warn(`[db] could not migrate targets columns: ${err.message}`);
}

/* A scan's options are the record of what the operator selected. Without them a
   later coverage view can only say "no attempt recorded" for a detector; with
   them it can say which families/tags were armed, which is a different claim. */
try {
  const columns = db.prepare('PRAGMA table_info(scans)').all().map((column) => column.name);
  if (!columns.includes('options_json')) db.exec('ALTER TABLE scans ADD COLUMN options_json TEXT');
} catch (err) {
  console.warn(`[db] could not add scans.options_json: ${err.message}`);
}

/* Findings gained scan attribution. Without it a report can only filter by
   target + timestamp, and the rule packs cannot answer "did this pack hit?" */
try {
  const columns = db.prepare('PRAGMA table_info(findings)').all().map((column) => column.name);
  if (!columns.includes('scan_id')) db.exec('ALTER TABLE findings ADD COLUMN scan_id TEXT');
  if (!columns.includes('template_id')) db.exec('ALTER TABLE findings ADD COLUMN template_id TEXT');
  if (!columns.includes('tags')) db.exec('ALTER TABLE findings ADD COLUMN tags TEXT');
  db.exec('CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id)');

  /* Lifecycle columns. `fingerprint` is the stable identity that survives a
     rescan; without it every run re-inserts last run's bugs and the operator
     cannot tell a new finding from a re-report. `lifecycle` holds the derived
     state, `seen_count` how many scans have now shown it, and the two scan ids
     bracket its history. All nullable so pre-existing rows stay readable; the
     backfill below gives them a fingerprint from what is already stored. */
  if (!columns.includes('fingerprint')) db.exec('ALTER TABLE findings ADD COLUMN fingerprint TEXT');
  if (!columns.includes('lifecycle')) db.exec("ALTER TABLE findings ADD COLUMN lifecycle TEXT NOT NULL DEFAULT 'new'");
  if (!columns.includes('first_seen_scan')) db.exec('ALTER TABLE findings ADD COLUMN first_seen_scan TEXT');
  if (!columns.includes('last_seen_scan')) db.exec('ALTER TABLE findings ADD COLUMN last_seen_scan TEXT');
  if (!columns.includes('seen_count')) db.exec('ALTER TABLE findings ADD COLUMN seen_count INTEGER NOT NULL DEFAULT 1');
  if (!columns.includes('resolved_at')) db.exec('ALTER TABLE findings ADD COLUMN resolved_at DATETIME');

  /* Confidence. The templates already label every finding confirmed / likely /
     heuristic, and the probe stage then threw that label away: a `likely`
     family hit and a `confirmed` differential stored identically. An operator
     reading the table cannot tell a proof from a guess, which is the root of
     most "the scan reported a false positive" complaints. Nullable so old rows
     stay readable; the backfill marks them 'unknown' rather than inventing a
     confidence they never had. */
  if (!columns.includes('confidence')) {
    db.exec("ALTER TABLE findings ADD COLUMN confidence TEXT");
    db.exec("UPDATE findings SET confidence = 'unknown' WHERE confidence IS NULL");
  }
  /* Triage. A finding can be real and still not be a payable bug (self-XSS,
     informative-only hardening). This column records the FP class that fired,
     so the console can group "closed classes" instead of silently dropping
     them - dropping a row loses the evidence that the check ran. */
  if (!columns.includes('triage')) db.exec('ALTER TABLE findings ADD COLUMN triage TEXT');

  /* Review. Two independent questions, deliberately separate columns: is the
     finding technically real (technical_assessment), and does it belong in a
     report (reporting_disposition). Collapsing them is how "real but excluded"
     becomes a false positive in someone's training data. Only a human writes
     these; no lifecycle or triage inference is allowed to touch them. */
  if (!columns.includes('technical_assessment')) db.exec("ALTER TABLE findings ADD COLUMN technical_assessment TEXT");
  if (!columns.includes('reporting_disposition')) db.exec('ALTER TABLE findings ADD COLUMN reporting_disposition TEXT');
  if (!columns.includes('review_reason')) db.exec('ALTER TABLE findings ADD COLUMN review_reason TEXT');
  if (!columns.includes('review_reason_code')) db.exec('ALTER TABLE findings ADD COLUMN review_reason_code TEXT');
  if (!columns.includes('reviewed_by')) db.exec('ALTER TABLE findings ADD COLUMN reviewed_by TEXT');
  if (!columns.includes('reviewed_at')) db.exec('ALTER TABLE findings ADD COLUMN reviewed_at DATETIME');

  /* Proof state is derived, never written. A stored flag would drift the first
     time a review row changed without a second UPDATE; this column cannot.
     Reportability is still a separate decision: verified + eligible. */
  /* table_info omits generated columns, so a restart would try to add this a
     second time. table_xinfo includes them. */
  const proofColumns = db.prepare('PRAGMA table_xinfo(findings)').all().map((column) => column.name);
  if (!proofColumns.includes('proof_state')) {
    db.exec(`ALTER TABLE findings ADD COLUMN proof_state TEXT GENERATED ALWAYS AS (
      CASE
        WHEN technical_assessment = 'confirmed' THEN 'verified'
        WHEN technical_assessment = 'refuted' THEN 'refuted'
        WHEN technical_assessment = 'inconclusive' THEN 'untestable'
        ELSE 'candidate'
      END) VIRTUAL`);
  }
  db.exec('CREATE INDEX IF NOT EXISTS idx_findings_confidence ON findings(confidence)');
  db.exec('CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(target_id, fingerprint)');
  db.exec('CREATE INDEX IF NOT EXISTS idx_findings_lifecycle ON findings(lifecycle)');
  db.exec('CREATE INDEX IF NOT EXISTS idx_findings_proof ON findings(proof_state)');
  db.exec(`CREATE TABLE IF NOT EXISTS finding_reviews (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id            INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    technical_assessment  TEXT NOT NULL,
    reporting_disposition TEXT,
    reason                TEXT,
    reason_code           TEXT,
    reviewer              TEXT,
    evidence_refs         TEXT,
    detector_version      TEXT,
    created_at            DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
  db.exec('CREATE INDEX IF NOT EXISTS idx_reviews_finding ON finding_reviews(finding_id)');
  /* Reason codes predate this column as a `code: note` prefix in `reason`.
     The prefix is left untouched; new rows carry the code here so trend
     summaries do not depend on parsing prose. */
  const reviewColumns = db.prepare('PRAGMA table_info(finding_reviews)').all().map((col) => col.name);
  if (!reviewColumns.includes('reason_code')) db.exec('ALTER TABLE finding_reviews ADD COLUMN reason_code TEXT');
  db.exec('CREATE INDEX IF NOT EXISTS idx_reviews_code ON finding_reviews(reason_code)');
  /* One row per attempt, whatever the outcome. A clean miss is data: it says the
     class was tested in that context and found nothing, which is exactly what a
     later reviewer cannot otherwise tell apart from "never ran". */
  db.exec(`CREATE TABLE IF NOT EXISTS experiments (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id          TEXT,
    target_id        INTEGER NOT NULL,
    finding_id       INTEGER,
    stage            TEXT NOT NULL,
    detector         TEXT NOT NULL,
    detector_version TEXT,
    endpoint         TEXT,
    method           TEXT,
    param            TEXT,
    identity         TEXT,
    egress           TEXT,
    response_class   TEXT,
    outcome          TEXT NOT NULL,
    reason           TEXT,
    evidence_json    TEXT,
    budget_json      TEXT,
    created_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
  /* Columns added after the first experiments rows existed in the field:
     content type, timings, explicit baseline/test/control references and the
     redaction flag. A reviewer needs the first four to reconstruct the attempt;
     the last one says the blob was cleaned before it was stored. */
  const experimentColumns = db.prepare('PRAGMA table_info(experiments)').all().map((col) => col.name);
  if (!experimentColumns.includes('content_type')) db.exec('ALTER TABLE experiments ADD COLUMN content_type TEXT');
  if (!experimentColumns.includes('timing_ms')) db.exec('ALTER TABLE experiments ADD COLUMN timing_ms INTEGER');
  if (!experimentColumns.includes('timeout_ms')) db.exec('ALTER TABLE experiments ADD COLUMN timeout_ms INTEGER');
  if (!experimentColumns.includes('baseline_ref')) db.exec('ALTER TABLE experiments ADD COLUMN baseline_ref TEXT');
  if (!experimentColumns.includes('test_ref')) db.exec('ALTER TABLE experiments ADD COLUMN test_ref TEXT');
  if (!experimentColumns.includes('control_ref')) db.exec('ALTER TABLE experiments ADD COLUMN control_ref TEXT');
  if (!experimentColumns.includes('redacted')) db.exec('ALTER TABLE experiments ADD COLUMN redacted INTEGER NOT NULL DEFAULT 0');
  db.exec('CREATE INDEX IF NOT EXISTS idx_experiments_finding ON experiments(finding_id)');
  db.exec('CREATE INDEX IF NOT EXISTS idx_experiments_scan ON experiments(scan_id)');
  db.exec('CREATE INDEX IF NOT EXISTS idx_experiments_target ON experiments(target_id, detector)');

  /* Multi-finding linkage: one template or family attempt can emit several
     distinct findings. Keeping experiments 1-row-per-attempt preserves exact
     budget and coverage counts while experiment_findings links every finding
     produced by that attempt so multi-hit checks stop creating orphans. */
  db.exec(`
    CREATE TABLE IF NOT EXISTS experiment_findings (
      experiment_id INTEGER NOT NULL REFERENCES experiments(id) ON DELETE CASCADE,
      finding_id    INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
      PRIMARY KEY (experiment_id, finding_id)
    )
  `);
  db.exec('CREATE INDEX IF NOT EXISTS idx_exp_findings_finding ON experiment_findings(finding_id)');
  db.exec(`
    INSERT OR IGNORE INTO experiment_findings (experiment_id, finding_id)
    SELECT e.id, e.finding_id
      FROM experiments e
      JOIN findings f ON f.id = e.finding_id
     WHERE e.finding_id IS NOT NULL
  `);

  /* Stage telemetry used to exist only as a log line. A report that shows
     "0 matched" without the request/error counts beside it reads as a clean
     result, so the closing stats are persisted on the scan. Older rows stay
     NULL and are read back from their final summary event instead. */
  const scanColumns = db.prepare('PRAGMA table_info(scans)').all().map((col) => col.name);
  if (!scanColumns.includes('nuclei_json')) db.exec('ALTER TABLE scans ADD COLUMN nuclei_json TEXT');
  if (!scanColumns.includes('discovery_json')) db.exec('ALTER TABLE scans ADD COLUMN discovery_json TEXT');
} catch (err) {
  console.warn(`[db] could not add findings scan attribution: ${err.message}`);
}

/* Backfill: rows written before fingerprinting existed still need an identity,
   otherwise the first rescan sees them as "not previously known" and reports
   every historical finding as brand new. Runs once - after this, every insert
   carries a fingerprint, so the query matches nothing. */
try {
  const legacy = db
    .prepare("SELECT id, endpoint, template_id, raw_proof, scan_id FROM findings WHERE fingerprint IS NULL OR fingerprint = ''")
    .all();
  if (legacy.length) {
    const update = db.prepare(
      'UPDATE findings SET fingerprint = ?, first_seen_scan = COALESCE(first_seen_scan, scan_id), last_seen_scan = COALESCE(last_seen_scan, scan_id) WHERE id = ?'
    );
    const backfill = db.transaction((rows) => {
      for (const row of rows) {
        const fp = lifecycle.fingerprint({
          templateId: row.template_id,
          endpoint: row.endpoint,
          matcher: lifecycle.matcherFromProof(row.raw_proof),
        });
        update.run(fp, row.id);
      }
    });
    backfill(legacy);
    console.log(`[db] backfilled ${legacy.length} finding fingerprint(s)`);
  }
} catch (err) {
  console.warn(`[db] could not backfill finding fingerprints: ${err.message}`);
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

/* Script runs are a separate history from scans: a template run is one
   deliberate action against one URL, not a multi-stage pipeline. Keeping it
   separate means the scan list stays a list of scans, and a script can be
   re-run without fabricating a scan row. */
CREATE TABLE IF NOT EXISTS script_runs (
  id          TEXT PRIMARY KEY,
  script_id   TEXT NOT NULL,
  target      TEXT NOT NULL,
  target_id   INTEGER REFERENCES targets(id) ON DELETE SET NULL,
  status      TEXT NOT NULL DEFAULT 'running'
                CHECK (status IN ('running', 'completed', 'failed', 'killed')),
  params      TEXT NOT NULL DEFAULT '{}',
  result      TEXT,
  error       TEXT,
  requests    INTEGER NOT NULL DEFAULT 0,
  findings    INTEGER NOT NULL DEFAULT 0,
  started_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  finished_at DATETIME
);

CREATE INDEX IF NOT EXISTS idx_script_runs_started ON script_runs(started_at);
CREATE INDEX IF NOT EXISTS idx_script_runs_script  ON script_runs(script_id);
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

  /* Insert-or-touch: the first sighting sets first_scan, every later scan moves
     last_scan. `ON CONFLICT DO UPDATE` keeps the row count equal to distinct
     (target, kind, value) without a read-modify-write race. */
  upsertAsset: db.prepare(
    `INSERT INTO assets (target_id, kind, value, meta, first_scan, last_scan)
     VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(target_id, kind, value) DO UPDATE SET
       last_scan = excluded.last_scan,
       last_seen = CURRENT_TIMESTAMP,
       meta = COALESCE(excluded.meta, assets.meta)`
  ),
  assetsForTarget: db.prepare(
    `SELECT * FROM assets WHERE target_id = ? ORDER BY kind, value`
  ),
  assetsForScan: db.prepare(
    `SELECT * FROM assets WHERE target_id = ? AND last_scan = ? ORDER BY kind, value`
  ),
  assetsFirstAgent: db.prepare(
    `SELECT * FROM assets WHERE target_id = ? AND first_scan = ? ORDER BY kind, value`
  ),
  assetCounts: db.prepare(
    `SELECT kind, COUNT(*) AS n FROM assets WHERE target_id = ? GROUP BY kind`
  ),
  insertFinding: db.prepare(
        `INSERT INTO findings (target_id, scan_id, severity, title, endpoint, verified, raw_proof, template_id, tags,
                               fingerprint, lifecycle, first_seen_scan, last_seen_scan, seen_count, confidence, triage)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`
      ),
    getFinding: db.prepare(`SELECT * FROM findings WHERE id = ?`),
    /* Lifecycle lookups. `findFingerprint` deliberately ignores the current scan:
       the row we want is the previous sighting, which by definition carries a
       different scan_id. Ordering by id DESC makes "most recent sighting" the
       first row, so the state machine only has to look at one. */
    findFingerprint: db.prepare(
      `SELECT * FROM findings
        WHERE target_id = ? AND fingerprint = ? AND (? IS NULL OR scan_id IS NOT ?)
        ORDER BY id DESC LIMIT 1`
    ),
    latestScanForTarget: db.prepare(
      `SELECT id, started_at, finished_at, status FROM scans
        WHERE target_id = ? AND status IN ('completed', 'killed')
        ORDER BY started_at DESC, rowid DESC LIMIT 1`
    ),
    previousScanForTarget: db.prepare(
      `SELECT id, started_at, finished_at, status FROM scans
        WHERE target_id = ? AND status IN ('completed', 'killed') AND id != ?
        ORDER BY started_at DESC, rowid DESC LIMIT 1`
    ),
    findingsForScanFp: db.prepare(
      `SELECT * FROM findings WHERE scan_id = ? AND fingerprint IS NOT NULL AND fingerprint != '' ORDER BY id`
    ),
    markFindingLifecycle: db.prepare(
        `UPDATE findings SET lifecycle = ?, last_seen_scan = ?, seen_count = seen_count + 1, resolved_at = NULL
          WHERE id = ?`
      ),
      /* A superseded sighting is still open: it reappeared, so the operator reads
         "recurring", not "resolved". Only the reconcile pass below may resolve. */
      markFindingSuperseded: db.prepare(
        `UPDATE findings SET lifecycle = 'recurring', seen_count = seen_count + 1 WHERE id = ?`
      ),
      markFindingResolved: db.prepare(
        `UPDATE findings SET lifecycle = 'resolved', resolved_at = CURRENT_TIMESTAMP
          WHERE id = ? AND lifecycle != 'resolved'`
      ),
      /* Reconcile: every still-open finding of this target whose fingerprint did not
         appear in the scan that just finished. `fingerprint NOT IN (...)` is avoided
         because an empty set is a syntax error and a huge set is a slow query; the
         join form covers both. */
      openFindingsNotInScan: db.prepare(
        `SELECT f.id, f.fingerprint FROM findings f
          WHERE f.target_id = ?
            AND f.lifecycle != 'resolved'
            AND f.fingerprint IS NOT NULL AND f.fingerprint != ''
            AND NOT EXISTS (
              SELECT 1 FROM findings g
               WHERE g.scan_id = ? AND g.fingerprint = f.fingerprint
            )`
      ),
      /* Distinct-finding counts: one row per fingerprint (the newest), so a bug
         reported in five scans counts once. */
      distinctLifecycleCounts: db.prepare(
        `SELECT lifecycle, COUNT(*) AS n FROM (
           SELECT f.lifecycle
             FROM findings f
             JOIN (SELECT fingerprint, MAX(id) AS max_id FROM findings
                    WHERE target_id = ? AND fingerprint IS NOT NULL AND fingerprint != ''
                    GROUP BY fingerprint) latest
               ON latest.max_id = f.id
         ) GROUP BY lifecycle`
      ),
      lifecycleCounts: db.prepare(
        `SELECT lifecycle, COUNT(*) AS n FROM findings GROUP BY lifecycle`
      ),
    lifecycleCountsForTarget: db.prepare(
      `SELECT lifecycle, COUNT(*) AS n FROM findings WHERE target_id = ? GROUP BY lifecycle`
    ),
    lifecycleCountsForScan: db.prepare(
      `SELECT lifecycle, COUNT(*) AS n FROM findings WHERE scan_id = ? GROUP BY lifecycle`
    ),
    findingsByLifecycle: db.prepare(
      `SELECT f.*, t.apex_domain FROM findings f
         JOIN targets t ON t.id = f.target_id
        WHERE f.lifecycle = ?
        ORDER BY CASE f.severity
                   WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Med' THEN 2 ELSE 3 END,
                 f.id DESC
        LIMIT ?`
    ),
    historyForFingerprint: db.prepare(
      `SELECT id, scan_id, severity, title, endpoint, lifecycle, first_seen_scan, last_seen_scan,
              seen_count, resolved_at, created_at
         FROM findings
        WHERE target_id = ? AND fingerprint = ?
        ORDER BY id ASC`
    ),
  /* Report and console counts answer "what is open". Triage-closed rows are
     excluded here for the same reason the findings list excludes them; leaving
     them in made the header and the severity strip disagree. */
  findingsByScan: db.prepare(
    `SELECT * FROM findings WHERE scan_id = ?
        AND (triage IS NULL OR triage NOT LIKE 'closed:%')
      ORDER BY
       CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Med' THEN 2 ELSE 3 END,
       id DESC`
  ),
  findingsByScanAll: db.prepare(
    `SELECT * FROM findings WHERE scan_id = ?
      ORDER BY
       CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Med' THEN 2 ELSE 3 END,
       id DESC`
  ),
  scanCounts: db.prepare(
    `SELECT severity, COUNT(*) AS n FROM findings WHERE scan_id = ?
        AND (triage IS NULL OR triage NOT LIKE 'closed:%')
      GROUP BY severity`
  ),
  /* Triage-closed rows are excluded by default. The triage stage exists to stop
     a finding reaching the operator's report, and it was storing its verdict
     without any query consulting it - so a class the tool had already decided
     was not payable still appeared in the console as a finding. `includeClosed`
     is the escape hatch for reviewing what was closed and why. */
  findingsByTarget: db.prepare(
    `SELECT * FROM findings
      WHERE target_id = ? AND (triage IS NULL OR triage NOT LIKE 'closed:%')
      ORDER BY
       CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Med' THEN 2 ELSE 3 END,
       id DESC`
  ),
  findingsByTargetAll: db.prepare(
    `SELECT * FROM findings WHERE target_id = ? ORDER BY
       CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Med' THEN 2 ELSE 3 END,
       id DESC`
  ),
  listFindings: db.prepare(
    `SELECT f.*, t.apex_domain FROM findings f
       JOIN targets t ON t.id = f.target_id
      WHERE (f.triage IS NULL OR f.triage NOT LIKE 'closed:%')
      ORDER BY CASE f.severity
                 WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Med' THEN 2 ELSE 3 END,
               f.id DESC
      LIMIT ?`
  ),
  listAllFindings: db.prepare(
    `SELECT f.*, t.apex_domain FROM findings f
       JOIN targets t ON t.id = f.target_id
      ORDER BY CASE f.severity
                 WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Med' THEN 2 ELSE 3 END,
               f.id DESC
      LIMIT ?`
  ),
  markVerified: db.prepare(`UPDATE findings SET verified = ? WHERE id = ?`),
  insertExperiment: db.prepare(
    `INSERT INTO experiments (scan_id, target_id, finding_id, stage, detector, detector_version, endpoint, method, param, identity, egress, response_class, outcome, reason, evidence_json, budget_json, content_type, timing_ms, timeout_ms, baseline_ref, test_ref, control_ref, redacted)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`
  ),
  insertExperimentFinding: db.prepare(
    `INSERT OR IGNORE INTO experiment_findings (experiment_id, finding_id) VALUES (?, ?)`
  ),
  experimentsByFinding: db.prepare(
    `SELECT DISTINCT e.* FROM experiments e
       LEFT JOIN experiment_findings ef ON ef.experiment_id = e.id
      WHERE ef.finding_id = ? OR e.finding_id = ?
      ORDER BY e.id DESC LIMIT ?`
  ),
  experimentsByScan: db.prepare(`SELECT * FROM experiments WHERE scan_id = ? ORDER BY id ASC LIMIT ?`),
  experimentsByTarget: db.prepare(`SELECT * FROM experiments WHERE target_id = ? AND detector = ? ORDER BY id DESC LIMIT ?`),
  insertFindingReview: db.prepare(
    `INSERT INTO finding_reviews (finding_id, technical_assessment, reporting_disposition, reason, reason_code, reviewer, evidence_refs, detector_version)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`
  ),
  updateFindingReview: db.prepare(
    `UPDATE findings SET technical_assessment = ?, reporting_disposition = ?, review_reason = ?, review_reason_code = ?, reviewed_by = ?, reviewed_at = ? WHERE id = ?`
  ),
  reviewsByFinding: db.prepare(`SELECT * FROM finding_reviews WHERE finding_id = ? ORDER BY id DESC LIMIT ?`),
  experimentById: db.prepare(`SELECT * FROM experiments WHERE id = ?`),
  /* The coverage ledger reads one scan's attempts and claims in two queries and
     does the grouping in lib/coverage.js. Keeping the SQL here means a change to
     the shape is visible in the same file as the schema it reads. */
  experimentRowsByScan: db.prepare(
    `SELECT e.id, e.detector, e.stage, e.finding_id, e.outcome, e.response_class, e.reason, e.endpoint,
            e.identity, e.egress, e.baseline_ref, e.test_ref, e.control_ref, e.content_type, e.redacted,
            (SELECT GROUP_CONCAT(ef.finding_id) FROM experiment_findings ef WHERE ef.experiment_id = e.id) AS finding_ids
       FROM experiments e WHERE e.scan_id = ?`
  ),
  findingRowsByScan: db.prepare(
    `SELECT id, severity, title, template_id, triage, confidence,
            technical_assessment, reporting_disposition
       FROM findings WHERE scan_id = ?`
  ),
  assetCountsByScan: db.prepare(
    `SELECT kind, COUNT(*) AS n FROM assets
      WHERE target_id = ? AND (last_scan = ? OR first_scan = ?)
      GROUP BY kind`
  ),
  /* Target-level coverage uses the latest attempt per detector, not a sum over
     scans: two scans of the same host are one current state, and adding their
     outcomes would double-count the same surface. */
  latestExperimentsByTarget: db.prepare(
    `SELECT e.*,
            (SELECT GROUP_CONCAT(ef.finding_id) FROM experiment_findings ef WHERE ef.experiment_id = e.id) AS finding_ids
       FROM experiments e
       JOIN (SELECT detector, MAX(id) AS mid FROM experiments WHERE target_id = ? GROUP BY detector) latest
         ON latest.mid = e.id
      ORDER BY e.detector`
  ),
  findingRowsByTarget: db.prepare(
    `SELECT id, severity, title, template_id, triage, confidence,
            technical_assessment, reporting_disposition
       FROM findings WHERE target_id = ?`
  ),
  assetCountsByTarget: db.prepare(
    `SELECT kind, COUNT(*) AS n FROM assets WHERE target_id = ? GROUP BY kind`
  ),
  /* Suppressed candidates, not reportable findings: closed by triage or kept as
     inconclusive by a proof gate, and not yet given a human verdict. */
  reviewQueue: db.prepare(
    `SELECT f.*, t.apex_domain FROM findings f
       JOIN targets t ON t.id = f.target_id
      WHERE (f.triage LIKE 'closed:%' OR f.triage LIKE 'review:%')
        AND (f.technical_assessment IS NULL OR f.technical_assessment = 'unreviewed')
      ORDER BY f.id DESC LIMIT ?`
  ),
  findingCounts: db.prepare(
    `SELECT severity, COUNT(*) AS n FROM findings
      WHERE (triage IS NULL OR triage NOT LIKE 'closed:%')
      GROUP BY severity`
  ),

  insertScan: db.prepare(`INSERT INTO scans (id, target_id, status, options_json) VALUES (?, ?, 'queued', ?)`),
  markScanRunning: db.prepare(`UPDATE scans SET status = 'running' WHERE id = ?`),
  updateScanStage: db.prepare(`UPDATE scans SET stage = ? WHERE id = ?`),
  setScanTelemetry: db.prepare(`UPDATE scans SET nuclei_json = ? WHERE id = ?`),
  setScanDiscovery: db.prepare(`UPDATE scans SET discovery_json = ? WHERE id = ?`),
  finishScan: db.prepare(
    `UPDATE scans SET status = ?, stage = ?, finished_at = CURRENT_TIMESTAMP, killed_by = ? WHERE id = ?`
  ),
  reapScans: db.prepare(
    `UPDATE scans SET status = 'failed', finished_at = CURRENT_TIMESTAMP, killed_by = 'restart'
      WHERE status IN ('running', 'queued')`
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
  /* The report needs the shape of the whole run, not the first N lines. The old
       getEvents(…, 8000) read the earliest 8000 rows; on a 2.1M-URL crawl that is
       only subfinder/dnsx/httpx plus the start of katana, so the timeline ended
       before script and nuclei even though both had run. Aggregating in SQLite
       makes the timeline independent of the event cap. */
    stageSummary: db.prepare(
      `SELECT stage, COUNT(*) AS lines, MIN(created_at) AS first, MAX(created_at) AS last
         FROM scan_events WHERE scan_id = ? GROUP BY stage ORDER BY MIN(id)`
    ),
    tailEvents: db.prepare(
      `SELECT stage, stream, line, created_at FROM (
         SELECT id, stage, stream, line, created_at FROM scan_events
          WHERE scan_id = ? ORDER BY id DESC LIMIT ?
       ) ORDER BY id`
    ),
    operatorDiagnoses: db.prepare(
      `SELECT stage, stream, line, created_at FROM scan_events
        WHERE scan_id = ? AND stream = 'operator'
        AND (line LIKE '[nexus] diagnosis%' OR line LIKE '[nexus] challenge%')
        ORDER BY id`
    ),
    /* The one durable line older runs have for tool statistics. New runs store
       the same numbers as JSON on the scan row. */
    lastNucleiSummary: db.prepare(
      `SELECT line, created_at FROM scan_events
        WHERE scan_id = ? AND stage = 'nuclei' AND line LIKE '%nuclei finished%'
        ORDER BY id DESC LIMIT 1`
    ),
    lastDiscoverySummary: db.prepare(
      `SELECT line, created_at FROM scan_events
        WHERE scan_id = ? AND line LIKE '%js mining%'
        ORDER BY id DESC LIMIT 1`
    ),

        /* The last thing a stage said before the scan died, whatever stream it was
           on. A scan that failed in `init` never reaches reportDiagnosis(), so its
           only explanation is a stderr line (`proxy egress check failed: timeout`);
           reading operator rows alone left it as "no diagnosis or stderr recorded"
           while the evidence sat in this table. */
        failureEvidence: db.prepare(
          `SELECT stage, stream, line, created_at FROM scan_events
            WHERE scan_id = ? AND (stream = 'stderr' OR stream = 'operator')
            ORDER BY id DESC LIMIT 12`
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

    insertScriptRun: db.prepare(
      `INSERT INTO script_runs (id, script_id, target, target_id, status, params)
       VALUES (?, ?, ?, ?, 'running', ?)`
    ),
    finishScriptRun: db.prepare(
      `UPDATE script_runs SET status = ?, result = ?, error = ?, requests = ?, findings = ?,
              finished_at = CURRENT_TIMESTAMP
        WHERE id = ?`
    ),
    getScriptRunRow: db.prepare(`SELECT * FROM script_runs WHERE id = ?`),
    listScriptRunRows: db.prepare(`SELECT * FROM script_runs ORDER BY started_at DESC, rowid DESC LIMIT ?`),
    reapScriptRuns: db.prepare(
      `UPDATE script_runs SET status = 'failed', error = 'Interrupted by a server restart',
              finished_at = CURRENT_TIMESTAMP
        WHERE status = 'running'`
    ),
  };

/* ------------------------------------------------------------------ *
 * Public API
 * ------------------------------------------------------------------ */
let sanitizer = (text) => text;

/* Every finding that leaves the store carries its ATT&CK / D3FEND / OWASP
   mapping, so the JSON API, the HTML report and the console cannot disagree
   about what a class is. A class with no edge keeps `mapped: false` rather
   than gaining a plausible-looking technique. */
function withThreat(row) {
  if (!row) return row;
  try {
    const threat = threatMap.forFinding(row);
    return threat && threat.ok ? { ...row, threat } : row;
  } catch (_) {
    /* A missing corpus must not take the findings list down with it. */
    return row;
  }
}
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

  getTargetNotes(id) {
    const row = api.getTarget(Number(id));
    if (!row) return null;
    return {
      targetId: row.id,
      apexDomain: row.apex_domain,
      notes: String(row.operator_notes || ''),
      updatedAt: row.operator_notes_updated_at || null,
    };
  },

  setTargetNotes(id, rawNotes = '') {
    const row = api.getTarget(Number(id));
    if (!row) return null;
    const raw = String(rawNotes ?? '');
    if (Buffer.byteLength(raw, 'utf8') > 8192) {
      throw Object.assign(new Error('Target scratchpad notes exceed the 8 KB limit.'), { code: 'NOTES_TOO_LARGE' });
    }
    const redactor = require('../lib/redact');
    const cleaned = redactor.scrub(raw);
    const updatedAt = new Date().toISOString();
    db.prepare('UPDATE targets SET operator_notes = ?, operator_notes_updated_at = ? WHERE id = ?')
      .run(cleaned, updatedAt, Number(id));
    return {
      targetId: row.id,
      apexDomain: row.apex_domain,
      notes: cleaned,
      updatedAt,
      redacted: cleaned !== raw,
    };
  },

  addFinding({
    targetId,
    scanId = null,
    /* `attackName` and `attackSeverity` are the human-facing pair from
       lib/attack-names.js; same columns as title/severity, named for callers. */
    severity = null,
    title = null,
    attackName = null,
    attackSeverity = null,
    endpoint,
    verified = false,
    rawProof = '',
    templateId = null,
    tags = null,
    fingerprint = null,
    matcher = '',
    confidence = null,
    triage = null,
  }) {
    /* The fingerprint is computed here when the caller did not supply one, so a
       direct POST /api/findings is fingerprinted exactly like a scanner hit.
       Without this the manual path would be invisible to de-duplication. */
    const fp = fingerprint
      ? String(fingerprint)
      : lifecycle.fingerprint({ templateId, endpoint, matcher: matcher || lifecycle.matcherFromProof(rawProof) });

    const sameScan = scanId ? String(scanId) : null;
    /* In-scan de-duplication: the parser already collapses template+endpoint
       within one run, but a second sighting of the same fingerprint in the same
       scan (two matchers, two paths that normalise alike) must not create a
       second row. Returning the existing row keeps counts honest. */
    const inScan = sameScan
      ? q.findFingerprint.get(Number(targetId), fp, null, null)
      : null;
    if (inScan && inScan.scan_id === sameScan) return { ...inScan, created: false };

    const prior = q.findFingerprint.get(Number(targetId), fp, sameScan, sameScan);
    const seenBefore = Boolean(prior);
    const wasResolved = seenBefore && prior.lifecycle === 'resolved';
    const state = lifecycle.lifecycleState({ seenBefore, wasResolved, present: true });

    const displayTitle = String(title || attackName || 'finding');
    const effectiveSeverity = severity || attackSeverity || 'Low';
    const row = q.insertFinding.get(
      Number(targetId),
      sameScan,
      effectiveSeverity,
      displayTitle.slice(0, 500),
      String(endpoint).slice(0, 2048),
      verified ? 1 : 0,
      rawProof ? String(rawProof).slice(0, 65536) : null,
      templateId ? String(templateId).slice(0, 200) : null,
      tags ? String(tags).slice(0, 1000) : null,
      fp,
      state,
      prior?.first_seen_scan || sameScan,
      sameScan || prior?.last_seen_scan || null,
      seenBefore ? (prior.seen_count || 1) + 1 : 1,
      /* Confidence is stored, not defaulted. A caller that does not supply one
         gets null, which the console renders as "unstated" - inventing
         'confirmed' here is exactly how a guess becomes a report claim. */
      confidence ? String(confidence).slice(0, 20) : null,
      triage ? String(triage).slice(0, 60) : null
    );

    /* The previous sighting is superseded, not resolved: the bug is still there,
       we just have a newer row for it. Resolving it here would make "resolved"
       mean "we re-reported it", which is the opposite of useful. */
    /* Keep a resolved sighting resolved: the reappearance is exactly what makes
       the new row a regression, and overwriting the old row with `recurring`
       erased that history. Recurring rows are already open, so they stay. */
    if (seenBefore && prior.lifecycle !== 'recurring' && prior.lifecycle !== 'resolved') {
      q.markFindingSuperseded.run(prior.id);
    }

    return { ...api.getFinding(row.id), created: true };
  },

  /**
   * Close the books on a finished scan.
   *
   * Anything still open for this target whose fingerprint did not show up in
   * `scanId` is resolved. This is the only place that may write `resolved`, so
   * the state always means "absent from the most recent look" and a later
   * reappearance is detectable as `regressed`.
   */
  reconcileScan(targetId, scanId) {
    const rows = q.openFindingsNotInScan.all(Number(targetId), String(scanId));
    if (!rows.length) return { resolved: 0 };
    const tx = db.transaction((list) => {
      for (const row of list) q.markFindingResolved.run(row.id);
    });
    tx(rows);
    return { resolved: rows.length };
  },

  /**
   * Open findings counted once per fingerprint. This is the number an operator
   * reports: a bug seen in five scans is one bug, not five.
   */
  openLifecycleCounts(targetId) {
    const out = { new: 0, recurring: 0, regressed: 0, resolved: 0 };
    for (const row of q.distinctLifecycleCounts.all(Number(targetId))) {
      if (row.lifecycle in out) out[row.lifecycle] = row.n;
    }
    return out;
  },

  /** Previous sighting of the same fingerprint, ignoring the given scan. */
  previousSighting(targetId, fp, scanId = null) {
    const sameScan = scanId ? String(scanId) : null;
    return q.findFingerprint.get(Number(targetId), String(fp), sameScan, sameScan) || null;
  },

  latestScan(targetId) {
    return q.latestScanForTarget.get(Number(targetId)) || null;
  },

  previousScan(targetId, scanId) {
    return q.previousScanForTarget.get(Number(targetId), String(scanId)) || null;
  },

  findingsWithFingerprint(scanId) {
    return q.findingsForScanFp.all(String(scanId));
  },

  resolveFinding(id) {
    q.markFindingResolved.run(Number(id));
    return api.getFinding(id);
  },

  lifecycleCounts(targetId = null, scanId = null) {
    const out = { new: 0, recurring: 0, regressed: 0, resolved: 0 };
    const rows = scanId
      ? q.lifecycleCountsForScan.all(String(scanId))
      : targetId
        ? q.lifecycleCountsForTarget.all(Number(targetId))
        : q.lifecycleCounts.all();
    for (const row of rows) {
      if (row.lifecycle in out) out[row.lifecycle] = row.n;
    }
    return out;
  },

  findingsByLifecycle(state, limit = 500) {
    return q.findingsByLifecycle.all(String(state), Number(limit));
  },

  historyFor(targetId, fp) {
    return q.historyForFingerprint.all(Number(targetId), String(fp));
  },

  findingsForScan(scanId) {
    return q.findingsByScan.all(String(scanId));
  },

  /* Every persisted row for a scan, including triage-closed hardening findings.
     The report uses this to account for all findings (reportable + withheld), so
     a closed candidate is shown with its reason instead of silently dropped. */
  allFindingsForScan(scanId) {
    return q.findingsByScanAll.all(String(scanId));
  },

  severityCountsForScan(scanId) {
    const out = { Critical: 0, High: 0, Med: 0, Low: 0 };
    for (const row of q.scanCounts.all(String(scanId))) out[row.severity] = row.n;
    return out;
  },

  getFinding(id) {
    return withThreat(q.getFinding.get(Number(id)));
  },

  findingsForTarget(targetId, { includeClosed = false } = {}) {
    const stmt = includeClosed ? q.findingsByTargetAll : q.findingsByTarget;
    return stmt.all(Number(targetId)).map(withThreat);
  },

  listFindings(limit = 200) {
    return q.listFindings.all(Number(limit)).map(withThreat);
  },

  allFindings(limit = 200) {
    return q.listAllFindings.all(Number(limit)).map(withThreat);
  },

  /** Record one asset sighting for a scan. Idempotent per (target, kind, value). */
  addAsset({ targetId, kind, value, scanId, meta = null } = {}) {
    const k = String(kind || '').trim();
    const v = String(value || '').trim().slice(0, 2048);
    if (!k || !v) return false;
    let metaText = null;
    if (meta && typeof meta === 'object' && Object.keys(meta).length) {
      try { metaText = JSON.stringify(meta).slice(0, 2000); } catch (_) { metaText = null; }
    }
    q.upsertAsset.run(Number(targetId), k, v, metaText, scanId ? String(scanId) : null, scanId ? String(scanId) : null);
    return true;
  },

  assetsForTarget(targetId) {
    return q.assetsForTarget.all(Number(targetId));
  },

  /** Assets this scan touched, and assets it saw for the first time. */
  assetDelta(targetId, scanId) {
    return {
      seen: q.assetsForScan.all(Number(targetId), String(scanId)),
      added: q.assetsFirstAgent.all(Number(targetId), String(scanId)),
    };
  },

  assetCounts(targetId) {
    const out = {};
    for (const row of q.assetCounts.all(Number(targetId))) out[row.kind] = row.n;
    return out;
  },

  /** How many rows the triage stage closed, so the console can say so. */
  closedCount(targetId = null) {
    const row = targetId
      ? db.prepare("SELECT COUNT(*) AS n FROM findings WHERE target_id = ? AND triage LIKE 'closed:%'").get(Number(targetId))
      : db.prepare("SELECT COUNT(*) AS n FROM findings WHERE triage LIKE 'closed:%'").get();
    return row ? row.n : 0;
  },

  setVerified(id, value) {
    return q.markVerified.run(value ? 1 : 0, Number(id));
  },

  /* The only writer of technical_assessment / reporting_disposition. The route
     validates the enums; this function refuses anything else so a future caller
     cannot invent a state. History is append-only: the row is inserted before
     the finding is updated, so a crash leaves the review recorded. */
  setReview(id, input = {}) {
    const ASSESSMENTS = ['unreviewed', 'confirmed', 'refuted', 'inconclusive'];
    const DISPOSITIONS = ['not_assessed', 'eligible', 'excluded', 'duplicate', 'informational'];
    const assessment = String(input.technical_assessment || '').toLowerCase();
    if (!ASSESSMENTS.includes(assessment)) {
      throw Object.assign(new Error(`technical_assessment must be one of ${ASSESSMENTS.join(', ')}`), { code: 'INVALID_ASSESSMENT' });
    }
    const disposition = input.reporting_disposition === undefined || input.reporting_disposition === null
      ? 'not_assessed'
      : String(input.reporting_disposition).toLowerCase();
    if (!DISPOSITIONS.includes(disposition)) {
      throw Object.assign(new Error(`reporting_disposition must be one of ${DISPOSITIONS.join(', ')}`), { code: 'INVALID_DISPOSITION' });
    }
    const row = api.getFinding(Number(id));
    if (!row) throw Object.assign(new Error('finding not found'), { code: 'NOT_FOUND' });
    const reason = input.reason ? String(input.reason).slice(0, 2000) : null;
    const reasonCode = reasonCodes.normalize(input.reason_code || input.reasonCode);
    if (!reasonCodes.isKnown(reasonCode)) {
      throw Object.assign(new Error(`reason_code must be one of ${reasonCodes.CODES.map((row) => row.code).join(', ')}`), { code: 'INVALID_REASON_CODE' });
    }
    const reviewer = String(input.reviewer || 'operator').slice(0, 80);
    const evidenceRefs = input.evidence_refs ? JSON.stringify(input.evidence_refs).slice(0, 4000) : null;
    const detectorVersion = String(input.detector_version || row.template_id || 'unknown').slice(0, 120);
    q.insertFindingReview.run(Number(id), assessment, disposition, reason, reasonCode, reviewer, evidenceRefs, detectorVersion);
    q.updateFindingReview.run(assessment, disposition, reason, reasonCode, reviewer, new Date().toISOString(), Number(id));
    return api.getFinding(Number(id));
  },

  /* Versioned attempt record. `detector_version` must name the code that made
     the claim, so a later change to a detector never silently reinterprets an
     old result. Outcome is an enum; evidence is a JSON blob holding references
     (baseline/test/control, statuses, timing), not a rendered report. */
  addExperiment(input = {}) {
    const OUTCOMES = ['proven', 'refuted', 'inconclusive', 'no-signal', 'filtered', 'throttled', 'untested'];
    const outcome = String(input.outcome || '').toLowerCase();
    if (!OUTCOMES.includes(outcome)) {
      throw Object.assign(new Error(`outcome must be one of ${OUTCOMES.join(', ')}`), { code: 'INVALID_OUTCOME' });
    }
    if (!input.target_id && !input.targetId) {
      throw Object.assign(new Error('target_id is required'), { code: 'TARGET_REQUIRED' });
    }
    /* Evidence is redacted on the way in, not on the way out: a credential that
       reaches the table has already been copied to every backup and export. */
    const redactor = require('../lib/redact');
    const cleaned = input.evidence ? redactor.evidence(input.evidence) : null;
    const evidence = cleaned ? JSON.stringify(cleaned.evidence).slice(0, 20000) : null;
    /* URL userinfo/query tokens and a free-text reason are evidence too; they
       were stored verbatim because only the blob went through the redactor. */
    const endpoint = input.endpoint ? redactor.scrub(input.endpoint) : null;
    const param = input.param ? redactor.scrub(input.param) : null;
    const reason = input.reason ? redactor.scrub(String(input.reason)).slice(0, 1000) : null;
    const budget = input.budget ? JSON.stringify(input.budget).slice(0, 4000) : null;
    const linkedIds = [];
    const rawList = Array.isArray(input.findingIds || input.finding_ids) ? (input.findingIds || input.finding_ids) : [];
    const singleId = input.findingId || input.finding_id ? Number(input.findingId || input.finding_id) : null;
    if (Number.isInteger(singleId) && singleId > 0) linkedIds.push(singleId);
    for (const candidate of rawList) {
      const n = Number(candidate);
      if (Number.isInteger(n) && n > 0 && !linkedIds.includes(n)) linkedIds.push(n);
    }
    const primaryFindingId = linkedIds.length ? linkedIds[0] : null;
    const res = q.insertExperiment.get(
      input.scanId || input.scan_id || null,
      Number(input.targetId || input.target_id),
      primaryFindingId,
      String(input.stage || 'unknown').slice(0, 40),
      String(input.detector || 'unknown').slice(0, 160),
      input.detectorVersion || input.detector_version ? String(input.detectorVersion || input.detector_version).slice(0, 120) : null,
      endpoint,
      input.method || null,
      param,
      input.identity || null,
      input.egress || null,
      input.responseClass || input.response_class || null,
      outcome,
      reason,
      evidence,
      budget,
      input.contentType || input.content_type || null,
      Number.isFinite(Number(input.timingMs || input.timing_ms)) ? Number(input.timingMs || input.timing_ms) : null,
      Number.isFinite(Number(input.timeoutMs || input.timeout_ms)) ? Number(input.timeoutMs || input.timeout_ms) : null,
      input.baselineRef || input.baseline_ref || null,
      input.testRef || input.test_ref || null,
      input.controlRef || input.control_ref || null,
      input.redacted || (cleaned && cleaned.removed && cleaned.removed.length) ? 1 : 0
    );
    for (const fid of linkedIds) {
      try { q.insertExperimentFinding.run(res.id, fid); } catch (_) { /* finding may be synthetic in unit tests */ }
    }
    return api.getExperiment(res.id);
  },

  getExperiment(id) {
    return q.experimentById.get(Number(id));
  },

  experimentsForFinding(id, limit = 50) {
    const n = Number(id);
    return q.experimentsByFinding.all(n, n, Number(limit) || 50);
  },

  experimentsForScan(scanId, limit = 500) {
    return q.experimentsByScan.all(String(scanId), Number(limit) || 500);
  },

  /* Raw material for the coverage ledger: one scan's attempts, the claims it
     produced, and the assets it discovered. Grouping and labels live in
     lib/coverage.js so the API, the console and any export read one shape. */
  /* A target is the root of every row this tool stores. `experiments` predates
     the foreign keys, so a cascade alone leaves orphans; delete explicitly in
     one transaction and report what was removed. */
  deleteTarget(id) {
    const targetId = Number(id);
    const target = api.getTarget(targetId);
    if (!target) return null;
    const tx = db.transaction(() => {
      const reviews = db.prepare('DELETE FROM finding_reviews WHERE finding_id IN (SELECT id FROM findings WHERE target_id = ?)').run(targetId).changes;
      db.prepare('DELETE FROM experiment_findings WHERE experiment_id IN (SELECT id FROM experiments WHERE target_id = ?) OR finding_id IN (SELECT id FROM findings WHERE target_id = ?)').run(targetId, targetId);
      const experiments = db.prepare('DELETE FROM experiments WHERE target_id = ?').run(targetId).changes;
      const findings = db.prepare('DELETE FROM findings WHERE target_id = ?').run(targetId).changes;
      const scans = db.prepare('DELETE FROM scans WHERE target_id = ?').run(targetId).changes;
      const assets = db.prepare('DELETE FROM assets WHERE target_id = ?').run(targetId).changes;
      const scripts = db.prepare('DELETE FROM script_runs WHERE target_id = ?').run(targetId).changes;
      const removed = db.prepare('DELETE FROM targets WHERE id = ?').run(targetId).changes;
      return { reviews, experiments, findings, scans, assets, scripts, targets: removed };
    });
    return { target, removed: tx() };
  },

  coverageForScan(scanId) {
    const scan = q.getScan.get(String(scanId));
    if (!scan) return null;
    let options = null;
    try { options = scan.options_json ? JSON.parse(scan.options_json) : null; } catch (_) { options = null; }
    return {
      scan: { ...scan, options },
      target: api.getTarget(scan.target_id),
      experiments: q.experimentRowsByScan.all(String(scanId)),
      findings: q.findingRowsByScan.all(String(scanId)),
      assets: q.assetCountsByScan.all(scan.target_id, String(scanId), String(scanId)),
      telemetry: api.scanTelemetry(scanId),
      discovery: api.scanDiscovery(scanId),
    };
  },

  /* What the discovery stage extracted, kept next to the attempts that were
     supposed to use it. A pre-column run falls back to its last js-mining log
     line, which has counts but no path list; the reader labels that. */
  scanDiscovery(scanId) {
    const scan = q.getScan.get(String(scanId));
    if (!scan) return null;
    let recorded = null;
    if (scan.discovery_json) {
      try { recorded = JSON.parse(scan.discovery_json); } catch (_) { recorded = null; }
    }
    const legacy = recorded ? null : q.lastDiscoverySummary.get(String(scanId));
    if (!recorded && !legacy) return null;
    return { recorded, legacyLine: legacy ? legacy.line : null };
  },

  setScanDiscovery(scanId, payload) {
    const json = payload === null || payload === undefined
      ? null
      : JSON.stringify(payload).slice(0, 120000);
    return q.setScanDiscovery.run(json, String(scanId)).changes;
  },

  /* The run's own counters (requests, matches, errors, estimated completion),
     not a statement about the target. Persisted JSON wins; a pre-column run
     falls back to its final summary event, and the reader labels the source. */
  scanTelemetry(scanId) {
    const scan = q.getScan.get(String(scanId));
    if (!scan) return null;
    let recorded = null;
    if (scan.nuclei_json) {
      try { recorded = JSON.parse(scan.nuclei_json); } catch (_) { recorded = null; }
    }
    const legacy = recorded ? null : q.lastNucleiSummary.get(String(scanId));
    if (!recorded && !legacy) return null;
    return {
      recorded,
      legacyLine: legacy ? legacy.line : null,
    };
  },

  setScanTelemetry(scanId, payload) {
    const json = payload === null || payload === undefined
      ? null
      : JSON.stringify(payload).slice(0, 20000);
    return q.setScanTelemetry.run(json, String(scanId)).changes;
  },

  coverageForTarget(targetId) {
    const target = api.getTarget(Number(targetId));
    if (!target) return null;
    return {
      scan: { id: null, status: 'target', stage: null, started_at: null, finished_at: null, options: null },
      target,
      experiments: q.latestExperimentsByTarget.all(Number(targetId)),
      findings: q.findingRowsByTarget.all(Number(targetId)),
      assets: q.assetCountsByTarget.all(Number(targetId)),
    };
  },

  /* Rebuild what a reviewer needs from stored rows only: the claim, the attempt
     that produced it, the control it was compared against, and what is missing.
     `missing` is part of the answer - a record that cannot be reconstructed
     should say so rather than look complete. */
  reconstructFinding(id) {
    const finding = api.getFinding(Number(id));
    if (!finding) return null;
    const parse = (json) => { try { return json ? JSON.parse(json) : null; } catch (_) { return null; } };
    const experiments = api.experimentsForFinding(Number(id), 50).map((row) => ({ ...row, evidence: parse(row.evidence_json) }));
    const primary = experiments.find((row) => row.outcome === 'proven') || experiments[0] || null;
    const missing = [];
    if (!primary) missing.push('no experiment record');
    if (primary && !primary.baseline_ref) missing.push('baseline reference');
    if (primary && !primary.test_ref) missing.push('test reference');
    if (primary && !primary.control_ref) missing.push('control reference');
    if (primary && !primary.content_type) missing.push('content type');
    return {
      finding: {
        id: finding.id,
        title: finding.title,
        severity: finding.severity,
        endpoint: finding.endpoint,
        template_id: finding.template_id,
        confidence: finding.confidence,
        triage: finding.triage,
        technical_assessment: finding.technical_assessment || 'unreviewed',
        reporting_disposition: finding.reporting_disposition || 'not_assessed',
      },
      primary,
      experiments,
      /* What was recorded vs what was decided. Keeping both in the response is
         what stops `proven` on the attempt being quoted as a confirmation. */
      evidence_summary: evidenceSummary.summarise(finding, experiments),
      reconstructable: missing.length === 0,
      missing,
    };
  },

  /* Release-rule metrics, read from what the pipeline already wrote. Precision
     here means "of the findings a human judged, how many were real"; an
     unreviewed finding is not counted as either. */
  learningMetrics(days = 30) {
    const since = new Date(Date.now() - Math.max(1, Number(days) || 30) * 86_400_000).toISOString();
    const one = (sql, ...args) => {
      const row = db.prepare(sql).get(...args);
      return row ? Object.values(row)[0] || 0 : 0;
    };
    const outcomes = db.prepare(`SELECT outcome, COUNT(*) AS n FROM experiments WHERE created_at >= ? GROUP BY outcome`).all(since);
    const byOutcome = Object.fromEntries(outcomes.map((row) => [row.outcome, row.n]));
    const attempts = outcomes.reduce((sum, row) => sum + Number(row.n || 0), 0);
    const confirmed = one("SELECT COUNT(*) AS n FROM findings WHERE technical_assessment = 'confirmed'");
    const refuted = one("SELECT COUNT(*) AS n FROM findings WHERE technical_assessment = 'refuted'");
    /* "Confirmed" is two different things in a report: a payable finding and an
       informational observation. Counting them together inflated the number
       shown as vulnerability precision, so the split is part of the answer now. */
    const informational = one("SELECT COUNT(*) AS n FROM findings WHERE technical_assessment = 'confirmed' AND reporting_disposition = 'informational'");
    const eligibleConfirmed = one("SELECT COUNT(*) AS n FROM findings WHERE technical_assessment = 'confirmed' AND reporting_disposition = 'eligible'");
    /* Triage closes a class before a human sees it. Those rows are evidence the
       check ran, not analyst labels: every one keeps technical_assessment NULL. */
    const autoClosed = one("SELECT COUNT(*) AS n FROM findings WHERE triage LIKE 'closed:%' AND (technical_assessment IS NULL OR technical_assessment = 'unreviewed')");
    const unreviewed = one("SELECT COUNT(*) AS n FROM findings WHERE technical_assessment IS NULL OR technical_assessment = 'unreviewed'");
    const duplicates = one("SELECT COUNT(*) AS n FROM findings WHERE reporting_disposition = 'duplicate'");
    const excluded = one("SELECT COUNT(*) AS n FROM findings WHERE reporting_disposition = 'excluded'");
    const totalFindings = one("SELECT COUNT(*) AS n FROM findings");
    const inconclusive = one("SELECT COUNT(*) AS n FROM findings WHERE confidence = 'inconclusive'");
    const provenRows = db.prepare(`SELECT budget_json FROM experiments WHERE outcome = 'proven'`).all();
    let provenRequests = 0;
    for (const row of provenRows) {
      try { provenRequests += Number(JSON.parse(row.budget_json || '{}').requests) || 0; } catch (_) { /* ignore */ }
    }
    const detectors = db.prepare(`SELECT COUNT(DISTINCT detector) AS n FROM experiments WHERE created_at >= ?`).get(since).n || 0;
    return {
      windowDays: Number(days) || 30,
      reviewed: {
        confirmed,
        refuted,
        informational,
        eligible: eligibleConfirmed,
        judged: confirmed + refuted,
        /* Agreement rate: confirmed / judged. Kept under its historical name so
           existing dashboards keep working; read `eligible` next to it before
           treating this as vulnerability precision. */
        precision: confirmed + refuted ? Number((confirmed / (confirmed + refuted)).toFixed(3)) : null,
        vulnerabilityPrecision: eligibleConfirmed + refuted ? Number((eligibleConfirmed / (eligibleConfirmed + refuted)).toFixed(3)) : null,
      },
      coverage: { autoClosed, unreviewed },
      excluded,
      duplicates,
      totalFindings,
      inconclusiveRate: totalFindings ? Number((inconclusive / totalFindings).toFixed(3)) : null,
      attempts: { total: attempts, byOutcome, detectors },
      requestsPerConfirmed: provenRows.length ? Number((provenRequests / provenRows.length).toFixed(1)) : null,
    };
  },

  /* Did the review name the evidence it used? A verdict without a reference is
     still preserved, but it cannot be replayed, and the evaluation should say
     how common that is instead of assuming every review is complete. */
  reviewEvidenceStats() {
    const row = db.prepare(
      `SELECT COUNT(*) AS total,
              SUM(CASE WHEN evidence_refs IS NOT NULL AND TRIM(evidence_refs) NOT IN ('', '[]') THEN 1 ELSE 0 END) AS with_refs
         FROM finding_reviews`
    ).get();
    const reviews = Number(row && row.total) || 0;
    const withRefs = Number(row && row.with_refs) || 0;
    return { reviews, with_refs: withRefs, without_refs: Math.max(0, reviews - withRefs) };
  },

  /* Reviewed outcomes grouped by the code the analyst chose. Free-text trends
     were regex guesses over prose; this is the query that can answer "which
     mistake keeps recurring" without rereading every note. Legacy rows with no
     code are counted as unclassified, never guessed. */
  reviewReasonCounts(days = 3650) {
    const since = new Date(Date.now() - Math.max(1, Number(days) || 3650) * 86_400_000).toISOString();
    const rows = db.prepare(
      `SELECT COALESCE(NULLIF(review_reason_code, ''), 'unclassified') AS code,
              technical_assessment, reporting_disposition, COUNT(*) AS n
         FROM findings
        WHERE reviewed_at IS NOT NULL AND reviewed_at >= ?
        GROUP BY code, technical_assessment, reporting_disposition
        ORDER BY n DESC`
    ).all(since);
    const byCode = {};
    let total = 0;
    let unclassified = 0;
    for (const row of rows) {
      const code = String(row.code);
      const n = Number(row.n) || 0;
      total += n;
      if (code === 'unclassified') unclassified += n;
      if (!byCode[code]) {
        byCode[code] = {
          code,
          label: reasonCodes.labelOf(code),
          category: reasonCodes.categoryOf(code),
          total: 0,
          confirmed: 0,
          refuted: 0,
          inconclusive: 0,
          dispositions: {},
        };
      }
      const entry = byCode[code];
      entry.total += n;
      const assessment = String(row.technical_assessment || 'unreviewed');
      if (entry[assessment] !== undefined) entry[assessment] += n;
      const disposition = String(row.reporting_disposition || 'not_assessed');
      entry.dispositions[disposition] = (entry.dispositions[disposition] || 0) + n;
    }
    return { total, unclassified, codes: Object.values(byCode).sort((a, b) => b.total - a.total) };
  },

  /* The P5 training corpus: one label per judged finding, joined to the
     experiment that produced it. `finding_reviews` is append-only history; the
     latest verdict lives on the finding, so a finding reviewed twice is one
     label. `host` comes from the target so the 2-host gate and the host
     holdout can actually be evaluated. */
  learningCorpus() {
    const reviews = db.prepare(
      `SELECT id AS finding_id, technical_assessment, reporting_disposition,
              template_id, scan_id, reviewed_at AS created_at
         FROM findings
        WHERE technical_assessment IN ('confirmed','refuted')`
    ).all();
    const experiments = db.prepare(
      `SELECT e.id, e.scan_id, e.target_id,
              COALESCE(ef.finding_id, e.finding_id) AS finding_id,
              e.detector, e.detector_version, e.identity, e.egress, e.outcome, e.created_at,
              t.apex_domain AS host
         FROM experiments e
         JOIN targets t ON t.id = e.target_id
         LEFT JOIN experiment_findings ef ON ef.experiment_id = e.id
         LEFT JOIN findings f ON f.id = COALESCE(ef.finding_id, e.finding_id)
        WHERE (COALESCE(ef.finding_id, e.finding_id) IS NOT NULL
               AND f.technical_assessment IN ('confirmed','refuted'))
           OR (e.scan_id IS NOT NULL
               AND e.scan_id IN (SELECT DISTINCT scan_id FROM findings WHERE technical_assessment IN ('confirmed','refuted') AND scan_id IS NOT NULL))
        ORDER BY e.id ASC`
    ).all();
    return { reviews, experiments };
  },

  experimentsForTarget(targetId, detector, limit = 50) {
    return q.experimentsByTarget.all(Number(targetId), String(detector), Number(limit) || 50);
  },

  reviewsFor(id, limit = 20) {
    return q.reviewsByFinding.all(Number(id), Number(limit) || 20);
  },

  reviewQueue(limit = 200) {
    return q.reviewQueue.all(Number(limit) || 200);
  },
  /* Paged queue for the Reviews page. Same candidate definition as
     reviewQueue(), with the filters the page offers applied in SQL so paging
     counts are honest. `total` is what the pager shows; `rows` is one page. */
  reviewQueuePage({ limit = 25, offset = 0, severity = null, reason = null, search = null, scope = 'queue', labelsOnly = false, proofState = null } = {}) {
    /* `queue` is the original definition: suppressed candidates only. `all`
       includes every unreviewed finding, which is where P5 labels actually
       come from - a reportable finding with an experiment is label-eligible
       even though it never belonged in the suppression queue. */
    /* `proofState` is the proof workbench: a verified/refuted filter must be able
       to see reviewed rows, so the unreviewed predicate only applies when the
       caller did not ask for a specific state. */
    const clauses = scope === 'all'
      ? []
      : ["(f.triage LIKE 'closed:%' OR f.triage LIKE 'review:%')"];
    const args = [];
    if (!proofState) clauses.push("(f.technical_assessment IS NULL OR f.technical_assessment = 'unreviewed')");
    if (labelsOnly) clauses.push('(EXISTS (SELECT 1 FROM experiment_findings ef WHERE ef.finding_id = f.id) OR EXISTS (SELECT 1 FROM experiments e WHERE e.finding_id = f.id))');
    if (proofState) { clauses.push('f.proof_state = ?'); args.push(String(proofState)); }
    if (severity) {
      clauses.push('f.severity = ?');
      args.push(String(severity));
    }
    if (reason === 'closed') clauses.push("f.triage LIKE 'closed:%'");
    else if (reason === 'review') clauses.push("f.triage LIKE 'review:%'");
    if (search) {
      clauses.push('(f.title LIKE ? OR f.endpoint LIKE ? OR t.apex_domain LIKE ?)');
      const needle = `%${String(search).slice(0, 120)}%`;
      args.push(needle, needle, needle);
    }
    const where = clauses.length ? clauses.join(' AND ') : '1=1';
    const total = db.prepare(
      `SELECT COUNT(*) AS n FROM findings f JOIN targets t ON t.id = f.target_id WHERE ${where}`
    ).get(...args).n || 0;
    const rows = db.prepare(
      `SELECT f.*, t.apex_domain FROM findings f
         JOIN targets t ON t.id = f.target_id
        WHERE ${where}
        ORDER BY f.id DESC LIMIT ? OFFSET ?`
    ).all(...args, Math.max(1, Number(limit) || 25), Math.max(0, Number(offset) || 0));
    return { total, rows };
  },


  /* Proof totals come from the derived column, so the console cannot disagree
     with the review rows. `reportable` applies the second gate: eligible only. */
  /* A verified verdict is only trustworthy when something reproduced it. The
     proof-run path attaches an experiment with a baseline and control ref; a
     manual confirmation is the explicit override, not the default. */
  /* Reviewed outcomes only. The precision module owns the denominator and the
     demotion threshold; this query just returns the label columns. */
  reviewLabelRows() {
    return db.prepare(
      `SELECT template_id, technical_assessment, reporting_disposition
         FROM findings
        WHERE technical_assessment IN ('confirmed', 'refuted', 'inconclusive')`
    ).all();
  },

  hasExperiment(findingId) {
    const n = Number(findingId);
    const row = db.prepare(
      `SELECT 1 AS ok FROM experiments e
         LEFT JOIN experiment_findings ef ON ef.experiment_id = e.id
        WHERE ef.finding_id = ? OR e.finding_id = ?
        LIMIT 1`
    ).get(n, n);
    return Boolean(row && row.ok);
  },

  /* One label source for precision and ranking: a reviewed finding that has a
     linked experiment. A review without an attempt is an opinion, not a label
     the learner can use. */
  trainingLabelRows() {
    return db.prepare(
      `SELECT f.template_id, f.technical_assessment, f.reporting_disposition
         FROM findings f
        WHERE f.technical_assessment IN ('confirmed', 'refuted')
          AND (EXISTS (SELECT 1 FROM experiment_findings ef WHERE ef.finding_id = f.id)
               OR EXISTS (SELECT 1 FROM experiments e WHERE e.finding_id = f.id))`
    ).all();
  },

  /* Latest experiment per finding, joined to the finding columns the stale-proof
     queue and repro export need. */
  findingExperimentRows() {
    return db.prepare(
      `SELECT f.id, f.title, f.endpoint, f.template_id, f.severity,
              f.technical_assessment, f.reporting_disposition, f.proof_state,
              e.id AS experiment_id, e.detector, e.detector_version, e.outcome
         FROM findings f
         JOIN experiments e
           ON e.id = (
             SELECT MAX(e2.id) FROM experiments e2
               LEFT JOIN experiment_findings ef2 ON ef2.experiment_id = e2.id
              WHERE ef2.finding_id = f.id OR e2.finding_id = f.id
           )`
    ).all();
  },

  latestExperiment(findingId) {
    const n = Number(findingId);
    return db.prepare(
      `SELECT DISTINCT e.* FROM experiments e
         LEFT JOIN experiment_findings ef ON ef.experiment_id = e.id
        WHERE ef.finding_id = ? OR e.finding_id = ?
        ORDER BY e.id DESC LIMIT 1`
    ).get(n, n) || null;
  },

  hasControlEvidence(findingId) {
    const n = Number(findingId);
    const row = db.prepare(
      `SELECT 1 AS ok FROM experiments e
         LEFT JOIN experiment_findings ef ON ef.experiment_id = e.id
        WHERE (ef.finding_id = ? OR e.finding_id = ?)
          AND e.control_ref IS NOT NULL AND TRIM(e.control_ref) != ''
        LIMIT 1`
    ).get(n, n);
    return Boolean(row && row.ok);
  },


  proofCounts(targetId = null) {
    const where = targetId ? 'WHERE target_id = ?' : '';
    const args = targetId ? [Number(targetId)] : [];
    const out = { candidate: 0, verified: 0, refuted: 0, untestable: 0, total: 0, reportable: 0 };
    for (const row of db.prepare(`SELECT proof_state AS state, COUNT(*) AS n FROM findings ${where} GROUP BY proof_state`).all(...args)) {
      const state = String(row.state || 'candidate');
      if (out[state] === undefined) out.candidate += Number(row.n || 0);
      else out[state] += Number(row.n || 0);
      out.total += Number(row.n || 0);
    }
    const repWhere = `proof_state = 'verified' AND reporting_disposition = 'eligible'
      AND (triage IS NULL OR triage NOT LIKE 'closed:%')${targetId ? ' AND target_id = ?' : ''}`;
    out.reportable = db.prepare(`SELECT COUNT(*) AS n FROM findings WHERE ${repWhere}`).get(...args).n || 0;
    return out;
  },

  severityCounts() {
    const out = { Critical: 0, High: 0, Med: 0, Low: 0 };
    for (const row of q.findingCounts.all()) out[row.severity] = row.n;
    return out;
  },

  createScan(id, targetId, options = null) {
      let optionsJson = null;
      if (options && typeof options === 'object') {
        try { optionsJson = JSON.stringify(options).slice(0, 8000); } catch (_) { optionsJson = null; }
      }
      q.insertScan.run(id, Number(targetId), optionsJson);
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

  /** Close scans left running by a crash or restart; nothing is in flight yet. */
  reapScans() {
    return q.reapScans.run().changes;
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

  /** Whole-run stage shape; safe for scans with millions of artifact lines. */
  stageSummary(scanId) {
    return q.stageSummary.all(String(scanId));
  },

  /** Last N events, in chronological order (the report appendix). */
  tailEvents(scanId, limit = 60) {
    return q.tailEvents.all(String(scanId), Number(limit));
  },

  /** Operator diagnosis lines across the whole run, not just the first page. */
  diagnosesForScan(scanId) {
      return q.operatorDiagnoses.all(String(scanId));
    },

    /* Tail of whatever the scan last said, for failure classification. Kept
       separate from diagnosesForScan so the diagnosis list stays exactly that. */
    failureEvidenceForScan(scanId) {
      return q.failureEvidence.all(String(scanId));
    },

  /* ---- target traits ---------------------------------------------------- */

  /**
   * Record one observation about a host. Upsert on (host, trait, value) so a
   * repeat sighting refreshes `last_seen` and the expiry instead of growing
   * the table forever.
   */
  addTrait({ host, trait, value = null, targetId = null, scanId = null, confidence = 'observed', ttlDays = 30, eventId = null } = {}) {
    const normalized = String(host || '').toLowerCase().trim();
    if (!normalized) throw Object.assign(new Error('a trait needs a host'), { code: 'INVALID_TRAIT' });
    const name = String(trait || '').trim();
    if (!name) throw Object.assign(new Error('a trait needs a name'), { code: 'INVALID_TRAIT' });
    /* A negative or zero ttl means "already expired", not "never expires":
       the caller asked for a short-lived observation, and turning that into an
       eternal one would defeat the whole point of the TTL. Only a missing or
       non-numeric ttl means no expiry at all. */
    const ttl = Number(ttlDays);
    const hasTtl = Number.isFinite(ttl);
    const expires = hasTtl
      ? new Date(Date.now() + ttl * 86_400_000).toISOString()
      : null;
    const stored = value === null || value === undefined
      ? null
      : (typeof value === 'string' ? value : JSON.stringify(value));
    db.prepare(
      `INSERT INTO target_traits (host, target_id, trait, value, confidence, source_scan_id, source_event_id, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(host, trait, value) DO UPDATE SET
         last_seen = CURRENT_TIMESTAMP,
         confidence = excluded.confidence,
         source_scan_id = COALESCE(excluded.source_scan_id, target_traits.source_scan_id),
         expires_at = excluded.expires_at`
    ).run(normalized, targetId === null ? null : Number(targetId), name, stored, String(confidence).slice(0, 20), scanId ? String(scanId) : null, eventId === null ? null : Number(eventId), expires);
    return { host: normalized, trait: name, value: stored, expires_at: expires };
  },

  /**
   * Traits for a host that have not expired. An expired trait stays in the
   * table so the history is auditable, but it is never returned here - that is
   * what stops a stale WAF observation from silently ordering a probe.
   */
  traitsFor(host, { includeExpired = false } = {}) {
    const normalized = String(host || '').toLowerCase().trim();
    if (!normalized) return [];
    const now = new Date().toISOString();
    const rows = db.prepare(
      `SELECT host, trait, value, confidence, source_scan_id, first_seen, last_seen, expires_at
         FROM target_traits WHERE host = ? ORDER BY trait, last_seen DESC`
    ).all(normalized);
    if (includeExpired) return rows;
    return rows.filter((row) => !row.expires_at || String(row.expires_at) > now);
  },

  /** Delete expired rows. Called from the scan path, never on read. */
  pruneTraits() {
    const info = db.prepare('DELETE FROM target_traits WHERE expires_at IS NOT NULL AND expires_at <= ?').run(new Date().toISOString());
    return { removed: info.changes };
  },

  /**
   * The id of a stored asset, or null. callers that write edges need the id and
   * `addAsset` returns a boolean, so this is the read-back that keeps an edge
   * from being pointed at the wrong node.
   */
  assetIdFor(targetId, value) {
    const row = db.prepare('SELECT id FROM assets WHERE target_id = ? AND value = ?').get(Number(targetId), String(value));
    return row ? row.id : null;
  },

  /* ---- asset edges ------------------------------------------------------ */

  /** The closed vocabulary an edge may use. A free-text relation is a typo trap. */
  addEdge({ scanId = null, targetId, fromAssetId, toAssetId, relation, source = null, confidence = 'observed', meta = null } = {}) {
    const allowed = new Set([
      'page_emits_script', 'page_calls_xhr', 'page_calls_fetch', 'form_submits_to',
      'graphql_calls', 'source_map_names', 'endpoint_has_parameter',
      'endpoint_has_body_field', 'endpoint_same_template', 'asset_redirects_to',
    ]);
    const kind = String(relation || '').trim();
    if (!allowed.has(kind)) {
      throw Object.assign(new Error(`unknown edge relation "${kind}"`), { code: 'INVALID_EDGE' });
    }
    if (!Number.isInteger(Number(fromAssetId)) || !Number.isInteger(Number(toAssetId))) {
      throw Object.assign(new Error('an edge needs two asset ids'), { code: 'INVALID_EDGE' });
    }
    db.prepare(
      `INSERT INTO asset_edges (scan_id, target_id, from_asset_id, to_asset_id, relation, source, confidence, meta)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(target_id, from_asset_id, to_asset_id, relation) DO UPDATE SET
         meta = excluded.meta`
    ).run(
      scanId ? String(scanId) : null,
      Number(targetId),
      Number(fromAssetId),
      Number(toAssetId),
      kind,
      source ? String(source).slice(0, 80) : null,
      String(confidence).slice(0, 20),
      meta ? (typeof meta === 'string' ? meta : JSON.stringify(meta)).slice(0, 4096) : null,
    );
    return { fromAssetId: Number(fromAssetId), toAssetId: Number(toAssetId), relation: kind };
  },

  /** Edges from a scan, joined to asset values so a caller can render them. */
  edgesForScan(scanId, limit = 2000) {
    return db.prepare(
      `SELECT e.id, e.relation, e.source, e.confidence, e.created_at,
              f.kind AS from_kind, f.value AS from_value,
              t.kind AS to_kind, t.value AS to_value
         FROM asset_edges e
         JOIN assets f ON f.id = e.from_asset_id
         JOIN assets t ON t.id = e.to_asset_id
        WHERE e.scan_id = ?
        ORDER BY e.id
        LIMIT ?`
    ).all(String(scanId), Number(limit) || 2000);
  },

  edgeCounts(scanId) {
    const rows = db.prepare(
      'SELECT relation, COUNT(*) AS n FROM asset_edges WHERE scan_id = ? GROUP BY relation ORDER BY n DESC'
    ).all(String(scanId));
    return { total: rows.reduce((sum, row) => sum + Number(row.n || 0), 0), byRelation: rows };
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

  addAgentStep({ runId, iteration, scanId = null, decision, rationale, hits = 0, critical = 0, high = 0, countIteration = true }) {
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
    /* The loop writes a dispatch row and a decision row per iteration; only one
       of them is the iteration. Bumping on both recorded 2 for a 1-iteration run. */
    if (countIteration) q.bumpAgentRun.run(String(runId));
    return api.getAgentRun(runId);
  },

  reapAgentRuns() {
    return q.reapAgentRuns.run().changes;
  },

  finishAgentRun(id, status, summary) {
    q.finishAgentRun.run(String(status), String(summary || '').slice(0, 4000), String(id));
    return api.getAgentRun(id);
  },

  /* ---------------------------------------------------------- script runs */
  createScriptRun({ id, scriptId, target, targetId = null, params = {} }) {
    q.insertScriptRun.run(
      String(id),
      String(scriptId),
      String(target).slice(0, 2048),
      targetId ? Number(targetId) : null,
      JSON.stringify(params || {})
    );
    return api.getScriptRun(id);
  },

  finishScriptRun(id, { status, result = null, error = null, requests = 0, findings = 0 }) {
    q.finishScriptRun.run(
      String(status),
      result ? JSON.stringify(result).slice(0, 262144) : null,
      error ? String(error).slice(0, 4000) : null,
      Number(requests) || 0,
      Number(findings) || 0,
      String(id)
    );
    return api.getScriptRun(id);
  },

  getScriptRun(id) {
    const row = q.getScriptRunRow.get(String(id));
    if (!row) return null;
    let params = {};
    let result = null;
    try { params = JSON.parse(row.params || '{}'); } catch (_) {}
    try { result = row.result ? JSON.parse(row.result) : null; } catch (_) {}
    return { ...row, params, result };
  },

  listScriptRuns(limit = 50) {
    return q.listScriptRunRows.all(Number(limit)).map((row) => {
      let result = null;
      try { result = row.result ? JSON.parse(row.result) : null; } catch (_) {}
      return { ...row, result };
    });
  },

  reapScriptRuns() {
    return q.reapScriptRuns.run().changes;
  },

  close() {
    try {
      db.close();
    } catch (_) {}
  },
};

module.exports = api;