'use strict';

/**
 * Local RAG over the repository and the engagement database.
 *
 * Everything is on-disk and offline: an SQLite FTS5 index (database/rag.db) over
 * source files plus the findings/scans the agent already stores. Two uses:
 *
 *   query(q)          what did we learn about X, with a path and line range
 *   commitMessage()   a conventional-commit draft derived from the staged diff
 *
 * Device to device: the index is rebuildable, but `exportTo()` also writes a
 * portable JSONL snapshot (.nexus/rag-index.jsonl) that can be committed or
 * copied to another machine and imported with `importFrom()` — the same index
 * without shipping a binary.
 */

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');


const ROOT = path.join(__dirname, '..');
const RAG_DB = process.env.NEXUS_RAG_DB || path.join(ROOT, 'database', 'rag.db');
const SNAPSHOT = path.join(ROOT, '.nexus', 'rag-index.jsonl');

const SOURCE_EXT = new Set(['.js', '.mjs', '.cjs', '.md', '.html', '.css', '.json', '.py', '.txt', '.sql']);
const SKIP_DIRS = new Set(['node_modules', '.git', 'database', 'logs', 'sprites', 'security-reports', '.nexus', 'dist', 'coverage']);
const MAX_FILE_BYTES = 400_000;
const CHUNK_LINES = 40;

let db = null;

function openDatabase(file, opts = {}) {
  try {
    const Database = require('better-sqlite3');
    return new Database(file, opts);
  } catch (_) {
    /* Same fallback contract as database/db.js: a machine without the native
       addon still boots, and RAG reads through node:sqlite. */
    const { DatabaseSync } = require('node:sqlite');
    return new DatabaseSync(file, opts.readonly ? { readOnly: true } : {});
  }
}

function connection() {
  if (db) return db;
  fs.mkdirSync(path.dirname(RAG_DB), { recursive: true });
  db = openDatabase(RAG_DB);
  db.pragma('journal_mode = WAL');
  db.exec(`
    CREATE TABLE IF NOT EXISTS chunks (
      id INTEGER PRIMARY KEY,
      path TEXT NOT NULL,
      kind TEXT NOT NULL,
      title TEXT,
      start_line INTEGER,
      end_line INTEGER,
      text TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
      path, title, text,
      content='chunks', content_rowid='id'
    );
    CREATE TRIGGER IF NOT EXISTS chunks_ai AFTER INSERT ON chunks BEGIN
      INSERT INTO chunks_fts(rowid, path, title, text) VALUES (new.id, new.path, new.title, new.text);
    END;
    CREATE TRIGGER IF NOT EXISTS chunks_ad AFTER DELETE ON chunks BEGIN
      INSERT INTO chunks_fts(chunks_fts, rowid, path, title, text) VALUES ('delete', old.id, old.path, old.title, old.text);
    END;
    CREATE TRIGGER IF NOT EXISTS chunks_au AFTER UPDATE ON chunks BEGIN
      INSERT INTO chunks_fts(chunks_fts, rowid, path, title, text) VALUES ('delete', old.id, old.path, old.title, old.text);
      INSERT INTO chunks_fts(rowid, path, title, text) VALUES (new.id, new.path, new.title, new.text);
    END;
    CREATE INDEX IF NOT EXISTS chunks_path ON chunks(path);
  `);
  return db;
}

function walk(dir, out = []) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (_) {
    return out;
  }
  for (const entry of entries) {
    if (entry.name.startsWith('.') && entry.name !== '.env.example') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walk(full, out);
      continue;
    }
    if (!entry.isFile()) continue;
    if (!SOURCE_EXT.has(path.extname(entry.name).toLowerCase())) continue;
    try {
      if (fs.statSync(full).size > MAX_FILE_BYTES) continue;
    } catch (_) {
      continue;
    }
    out.push(full);
  }
  return out;
}

function chunkFile(file) {
  const rel = path.relative(ROOT, file).split(path.sep).join('/');
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (_) {
    return [];
  }
  const lines = text.split(/\r?\n/);
  const chunks = [];
  for (let start = 0; start < lines.length; start += CHUNK_LINES) {
    const slice = lines.slice(start, start + CHUNK_LINES);
    const body = slice.join('\n').trim();
    if (body.length < 24) continue;
    chunks.push({
      path: rel,
      kind: 'source',
      title: rel,
      start_line: start + 1,
      end_line: start + slice.length,
      text: body,
    });
  }
  return chunks;
}

/** Pull findings and scan rows from the engagement DB when it exists. */
function engagementChunks() {
  const nexus = path.join(ROOT, 'database', 'nexus.db');
  if (!fs.existsSync(nexus)) return [];
  let source;
  try {
    source = openDatabase(nexus, { readonly: true });
  } catch (_) {
    return [];
  }
  const out = [];
  try {
    const findings = source.prepare('SELECT id, severity, title, endpoint, tags, raw_proof FROM findings ORDER BY id DESC LIMIT 500').all();
    for (const f of findings) {
      out.push({
        path: `finding:${f.id}`,
        kind: 'finding',
        title: `${f.severity} ${f.title}`,
        start_line: null,
        end_line: null,
        text: `severity=${f.severity}\ntitle=${f.title}\nendpoint=${f.endpoint || ''}\ntags=${f.tags || ''}\nproof=${String(f.raw_proof || '').slice(0, 1200)}`,
      });
    }
    const scans = source.prepare('SELECT s.id, s.status, s.stage, s.started_at, t.apex_domain FROM scans s LEFT JOIN targets t ON t.id = s.target_id ORDER BY s.rowid DESC LIMIT 100').all();
    for (const s of scans) {
      out.push({
        path: `scan:${s.id}`,
        kind: 'scan',
        title: `${s.apex_domain || 'unknown'} ${s.status}`,
        start_line: null,
        end_line: null,
        text: `scan=${s.id}\ntarget=${s.apex_domain || ''}\nstatus=${s.status}\nlast_stage=${s.stage || ''}\nstarted=${new Date(s.started_at).toISOString()}`,
      });
    }
  } catch (_) {
    /* an empty or mid-migration DB is not an error for indexing */
  } finally {
    source.close();
  }
  return out;
}

function index({ includeEngagement = true } = {}) {
  const conn = connection();
  const files = walk(ROOT);
  const rows = [];
  for (const file of files) rows.push(...chunkFile(file));
  if (includeEngagement) rows.push(...engagementChunks());

  const now = new Date().toISOString();
  const insert = conn.prepare('INSERT INTO chunks (path, kind, title, start_line, end_line, text, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)');
  const clearSource = conn.prepare("DELETE FROM chunks WHERE kind = 'source'");
  const clearEngagement = conn.prepare("DELETE FROM chunks WHERE kind IN ('finding','scan')");

  const run = conn.transaction(() => {
    clearSource.run();
    if (includeEngagement) clearEngagement.run();
    for (const row of rows) {
      insert.run(row.path, row.kind, row.title, row.start_line, row.end_line, row.text, now);
    }
  });
  run();

  return {
    files: files.length,
    chunks: rows.length,
    byKind: rows.reduce((acc, row) => { acc[row.kind] = (acc[row.kind] || 0) + 1; return acc; }, {}),
    db: path.relative(ROOT, RAG_DB),
    indexedAt: now,
  };
}

/** FTS5 wants a well-formed query; user text is not one. Quote every token. */
function tokensOf(q) {
  return String(q || '')
    .toLowerCase()
    .replace(/[^\p{L}\p{N}_./-]+/gu, ' ')
    .split(/\s+/)
    .filter((token) => token.length > 1)
    .slice(0, 8);
}

function matchOf(tokens, operator) {
  return tokens.map((token) => `"${token.replace(/"/g, '')}"*`).join(` ${operator} `);
}

function query(q, { limit = 8, kind = null } = {}) {
  const tokens = tokensOf(q);
  if (!tokens.length) return { ok: true, query: q, count: 0, hits: [] };
  const conn = connection();
  const sql = `
    SELECT c.id, c.path, c.kind, c.title, c.start_line, c.end_line,
           snippet(chunks_fts, 2, '[', ']', '…', 14) AS snippet,
           bm25(chunks_fts) AS score
    FROM chunks_fts
    JOIN chunks c ON c.id = chunks_fts.rowid
    WHERE chunks_fts MATCH ?
      ${kind ? 'AND c.kind = ?' : ''}
    ORDER BY score
    LIMIT ?`;
  const run = (match) => (kind
    ? conn.prepare(sql).all(match, kind, limit)
    : conn.prepare(sql).all(match, limit));
  /* A multi-word query is a precision request: first require every token, so a
     generic file that repeats one word cannot crowd out the sentence the caller
     remembers. Only when the strict pass is empty do we fall back to any token,
     which keeps recall for a query with one unknown word. */
  let rows = [];
  if (tokens.length > 1) rows = run(matchOf(tokens, 'AND'));
  if (!rows.length) rows = run(matchOf(tokens, 'OR'));
  return {
    ok: true,
    query: q,
    count: rows.length,
    hits: rows.map((row) => ({
      path: row.path,
      kind: row.kind,
      title: row.title,
      lines: row.start_line ? `${row.start_line}-${row.end_line}` : null,
      snippet: String(row.snippet || '').replace(/\s+/g, ' ').trim(),
      score: Number(row.score.toFixed(4)),
    })),
  };
}

function stats() {
  const conn = connection();
  const total = conn.prepare('SELECT COUNT(*) AS n FROM chunks').get().n;
  const byKind = conn.prepare('SELECT kind, COUNT(*) AS n FROM chunks GROUP BY kind').all();
  return { total, byKind, db: RAG_DB, snapshot: SNAPSHOT };
}

/* ------------------------------------------------------------- commit draft */

function git(args, cwd = ROOT) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 }).trim();
}

function stagedDiff(cwd = ROOT) {
  try {
    return git(['diff', '--cached', '--no-color', '--unified=0'], cwd);
  } catch (_) {
    return '';
  }
}

function changedFiles(cwd = ROOT) {
  try {
    const out = git(['diff', '--cached', '--name-status'], cwd);
    if (!out) return [];
    return out.split('\n').map((line) => {
      const [status, ...rest] = line.split('\t');
      return { status, path: rest.join('\t') };
    }).filter((row) => row.path);
  } catch (_) {
    return [];
  }
}

/**
 * Deterministic commit draft: pick a type from what actually changed, name the
 * dominant area, and summarise the file list. No model call, same input -> same
 * message, which keeps the history reviewable.
 */
function commitMessage({ diff = null, files = null, cwd = ROOT } = {}) {
  const patch = diff == null ? stagedDiff(cwd) : diff;
  const changed = files || changedFiles(cwd);

  if (!changed.length && !patch) {
    return { ok: false, error: 'NOTHING_STAGED', detail: 'stage something first: git add -A' };
  }

  const added = changed.filter((f) => f.status.startsWith('A')).length;
  const removed = changed.filter((f) => f.status.startsWith('D')).length;
  const tests = changed.filter((f) => /(^|\/)tests?\//.test(f.path) || /\.test\./.test(f.path)).length;
  const docs = changed.filter((f) => /\.(md|txt)$/.test(f.path)).length;
  const ui = changed.filter((f) => /^public\//.test(f.path)).length;
  const server = changed.filter((f) => /^server\.js$|^lib\//.test(f.path)).length;

  const touchesRoute = /^\+\s*app\.(get|post|put|patch|delete)\(/m.test(patch);
  const touchesTest = tests > 0;
  const onlyDocs = changed.every((f) => /\.(md|txt)$/.test(f.path));
  const onlyTests = changed.every((f) => /(^|\/)tests?\//.test(f.path) || /\.test\./.test(f.path));

  let type = 'chore';
  if (onlyDocs) type = 'docs';
  else if (onlyTests) type = 'test';
  else if (touchesRoute || added > 0 && server > 0) type = 'feat';
  else if (server > 0 || ui > 0) type = 'feat';

  /* The scope is the area with the most touched files, ties broken by order. */
  const scopes = [
    ['server', server],
    ['ui', ui],
    ['tests', tests],
    ['docs', docs],
  ].sort((a, b) => b[1] - a[1]);
  const scope = scopes[0][1] > 0 ? scopes[0][0] : null;

  const primary = changed
    .filter((f) => !/\.(md|txt)$/.test(f.path))
    .slice(0, 3)
    .map((f) => path.basename(f.path));
  const what = primary.length ? primary.join(', ') : `${changed.length} file(s)`;

  const subject = `${type}${scope ? `(${scope})` : ''}: ${added ? 'add' : 'update'} ${what}`.slice(0, 72);

  const bodyLines = [];
  bodyLines.push(`${changed.length} file(s) changed (${added} added, ${removed} removed)`);
  if (touchesRoute) bodyLines.push('Touches HTTP routes.');
  if (touchesTest) bodyLines.push('Includes test changes.');
  bodyLines.push('');
  for (const file of changed.slice(0, 12)) bodyLines.push(`- ${file.status} ${file.path}`);
  if (changed.length > 12) bodyLines.push(`- … ${changed.length - 12} more`);

  return {
    ok: true,
    subject,
    body: bodyLines.join('\n'),
    files: changed,
    stats: { added, removed, tests, docs, ui, server, touchesRoute },
  };
}

/* --------------------------------------------------------- device-to-device */

function exportTo(target = SNAPSHOT) {
  const conn = connection();
  const rows = conn.prepare('SELECT path, kind, title, start_line, end_line, text FROM chunks ORDER BY id').all();
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const body = rows.map((row) => JSON.stringify(row)).join('\n') + '\n';
  fs.writeFileSync(target, body, 'utf8');
  return { ok: true, path: target, chunks: rows.length, bytes: Buffer.byteLength(body) };
}

function importFrom(source = SNAPSHOT) {
  if (!fs.existsSync(source)) return { ok: false, error: 'SNAPSHOT_MISSING', path: source };
  const lines = fs.readFileSync(source, 'utf8').split('\n').filter(Boolean);
  const conn = connection();
  const insert = conn.prepare('INSERT INTO chunks (path, kind, title, start_line, end_line, text, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)');
  const now = new Date().toISOString();
  const run = conn.transaction(() => {
    conn.prepare('DELETE FROM chunks').run();
    for (const line of lines) {
      const row = JSON.parse(line);
      insert.run(row.path, row.kind, row.title, row.start_line, row.end_line, row.text, now);
    }
  });
  run();
  return { ok: true, path: source, chunks: lines.length };
}

function close() {
  try { db?.close(); } catch (_) { /* already closed */ }
  db = null;
}

module.exports = {
  index, query, stats, commitMessage, exportTo, importFrom, close,
  ROOT, RAG_DB, SNAPSHOT,
};