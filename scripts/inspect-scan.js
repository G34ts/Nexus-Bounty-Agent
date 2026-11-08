'use strict';
/* Ad-hoc inspector: dump the last scan's early events so the family/tag
   selection that armed the strip can be read back. Read-only. */
const Database = require('better-sqlite3');
const db = new Database(process.argv[2] || 'database/nexus.db', { readonly: true });

const id = process.argv[3];
if (!id) {
  const rows = db.prepare('select id, target_id, status, started_at from scans order by rowid desc limit 5').all();
  console.log(rows);
  process.exit(0);
}
const rows = db.prepare('select stage, line from scan_events where scan_id = ? order by id asc limit 40').all(id);
for (const r of rows) console.log(`${r.stage} | ${r.line.slice(0, 260)}`);
console.log('--- findings:', db.prepare('select count(*) c from findings where scan_id = ?').get(id));