#!/usr/bin/env node
'use strict';

/**
 * NEXUS-BOUNTY :: research candidate CLI
 * ---------------------------------------------------------------------------
 * `docs/research-intake.md` says research proposes and a fixture disposes.
 * This is the tool that moves a lead along that path, and it is deliberately
 * impossible to shortcut: `promote` refuses until a fixture AND a control are
 * recorded on the candidate.
 *
 *   node scripts/research.js list                    every candidate, by status
 *   node scripts/research.js list --status candidate only unstarted leads
 *   node scripts/research.js show <id>               the full record
 *   node scripts/research.js add --file lead.json    ingest one candidate
 *   node scripts/research.js fixture <id> --path tests/scripts-test.js#x
 *   node scripts/research.js control <id> --ref control:same-host-value...
 *   node scripts/research.js promote <id>            gated on fixture+control
 *   node scripts/research.js reject <id> --reason "…"
 *   node scripts/research.js stats                   counts by status and class
 *
 * It never edits a template and never runs a scan. Promotion here means "this
 * lead has earned a fixture", not "this check is live".
 */

const fs = require('node:fs');
const research = require('../lib/research');

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith('--')) { out[key] = next; i += 1; }
      else out[key] = true;
    } else {
      out._.push(arg);
    }
  }
  return out;
}

const STATUS_LABEL = {
  candidate: 'candidate',
  'needs-source-review': 'needs source review',
  'needs-fixture': 'needs fixture',
  'needs-control': 'needs control',
  'fixture-proven': 'fixture proven',
  promoted: 'promoted',
  rejected: 'rejected',
  stale: 'stale',
};

function printList(rows) {
  if (!rows.length) {
    console.log('no candidates yet. add one with: node scripts/research.js add --file lead.json');
    return;
  }
  const width = Math.max(...rows.map((r) => String(r.id).length), 10);
  console.log(`${'id'.padEnd(width)}  ${'status'.padEnd(16)}  ${'class'.padEnd(22)}  fixture`);
  for (const row of rows) {
    const status = STATUS_LABEL[row.status] || row.status;
    console.log(`${String(row.id).padEnd(width)}  ${status.padEnd(16)}  ${String(row.class).padEnd(22)}  ${row.fixture ? 'yes' : '-'}`);
  }
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const command = args._[0] || 'list';
  const id = args._[1];

  switch (command) {
    case 'list': {
      let rows = research.list();
      if (args.status) rows = rows.filter((row) => row.status === args.status);
      if (args.class) rows = rows.filter((row) => row.class === args.class);
      printList(rows);
      return 0;
    }

    case 'show': {
      if (!id) { console.error('usage: research.js show <id>'); return 2; }
      const record = research.get(id);
      if (!record) { console.error(`no candidate "${id}"`); return 1; }
      console.log(JSON.stringify(record, null, 2));
      return 0;
    }

    case 'add': {
      if (!args.file) { console.error('usage: research.js add --file lead.json'); return 2; }
      let payload;
      try {
        payload = JSON.parse(fs.readFileSync(String(args.file), 'utf8'));
      } catch (err) {
        console.error(`could not read ${args.file}: ${err.message}`);
        return 2;
      }
      const result = research.add(payload);
      if (!result.ok) {
        console.error(`rejected: ${result.error}${result.detail ? ` · ${result.detail}` : ''}`);
        return 1;
      }
      console.log(`${result.replaced ? 'updated' : 'added'} ${result.candidate.id} (${result.candidate.status})`);
      return 0;
    }

    case 'fixture': {
      if (!id || !args.path) { console.error('usage: research.js fixture <id> --path <fixture-ref>'); return 2; }
      const record = research.get(id);
      if (!record) { console.error(`no candidate "${id}"`); return 1; }
      /* setStatus owns the write, so the fixture goes THROUGH it. Setting the
         field on a copy returned by get() persisted nothing: the next `control`
         command then saw an empty fixture and stepped the ladder backwards to
         needs-fixture. */
      const next = record.control ? 'fixture-proven' : 'needs-control';
      const result = research.setStatus(record.id, next, {
        reason: `fixture recorded: ${args.path}`,
        fixture: String(args.path),
      });
      if (!result.ok) { console.error(result.detail || result.error); return 1; }
      console.log(`${record.id} · fixture recorded · now ${result.candidate.status}`);
      return 0;
    }

    case 'control': {
      if (!id || !args.ref) { console.error('usage: research.js control <id> --ref <control:name>'); return 2; }
      const record = research.get(id);
      if (!record) { console.error(`no candidate "${id}"`); return 1; }
      const next = record.fixture ? 'fixture-proven' : 'needs-fixture';
      const result = research.setStatus(record.id, next, {
        reason: `control recorded: ${args.ref}`,
        control: String(args.ref),
      });
      if (!result.ok) { console.error(result.detail || result.error); return 1; }
      console.log(`${record.id} · control recorded · now ${result.candidate.status}`);
      return 0;
    }

    case 'promote': {
      if (!id) { console.error('usage: research.js promote <id>'); return 2; }
      const result = research.setStatus(id, 'promoted', { reason: args.reason || 'fixture and control proven' });
      if (!result.ok) {
        console.error(`cannot promote: ${result.error}${result.detail ? ` · ${result.detail}` : ''}`);
        return 1;
      }
      console.log(`${result.candidate.id} · promoted (fixture: ${result.candidate.fixture})`);
      return 0;
    }

    case 'reject': {
      if (!id) { console.error('usage: research.js reject <id> --reason "…"'); return 2; }
      const result = research.setStatus(id, 'rejected', { reason: args.reason || 'no reason given' });
      if (!result.ok) { console.error(result.detail || result.error); return 1; }
      console.log(`${result.candidate.id} · rejected`);
      return 0;
    }

    case 'stats': {
      const stats = research.counts();
      console.log(`candidates: ${stats.total} · promoted: ${stats.promoted} · with fixture: ${stats.withFixture}`);
      for (const [status, count] of Object.entries(stats.byStatus).sort()) {
        console.log(`  ${(STATUS_LABEL[status] || status).padEnd(18)} ${count}`);
      }
      if (Object.keys(stats.byClass).length) {
        console.log('by class:');
        for (const [cls, count] of Object.entries(stats.byClass).sort()) console.log(`  ${cls.padEnd(24)} ${count}`);
      }
      return 0;
    }

    default:
      console.error(`unknown command "${command}". try: list | show | add | fixture | control | promote | reject | stats`);
      return 2;
  }
}

process.exit(main());