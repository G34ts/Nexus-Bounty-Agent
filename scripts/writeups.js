#!/usr/bin/env node
'use strict';

/**
 * NEXUS-BOUNTY :: writeup knowledge CLI
 * ---------------------------------------------------------------------------
 * The scanner tells you what an endpoint reacted to. This answers the two
 * questions that follow: *is that the real case or a coincidence*, and *what
 * do I try now that the obvious payload was filtered.*
 *
 *   node scripts/writeups.js list                       every case, most severe first
 *   node scripts/writeups.js list --severity High       High and above only
 *   node scripts/writeups.js search "graphql"           free text across all fields
 *   node scripts/writeups.js show ssti-jinja            the full case record
 *   node scripts/writeups.js bypass ssti-jinja "quotes" only the rungs that match
 *   node scripts/writeups.js brief idor-cross-account   paste-ready report block
 *   node scripts/writeups.js stats                      counts by severity
 *   node scripts/writeups.js fp                         the false-positive taxonomy
 *   node scripts/writeups.js fp --closes invalid        only the invalid closures
 *   node scripts/writeups.js fp check cors-permissive   pre-filing gate for one class
 */

const writeups = require('../lib/writeups');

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

function printCase(entry) {
  const lines = [
    '',
    `${entry.id}`,
    `  ${entry.class}  ·  ${entry.cwe}  ·  ${entry.severity}`,
    '',
    `  Scenario  ${entry.scenario}`,
    `  Proof     ${entry.confirm}`,
    `  Negative  ${entry.reject}`,
  ];
  if (entry.bypass && entry.bypass.length) {
    lines.push('', '  Bypass ladder (cheapest first)');
    entry.bypass.forEach((step, i) => {
      lines.push(`    ${String(i + 1).padStart(2)}. when ${step.when}`);
      lines.push(`        do   ${step.do}`);
    });
  }
  if (entry.chains && entry.chains.length) {
    lines.push('', '  Escalation');
    entry.chains.forEach((chain) => lines.push(`    -> ${chain.to}: ${chain.how}`));
  }
  if (entry.refs && entry.refs.length) {
    lines.push('', '  References');
    entry.refs.forEach((ref) => lines.push(`    - ${ref}`));
  }
  return lines.join('\n');
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const command = args._[0] || 'list';

  if (command === 'fp') {
    /* The pre-filing gate. Two shapes:
         fp                          every FP class
         fp "cors"                   search by class text
         fp --closes invalid         filter by verdict
         fp check cors-permissive    one class as the gate output            */
    if (args._[1] === 'check') {
      const text = writeups.fpCheck(args._[2]);
      if (!text) {
        console.error(`\n  unknown false-positive class "${args._[2]}". "fp" lists them.\n`);
        return 1;
      }
      console.log(`\n${text}\n`);
      return 0;
    }
    const q = args._.slice(1).join(' ') || args.q || '';
    const rows = writeups.falsePositive({ q, closes: args.closes });
    if (!rows.length) {
      console.log(`\n  no false-positive class matches "${q || args.closes}".\n`);
      return 1;
    }
    console.log('');
    for (const entry of rows) {
      console.log(`  ${entry.closes.padEnd(13)} ${entry.id.padEnd(26)} ${entry.class}`);
    }
    console.log(`\n  ${rows.length} class(es). "fp check <id>" for the gate.\n`);
    return 0;
  }

  if (command === 'stats') {
    const c = writeups.counts();
    console.log('');
    console.log(`  ${c.total} cases · ${c.bypassRungs} bypass rungs · ${c.chains} escalation chains`);
    console.log(`  ${c.falsePositives} false-positive classes`);
    console.log('');
    for (const severity of writeups.SEVERITY_ORDER.slice().reverse()) {
      console.log(`  ${severity.padEnd(9)} ${c.bySeverity[severity]}`);
    }
    console.log('');
    return 0;
  }

  if (command === 'list') {
    const rows = writeups.atLeast(args.severity || 'Low');
    console.log('');
    for (const entry of rows) {
      console.log(`  ${entry.severity.padEnd(9)} ${entry.id.padEnd(26)} ${entry.class}`);
    }
    console.log(`\n  ${rows.length} case(s)\n`);
    return 0;
  }

  if (command === 'search') {
    const q = args._.slice(1).join(' ') || args.q || '';
    const rows = writeups.search({ q, severity: args.severity });
    if (!rows.length) {
      console.log(`\n  no case matches "${q}". Try a class name (ssrf, jwt, ssti) or a symptom.\n`);
      return 1;
    }
    console.log('');
    for (const entry of rows) {
      console.log(`  ${entry.severity.padEnd(9)} ${entry.id.padEnd(26)} ${entry.class}`);
    }
    console.log(`\n  ${rows.length} match(es). "show <id>" for the full record.\n`);
    return 0;
  }

  if (command === 'show') {
    const entry = writeups.get(args._[1]);
    if (!entry) {
      console.error(`\n  unknown case "${args._[1]}". "list" shows every id.\n`);
      return 1;
    }
    console.log(printCase(entry));
    console.log('');
    return 0;
  }

  if (command === 'bypass') {
    const id = args._[1];
    const observed = args._.slice(2).join(' ');
    const ladder = writeups.bypassesFor(id, observed);
    if (!ladder.length) {
      console.error(`\n  no rung for "${id}" matching "${observed}".\n`);
      return 1;
    }
    console.log('');
    ladder.forEach((step, i) => {
      console.log(`  ${i + 1}. ${step.when}`);
      console.log(`     ${step.do}`);
      console.log('');
    });
    return 0;
  }

  if (command === 'brief') {
    const text = writeups.brief(args._[1]);
    if (!text) {
      console.error(`\n  unknown case "${args._[1]}".\n`);
      return 1;
    }
    console.log(`\n${text}\n`);
    return 0;
  }

  console.error(`\n  unknown command "${command}"`);
  console.error('  list | search <q> | show <id> | bypass <id> [observed] | brief <id> | stats');
  console.error('  fp [q] [--closes invalid|informative|duplicate|out-of-scope] | fp check <id>\n');
  return 1;
}

process.exitCode = main();
