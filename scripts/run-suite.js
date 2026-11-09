#!/usr/bin/env node
'use strict';

/**
 * NEXUS-BOUNTY :: suite runner CLI
 * ---------------------------------------------------------------------------
 *   node scripts/run-suite.js dvwa   --target http://192.168.3.2/ --confirm
 *   node scripts/run-suite.js evolve --target https://target.example/
 *
 * Scope is enforced from config/scope.json before the first request (same
 * guard the template CLI uses). A private lab target must be listed in
 * privateAllowlist.
 */

const path = require('node:path');
const { runSuite, writeReport } = require('../lib/scripts/suites/runner');

const SUITES = {
  dvwa: () => require('../lib/scripts/suites/dvwa'),
  evolve: () => require('../lib/scripts/suites/evolve'),
};

const C = {
  reset: '\u001b[0m',
  dim: '\u001b[2m',
  bold: '\u001b[1m',
  red: '\u001b[31m',
  green: '\u001b[32m',
  yellow: '\u001b[33m',
  cyan: '\u001b[36m',
  magenta: '\u001b[35m',
};
const COLOR = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
const paint = (code, text) => (COLOR ? `${code}${text}${C.reset}` : text);

function usage() {
  console.log(`NEXUS suite runner

  node scripts/run-suite.js <dvwa|evolve> --target <url> [options]

Options:
  --target <url>        target base URL (required)
  --user <name>         login user (dvwa)
  --pass <password>     login password (dvwa)
  --level <level>       DVWA security level to pin: low|medium|high|impossible
  --cookie <value>      existing Cookie header (skips login)
  --confirm             allow intrusive checks (upload, destructive CSRF proof)
  --only <id,id>        run only these check ids
  --skip <id,id>        skip these check ids
  --max <n>             request budget (default per suite)
  --timeout <seconds>   per-request timeout
  --delay <ms>          delay between requests
  --insecure            accept self-signed TLS
  --json                print the full report as JSON
  --no-report           do not write security-reports/<suite>-<host>.json/.md
  --quiet               only print the summary table

Suites:
  dvwa     DVWA module-by-module audit (21 checks, login + security level)
  evolve   adaptive, target-agnostic: fingerprint → crawl → probe → exploit → chain

Examples:
  node scripts/run-suite.js dvwa --target http://192.168.3.2/ --confirm
  node scripts/run-suite.js evolve --target http://192.168.3.2/ --max 120
  node scripts/run-suite.js evolve --target https://target.example/ --cookie "session=…"`);
}

function parseArgs(argv) {
  const out = { only: [], skip: [], json: false, confirm: false, insecure: false, report: true, quiet: false };
  const rest = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--target') out.target = argv[++i];
    else if (arg === '--user') out.user = argv[++i];
    else if (arg === '--pass') out.pass = argv[++i];
    else if (arg === '--level') out.level = argv[++i];
    else if (arg === '--cookie') out.cookie = argv[++i];
    else if (arg === '--max') out.max = Number(argv[++i]);
    else if (arg === '--timeout') out.timeout = Number(argv[++i]);
    else if (arg === '--delay') out.delay = Number(argv[++i]);
    else if (arg === '--only') out.only = String(argv[++i] || '').split(',').map((s) => s.trim()).filter(Boolean);
    else if (arg === '--skip') out.skip = String(argv[++i] || '').split(',').map((s) => s.trim()).filter(Boolean);
    else if (arg === '--confirm') out.confirm = true;
    else if (arg === '--insecure') out.insecure = true;
    else if (arg === '--json') out.json = true;
    else if (arg === '--no-report') out.report = false;
    else if (arg === '--quiet') out.quiet = true;
    else if (arg === '-h' || arg === '--help') out.help = true;
    else rest.push(arg);
  }
  out.suite = rest[0];
  return out;
}

const STATUS_STYLE = {
  proven: () => paint(C.red + C.bold, 'HIT '),
  blocked: () => paint(C.yellow, 'WAF '),
  'not-vulnerable': () => paint(C.green, 'ok  '),
  skipped: () => paint(C.dim, '--  '),
  error: () => paint(C.magenta, 'ERR '),
  inconclusive: () => paint(C.cyan, '??  '),
};

function printReport(report, options) {
  const s = report.summary;
  console.log('');
  console.log(paint(C.bold, `${report.suite.name} · v${report.suite.version}`));
  console.log(`target   ${report.target}`);
  if (report.preflight && report.preflight.level) {
    const who = report.preflight.creds ? report.preflight.creds.username : 'cookie';
    console.log(`session  ${who} · security=${report.preflight.level}${report.preflight.loggedIn ? '' : paint(C.yellow, ' (not logged in)')}`);
  }
  if (report.waf.detected) {
    console.log(`edge     ${paint(C.yellow, report.waf.vendor || 'WAF')} (${report.waf.signature}) · ${report.waf.blocks} blocked / ${report.waf.passes} passed`);
  } else {
    console.log(`edge     ${paint(C.green, 'no filter detected')}`);
  }
  console.log('');

  for (const result of report.results) {
    const style = STATUS_STYLE[result.status] || STATUS_STYLE.inconclusive;
    const severity = result.severity.padEnd(8);
    const id = result.id.padEnd(22);
    const note = (result.note || '').replace(/\s+/g, ' ');
    const clipped = note.length > 96 ? `${note.slice(0, 93)}...` : note;
    console.log(`  ${style()} ${id} ${severity} ${clipped}`);
  }

  console.log('');
  console.log(
    `${paint(C.bold, String(s.proven))} proven · ${s.blocked} blocked · ${s.notVulnerable} not vulnerable · ` +
      `${s.skipped} skipped · ${s.error} error · ${report.requests} requests · ${(report.durationMs / 1000).toFixed(1)}s`,
  );

  const proven = report.results.filter((r) => r.status === 'proven' && r.severity !== 'Info');
  if (proven.length && !options.quiet) {
    console.log('');
    console.log(paint(C.bold, 'Findings'));
    for (const r of proven) {
      console.log('');
      console.log(`  [${r.severity}] ${r.title}`);
      if (r.endpoint) console.log(`    ${r.endpoint}`);
      if (r.param) console.log(`    param    ${r.param}`);
      if (r.payload) console.log(`    payload  ${r.payload.slice(0, 180)}`);
      if (r.note) console.log(`    ${r.note.slice(0, 300)}`);
    }
  }

  if (report.chains.length && !options.quiet) {
    console.log('');
    console.log(paint(C.bold, 'Chains'));
    for (const chain of report.chains) console.log(`  ${chain.name} (${chain.impact}): ${chain.steps.join(' → ')}`);
  }

  const blocked = report.results.filter((r) => r.status === 'blocked');
  if (blocked.length && !options.quiet) {
    console.log('');
    console.log(paint(C.yellow, `${blocked.length} check(s) never reached the app — do not read them as clean.`));
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.suite) return usage();
  const load = SUITES[args.suite];
  if (!load) {
    console.error(`unknown suite "${args.suite}" (expected: ${Object.keys(SUITES).join(', ')})`);
    process.exitCode = 2;
    return;
  }
  if (!args.target) {
    console.error('--target is required');
    process.exitCode = 2;
    return;
  }

  const suite = load();
  const options = {};
  if (args.level) options.level = args.level;
  if (args.user) options.username = args.user;
  if (args.pass) options.password = args.pass;

  if (!args.json) {
    console.log(`\n${paint(C.bold, suite.name)} · ${suite.checks.length} checks`);
    console.log(`target ${args.target}`);
  }

  let report;
  try {
    report = await runSuite(suite, {
      target: args.target,
      cookie: args.cookie,
      maxRequests: args.max,
      timeoutMs: args.timeout ? args.timeout * 1000 : undefined,
      delayMs: args.delay,
      insecure: args.insecure,
      confirm: args.confirm,
      only: args.only.length ? args.only : null,
      skip: args.skip,
      options,
      onEvent: args.json ? null : (event) => {
        if (event.type === 'check.start' && !args.quiet) process.stdout.write(paint(C.dim, `\r  · ${event.check.padEnd(22)}`));
      },
    });
  } catch (err) {
    console.error(`\n${err.code ? `[${err.code}] ` : ''}${err.message}`);
    process.exitCode = err.code === 'OUT_OF_SCOPE' || err.code === 'PRIVATE_IP_NOT_ALLOWED' ? 3 : 1;
    return;
  }

  if (args.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    process.stdout.write('\r' + ' '.repeat(40) + '\r');
    printReport(report, args);
  }

  if (args.report) {
    const written = writeReport(report, { dir: path.join(__dirname, '..', 'security-reports') });
    if (!args.json) {
      console.log('');
      console.log(`report   ${written.mdPath}`);
      console.log(`         ${written.jsonPath}`);
    }
  }

  process.exitCode = report.summary.error > 0 && report.summary.proven === 0 ? 1 : 0;
}

main().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});