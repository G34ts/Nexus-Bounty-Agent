#!/usr/bin/env node
'use strict';

/**
 * NEXUS-BOUNTY :: script template runner
 * ---------------------------------------------------------------------------
 *   node scripts/run-script.js --list
 *   node scripts/run-script.js xss-reflect --target https://target.example/search
 *   node scripts/run-script.js sqli-error --target https://target.example/product \
 *     --param id=1 --param path=/product
 *
 * The CLI uses lib/scripts/guard.js (config/scope.json) before a template runs.
 * The HTTP API uses the server's vetTarget() instead; both fail closed.
 */

const path = require('node:path');
const crypto = require('node:crypto');
const fs = require('node:fs');
const registry = require('../lib/scripts/registry');
const rolesModule = require('../lib/scripts/roles');
const { runScript } = require('../lib/scripts/engine');
const { checkTarget } = require('../lib/scripts/guard');

function usage() {
  console.log(`NEXUS script templates

  node scripts/run-script.js --list
  node scripts/run-script.js <id> --target <url> [options]

Options:
  --target <url>           target URL (required to run)
  --param <key=value>      template parameter (repeatable)
  --max <n>                request budget (default 120)
  --timeout <seconds>      per-request timeout (default 12)
  --run-timeout <seconds>  whole-run timeout (default 120)
  --cookie <value>         Cookie header for authenticated runs
  --roles-file <path>      JSON identities: [{ "name":"victim","cookie":"sid=…" }, …]
  --header <name:value>    extra header (repeatable)
  --insecure               accept self-signed TLS
  --proxy <url>            http(s):// or socks5://host:port egress
  --confirm                required for intrusive templates
  --json                   print the raw result as JSON
  --list                   list templates

Examples:
  node scripts/run-script.js --list
  node scripts/run-script.js security-headers --target https://target.example
  node scripts/run-script.js cors-misconfig --target https://target.example/api/me
  node scripts/run-script.js race-condition --target https://target.example/redeem --confirm

Scope is enforced from config/scope.json. A private lab target must be listed
in privateAllowlist before the CLI will touch it.`);
}

function parseArgs(argv) {
  const out = { params: {}, headers: {}, json: false, list: false, confirm: false, insecure: false };
  const rest = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--list') out.list = true;
    else if (arg === '--json') out.json = true;
    else if (arg === '--confirm') out.confirm = true;
    else if (arg === '--insecure') out.insecure = true;
    else if (arg === '--proxy') out.proxy = argv[++i];
    else if (arg === '--target') out.target = argv[++i];
    else if (arg === '--max') out.max = Number(argv[++i]);
    else if (arg === '--timeout') out.timeout = Number(argv[++i]);
    else if (arg === '--run-timeout') out.runTimeout = Number(argv[++i]);
    else if (arg === '--cookie') out.cookie = argv[++i];
    else if (arg === '--roles-file') out.rolesFile = argv[++i];
    else if (arg === '--param') {
      const pair = String(argv[++i] || '');
      const at = pair.indexOf('=');
      if (at > 0) out.params[pair.slice(0, at)] = pair.slice(at + 1);
    } else if (arg === '--header') {
      const pair = String(argv[++i] || '');
      const at = pair.indexOf(':');
      if (at > 0) out.headers[pair.slice(0, at).trim()] = pair.slice(at + 1).trim();
    } else if (arg === '-h' || arg === '--help') out.help = true;
    else rest.push(arg);
  }
  out.id = rest[0];
  return out;
}

function severityRank(value) {
  return { Critical: 0, High: 1, Med: 2, Low: 3 }[value] ?? 4;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) return usage();

  if (args.list || !args.id) {
    const categories = registry.categories();
    console.log(`NEXUS script templates · ${registry.list().length} across ${categories.length} categories\n`);
    for (const category of categories) {
      console.log(`${category.name} (${category.count})`);
      for (const template of registry.list().filter((item) => item.category === category.name)) {
        const flag = template.intrusive ? ' [intrusive]' : '';
        console.log(`  ${template.id.padEnd(24)} ${template.severity.padEnd(8)} ${template.name}${flag}`);
      }
      console.log('');
    }
    return;
  }

  const template = registry.get(args.id);
  if (!template) {
    console.error(`unknown script: ${args.id}`);
    console.error(`run --list to see the ${registry.list().length} templates`);
    process.exitCode = 2;
    return;
  }
  if (!args.target) {
    console.error('--target is required');
    process.exitCode = 2;
    return;
  }
  if (template.intrusive && !args.confirm) {
    console.error(`${template.name} is intrusive. Re-run with --confirm after reading its description.`);
    process.exitCode = 2;
    return;
  }

  const guard = await checkTarget(args.target);
  if (!guard.ok) {
    console.error(`scope rejected: ${guard.code} — ${guard.reason}`);
    process.exitCode = 3;
    return;
  }

  let roleNames = null;
  if (args.rolesFile) {
    try {
      const text = fs.readFileSync(path.resolve(String(args.rolesFile)), 'utf8');
      roleNames = [...rolesModule.parseRoles(text).keys()];
      args.rolesRaw = text;
    } catch (err) {
      console.error(`roles file rejected: ${String(err.message || err).slice(0, 200)}`);
      process.exitCode = 2;
      return;
    }
  }

  if (!args.json) {
    console.log(`
${template.name} · ${template.severity} · ${template.category}`);
    console.log(`target ${guard.url}`);
    if (roleNames) console.log(`roles ${roleNames.join(', ')}`);
    console.log(`running ${template.id}...
`);
  }

  /* The CLI is a first-class surface: a run that only prints a finding leaves no
     history, so the operator cannot compare two invocations. Record it in the
     same table the API uses; an unavailable DB must not stop the probe. */
  let store = null;
  let runId = null;
  try {
    store = require('../database/db');
    runId = `srun_cli_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`;
    store.createScriptRun({ id: runId, scriptId: template.id, target: guard.url, params: args.params || {} });
  } catch (err) {
    console.error(`[script] history not recorded: ${String(err.message || err).slice(0, 160)}`);
    store = null;
    runId = null;
  }

  const result = await runScript(template.id, {
    target: guard.url,
    params: args.params,
    maxRequests: args.max,
    timeoutMs: args.timeout ? args.timeout * 1000 : undefined,
    runTimeoutMs: args.runTimeout ? args.runTimeout * 1000 : undefined,
    cookie: args.cookie,
    headers: args.headers,
    roles: args.rolesRaw,
    proxy: args.proxy,
    insecure: args.insecure,
    onEvent: args.json ? null : (event) => {
      if (event.type === 'log') console.log(`  · ${event.data.line}`);
      if (event.type === 'finding') console.log(`  HIT ${event.data.severity} ${event.data.title}`);
    },
  });

  if (args.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`\nrequests ${result.requests} · ${result.durationMs}ms · ${result.findings.length} finding(s)`);
    for (const finding of [...result.findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity))) {
      console.log(`\n[${finding.severity}] ${finding.title}`);
      console.log(`  ${finding.endpoint}`);
      if (finding.param) console.log(`  param: ${finding.param}`);
      if (finding.payload) console.log(`  payload: ${finding.payload.slice(0, 200)}`);
      console.log(`  confidence: ${finding.confidence}`);
      if (finding.evidence) console.log(`  evidence: ${JSON.stringify(finding.evidence).slice(0, 600)}`);
    }
    if (!result.ok) console.error(`\nrun failed: ${result.error}`);
  }

  if (store && runId) {
    try {
      store.finishScriptRun(runId, {
        status: result.ok ? 'completed' : 'failed',
        result,
        error: result.ok ? null : result.error,
        requests: result.requests || 0,
        findings: result.findings?.length || 0,
      });
      store.audit('script.run', {
        runId,
        scriptId: template.id,
        target: guard.url,
        status: result.ok ? 'completed' : 'failed',
        requests: result.requests || 0,
        findings: result.findings?.length || 0,
        source: 'cli',
      });
    } catch (err) {
      console.error(`[script] history not finalised: ${String(err.message || err).slice(0, 160)}`);
    }
  }

  process.exitCode = result.ok ? 0 : 1;
}

main().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});