#!/usr/bin/env node
'use strict';

/**
 * NEXUS-BOUNTY :: active probe CLI
 *
 *   node scripts/inject.js --scan scan_abc123
 *   node scripts/inject.js --url "https://target.example/search?q=test" --families xss,sqli
 *   node scripts/inject.js --url "https://target.example/api/login" --method POST \
 *        --content-type application/json --body '{"user":"a","pass":"b"}' --families nosqli
 *
 * The engine is lib/inject.js. This file only parses arguments, loads endpoints
 * (from a scan artifact or explicit URLs), and prints findings. Persisting to a
 * scan happens through POST /api/inject/run, which the console uses.
 */

const fs = require('node:fs');
const path = require('node:path');
const { runProbe, FAMILIES } = require('../lib/inject');

const ROOT = path.join(__dirname, '..');

function usage() {
  console.log(`NEXUS active probe

  --scan <id>              endpoints from logs/<id>.endpoints.txt
  --url <url>              explicit target (repeatable)
  --families <list>        comma list or "all" (default all)
  --method <GET|POST>      method for explicit targets (default GET)
  --body <text>            request body for explicit targets
  --content-type <type>    content type for --body
  --header "Name: value"   extra header (repeatable)
  --max <n>                request budget (default 500)
  --rate <n>               requests per second (default 10, 0 = no delay)
  --per-family <n>         payloads per family per endpoint (default 5)
  --timeout <ms>           per-request timeout (default 8000)
  --json                   print the full JSON result
  --out <file>             write the JSON result to a file
  --quiet                  only print findings
  -h, --help               this text

Families: ${FAMILIES.join(', ')}`);
}

function parseArgs(argv) {
  const args = {
    urls: [], headers: [], families: 'all', max: 500, rate: 10,
    perFamily: 5, timeout: 8000, json: false, quiet: false, method: 'GET',
    body: undefined, contentType: undefined, scan: '', out: '',
  };
  for (let i = 2; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => argv[++i];
    switch (arg) {
      case '--scan': args.scan = String(next() || ''); break;
      case '--url': args.urls.push(String(next() || '')); break;
      case '--families': args.families = String(next() || 'all'); break;
      case '--method': args.method = String(next() || 'GET').toUpperCase(); break;
      case '--body': args.body = String(next() || ''); break;
      case '--content-type': args.contentType = String(next() || ''); break;
      case '--header': args.headers.push(String(next() || '')); break;
      case '--max': args.max = Number(next()) || 300; break;
      case '--rate': args.rate = Number(next()) || 0; break;
      case '--per-family': args.perFamily = Number(next()) || 5; break;
      case '--timeout': args.timeout = Number(next()) || 8000; break;
      case '--out': args.out = String(next() || ''); break;
      case '--json': args.json = true; break;
      case '--quiet': args.quiet = true; break;
      case '-h': case '--help': usage(); process.exit(0); break;
      default:
        console.error(`unknown option: ${arg}`);
        usage();
        process.exit(2);
    }
  }
  return args;
}

function headerObject(lines) {
  const out = {};
  for (const line of lines) {
    const at = line.indexOf(':');
    if (at <= 0) continue;
    const name = line.slice(0, at).trim();
    const value = line.slice(at + 1).trim();
    if (!/^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/.test(name) || /[\r\n]/.test(value)) continue;
    out[name] = value;
  }
  return out;
}

function endpointsFromScan(scanId) {
  const file = path.join(ROOT, 'logs', `${scanId}.endpoints.txt`);
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
}

function buildTargets(urls, options) {
  const seen = new Set();
  const out = [];
  for (const raw of urls) {
    let url;
    try { url = new URL(raw); } catch (_) { continue; }
    const key = `${url.host}${url.pathname}|${[...url.searchParams.keys()].sort().join(',')}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      url: url.toString(),
      method: options.method,
      headers: options.headers,
      ...(options.body !== undefined ? { body: options.body } : {}),
      ...(options.contentType ? { contentType: options.contentType } : {}),
    });
  }
  /* Endpoints with parameters first: they are where injection is possible. */
  return out.sort((a, b) => {
    const ap = (() => { try { return [...new URL(a.url).searchParams.keys()].length; } catch (_) { return 0; } })();
    const bp = (() => { try { return [...new URL(b.url).searchParams.keys()].length; } catch (_) { return 0; } })();
    return bp - ap;
  });
}

(async () => {
  const args = parseArgs(process.argv);
  if (!args.scan && args.urls.length === 0) {
    usage();
    process.exit(2);
  }

  const urls = args.scan ? endpointsFromScan(args.scan) : args.urls.slice();
  if (args.scan && args.urls.length) urls.push(...args.urls);
  if (!urls.length) {
    console.error(`no endpoints found${args.scan ? ` for scan ${args.scan}` : ''}`);
    process.exit(1);
  }

  const headers = headerObject(args.headers);
  const targets = buildTargets(urls, { ...args, headers });
  const result = await runProbe({
    targets,
    families: args.families,
    maxRequests: args.max,
    rateLimit: args.rate,
    perFamily: args.perFamily,
    timeoutMs: args.timeout,
    log: args.quiet ? () => {} : (line) => console.error(`[probe] ${line}`),
  });

  const payload = { ...result, scanId: args.scan || null, endpoints: targets.length };
  if (args.out) fs.writeFileSync(args.out, JSON.stringify(payload, null, 2));
  if (args.json) {
    console.log(JSON.stringify(payload, null, 2));
  } else {
    if (!result.findings.length) {
      console.log(`no findings · ${result.requests} request(s) · ${targets.length} endpoint(s)`);
    } else {
      for (const hit of result.findings) {
        console.log(`${hit.severity.padEnd(8)} ${hit.family.padEnd(14)} ${hit.endpoint}${hit.param ? ` [${hit.param}]` : ''}`);
        console.log(`         ${hit.evidence.matched}`);
        console.log(`         payload: ${hit.payload.slice(0, 120)}`);
      }
      console.log(`\n${result.findings.length} finding(s) · ${result.requests} request(s) · ${targets.length} endpoint(s)`);
    }
  }
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exit(1);
});