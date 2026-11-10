'use strict';

/**
 * NEXUS-BOUNTY :: family probe templates
 * ---------------------------------------------------------------------------
 * The 19 family declarations are now registry templates (`family-xss`,
 * `family-open-redirect`, ...), not only batch-active-probe rows. This test
 * pins the adapter:
 *
 *   - every payload family has exactly one template, kebab-cased, with a
 *     description that names its source and a runnable param set;
 *   - a GET family (xss, open redirect) proves on the lab;
 *   - a body family (graphql) proves on the lab with method POST;
 *   - a root URL with no parameter yields no finding, because the selector
 *     correctly refuses to spend the budget on a shapeless endpoint.
 *
 * Run: node tests/family-templates-test.js
 */

const { spawn } = require('node:child_process');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const PORT = Number(process.env.FAMILY_TPL_PORT || 8171);
const BASE = `http://127.0.0.1:${PORT}`;
const LAB = path.join(__dirname, 'lab-server.js');

const results = [];
let failures = 0;
function ok(name, detail = '') {
  results.push('PASS');
  console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`);
}
function fail(name, detail = '') {
  failures += 1;
  results.push('FAIL');
  console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`);
}
function assert(name, cond, detail) {
  cond ? ok(name, detail) : fail(name, detail);
}

function startLab() {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [LAB, String(PORT)], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '';
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`lab did not start: ${output.slice(0, 400)}`));
    }, 8000);
    child.stdout.on('data', (chunk) => {
      output += chunk.toString();
      if (output.includes('lab listening')) {
        clearTimeout(timer);
        resolve(child);
      }
    });
    child.stderr.on('data', (chunk) => { output += chunk.toString(); });
  });
}

(async () => {
  console.log('\nNEXUS family probe templates test\n');

  const registry = require('../lib/scripts/registry');
  const familyScripts = require('../lib/scripts/family-scripts');
  const engine = require('../lib/scripts/engine');

  const declared = familyScripts.list();
  const templates = registry.list().filter((t) => t.category === 'Family probe');
  assert('one family template per family script', templates.length === declared.length, `${templates.length}/${declared.length}`);
  assert('family template ids are kebab-cased', templates.every((t) => /^family-[a-z0-9-]+$/.test(t.id)), templates.map((t) => t.id).join(','));
  assert('every family template names its source', templates.every((t) => /Source:/.test(t.description)));
  assert('every family template has method/body params', templates.every((t) => t.params.some((p) => p.name === 'method') && t.params.some((p) => p.name === 'body')));
  const mapped = new Set(templates.map((t) => t.id.replace(/^family-/, '').replace(/-/g, '_')));
  assert('every declared family is reachable', declared.every((s) => mapped.has(s.id)), [...mapped].join(','));

  let lab;
  try {
    lab = await startLab();
    await new Promise((r) => setTimeout(r, 200));

    const xss = await engine.runScript('family-xss', {
      target: `${BASE}/xss?q=1`, params: {}, maxRequests: 40, runTimeoutMs: 20000,
    });
    assert('family-xss proves on a query parameter', xss.ok && xss.findings.length > 0,
      `${xss.findings.length} finding(s)${xss.error ? `, ${xss.error}` : ''}`);

    const redirect = await engine.runScript('family-open-redirect', {
      target: `${BASE}/redirect?next=/`, params: {}, maxRequests: 40, runTimeoutMs: 20000,
    });
    assert('family-open-redirect proves on a redirect parameter', redirect.ok && redirect.findings.length > 0,
      `${redirect.findings.length} finding(s)`);

    const graphql = await engine.runScript('family-graphql', {
      target: `${BASE}/graphql`,
      params: { method: 'POST', body: '{"query":"{__typename}"}', contentType: 'application/json' },
      maxRequests: 40,
      runTimeoutMs: 20000,
    });
    assert('family-graphql proves with a POST body', graphql.ok && graphql.findings.length > 0,
      `${graphql.findings.length} finding(s)${graphql.error ? `, ${graphql.error}` : ''}`);

    const shapeless = await engine.runScript('family-xss', {
      target: `${BASE}/`, params: {}, maxRequests: 40, runTimeoutMs: 20000,
    });
    assert('a shapeless root spends nothing and reports none', shapeless.ok && shapeless.findings.length === 0,
      `${shapeless.findings.length} finding(s)`);
    assert('the shapeless run says why', shapeless.logs.some((line) => /not-applicable/.test(line)), shapeless.logs.slice(-2).join(' | '));
  } finally {
    if (lab) lab.kill();
  }

  console.log(`\n  ${results.filter((r) => r === 'PASS').length} passed, ${failures} failed\n`);
  process.exitCode = failures ? 1 : 0;
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});