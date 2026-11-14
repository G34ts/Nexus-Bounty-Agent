'use strict';

/**
 * NEXUS-BOUNTY :: suite tests
 * ---------------------------------------------------------------------------
 * Two things are being protected here:
 *
 *   1. The primitives — WAF detection, ladder selection, token scraping,
 *      multipart encoding, scope refusal. These are unit-level and fast.
 *   2. The evolve suite end-to-end against the fixture lab: discovery must
 *      find the injection points, the probe must select the right classes, and
 *      the proof steps must fire on xss/sqli/ssti/lfi/ssrf. A suite that stops
 *      proving those on a lab that is vulnerable by construction is broken,
 *      no matter what its report says.
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const PORT = Number(process.env.SUITE_LAB_PORT || 8132);
const LAB = path.join(__dirname, 'lab-server.js');

const waf = require(path.join(ROOT, 'lib/scripts/waf'));
const { Session } = require(path.join(ROOT, 'lib/scripts/session'));
const { runSuite, writeReport, markdown } = require(path.join(ROOT, 'lib/scripts/suites/runner'));
const dvwa = require(path.join(ROOT, 'lib/scripts/suites/dvwa'));
const evolve = require(path.join(ROOT, 'lib/scripts/suites/evolve'));

const results = [];
let failures = 0;

function ok(name, detail = '') {
  results.push({ status: 'PASS', name });
  console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`);
}
function fail(name, detail = '') {
  failures += 1;
  results.push({ status: 'FAIL', name });
  console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`);
}
function assert(name, condition, detail) {
  condition ? ok(name, detail) : fail(name, detail);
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

const RULES = {
  outOfScope: ['*.gov', '*.mil', 'example.com', 'example.net', 'example.org', 'localhost'],
  blockedCidrs: ['0.0.0.0/8', '10.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16'],
  privateAllowlist: ['127.0.0.0/8'],
};

function unitTests() {
  console.log('\nunit: edge filter');

  const blockPage = '<html><body><H2>Error</H2><p>This page can\'t be displayed. Contact support for additional information.<br/>The incident ID is: 7699702650246200910.</p></body></html>';
  const detected = waf.detect({ status: 200, headers: {}, body: blockPage });
  assert('incident-id block page is detected', detected.blocked && detected.vendor.includes('NGFW'), detected.signature);

  const clean = waf.detect({ status: 200, headers: {}, body: '<html><title>Portal</title><h1>ok</h1></html>' });
  assert('a normal page is not a block', clean.blocked === false);

  const cloudflare = waf.detect({ status: 403, headers: { 'cf-ray': 'abc123' }, body: 'Access denied' });
  assert('Cloudflare is identified by its response header', cloudflare.vendor === 'Cloudflare');

  const modsec = waf.detect({ status: 406, headers: {}, body: 'Not Acceptable! ModSecurity' });
  assert('ModSecurity 406 is identified', modsec.vendor.includes('ModSecurity'));

  console.log('\nunit: ladders');
  assert('all seven classes carry ladders', ['sqli', 'xss', 'lfi', 'ssti', 'cmdi', 'redirect', 'ssrf'].every((name) => waf.LADDERS[name].length >= 5));
  const identity = waf.LADDERS.sqli[0];
  assert('identity rung is first and unencoded', identity.id === 'identity' && identity.wrap('1') === '1');
  const rotated = waf.ladderFor('sqli', 3);
  assert('learned rung rotates to the front', rotated[0].id === waf.LADDERS.sqli[3].id, rotated[0].id);
  assert('rotation still returns every rung once', rotated.length === waf.LADDERS.sqli.length &&
    new Set(rotated.map((r) => r.id)).size === waf.LADDERS.sqli.length);

  console.log('\nunit: session primitives');
  const form = '<input type="hidden" name="user_token" value="abc123" />';
  assert('token scraped from name-then-value markup', Session.token(form, 'user_token') === 'abc123');
  const reversed = '<input value="xyz789" name="csrf_token" type="hidden">';
  assert('token scraped from value-then-name markup', Session.token(reversed, 'csrf_token') === 'xyz789');
  assert('missing token returns empty string', Session.token('<html></html>', 'nope') === '');

  const multipart = Session.multipart([
    { name: 'field', value: 'a' },
    { name: 'uploaded', filename: 'x.php', contentType: 'application/x-php', data: '<?php echo 1; ?>' },
  ]);
  const raw = multipart.body.toString('utf8');
  assert('multipart carries a boundary', /^multipart\/form-data; boundary=----NexusBoundary/.test(multipart.contentType));
  assert('multipart carries the filename', raw.includes('filename="x.php"'));
  assert('multipart carries the file body', raw.includes('<?php echo 1; ?>'));
  assert('multipart terminates with the closing boundary', raw.trimEnd().endsWith('--'));

  console.log('\nunit: suite shape');
  const ids = dvwa.checks.map((c) => c.id);
  assert('dvwa exposes 21 checks', dvwa.checks.length === 21, String(dvwa.checks.length));
  assert('dvwa check ids are unique', new Set(ids).size === ids.length);
  assert('dvwa every check has a run function', dvwa.checks.every((c) => typeof c.run === 'function' && c.title && c.severity));
  assert('dvwa marks upload as intrusive', dvwa.checks.find((c) => c.id === 'file-upload-rce').intrusive === true);
  assert('evolve exposes 21 checks', evolve.checks.length === 21, String(evolve.checks.length));
  assert('evolve check ids are unique', new Set(evolve.checks.map((c) => c.id)).size === evolve.checks.length);

  const dvwaChains = dvwa.chains([{ id: 'file-upload-rce', status: 'proven', title: 'PHP upload executes — webshell RCE' }]);
  assert('dvwa derives the webshell chain', dvwaChains.some((c) => c.name === 'Webshell' && c.impact === 'Critical'));
  const chainCoverage = dvwa.chains([{ id: 'xss-reflected', status: 'blocked' }]);
  assert('dvwa reports a coverage gap for blocked checks', chainCoverage.some((c) => c.name === 'Coverage gap'));
}

async function guardTests() {
  console.log('\nunit: scope guard');
  let rejected = null;
  try {
    await runSuite(evolve, { target: 'https://example.com/', rules: RULES });
  } catch (err) {
    rejected = err;
  }
  assert('out-of-scope host is refused before any request', rejected && rejected.code === 'OUT_OF_SCOPE', rejected && rejected.code);

  let privateRejected = null;
  try {
    await runSuite(evolve, {
      target: 'http://10.1.2.3/',
      rules: { ...RULES, privateAllowlist: [] },
    });
  } catch (err) {
    privateRejected = err;
  }
  /* When an enforced program scope is imported it refuses this private address
     before the private-IP rule is ever consulted, so the code is
     NOT_IN_IMPORTED_SCOPE instead. Both are a refusal before any request is
     made, which is the property under test; asserting only the private-IP code
     made the suite fail on any machine with a real engagement loaded. */
  assert(
    'private address outside the allowlist is refused',
    privateRejected && ['PRIVATE_IP_NOT_ALLOWED', 'NOT_IN_IMPORTED_SCOPE'].includes(privateRejected.code),
    privateRejected && privateRejected.code
  );
}

async function evolveRun() {
  console.log('\ne2e: evolve against the lab');
  /* The lab lives on 127.0.0.1, which an enforced program scope refuses before
     a single request is made. Skipping is the honest outcome there: the e2e
     path cannot run against a loopback lab while a real engagement is imported,
     and pretending it passed would hide that the guard is doing its job. */
  const importedScope = (() => {
    try {
      const doc = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'config', 'scope-targets.json'), 'utf8'));
      return doc && doc.enforced ? doc : null;
    } catch (_) { return null; }
  })();
  if (importedScope) {
    console.log(`  SKIP  e2e lab run — an enforced program scope is imported (${importedScope.source || 'config/scope-targets.json'}) and refuses loopback`);
    return;
  }

  const report = await runSuite(evolve, {
    target: `http://127.0.0.1:${PORT}/`,
    maxRequests: 520,
    rules: RULES,
  });

  const byId = Object.fromEntries(report.results.map((r) => [r.id, r]));
  assert('run completed without transport errors', report.summary.error === 0, `${report.summary.error} error(s)`);
  assert('discovery mapped the surface', byId.discover.status === 'proven' && (byId.discover.evidence.livePaths || []).length > 5,
    `${(byId.discover.evidence.livePaths || []).length} live path(s)`);
  assert('probe selected multiple classes', byId.probe.status === 'proven', byId.probe.note);
  assert('xss proven', byId.xss.status === 'proven', byId.xss.title);
  assert('sqli proven', byId.sqli.status === 'proven', byId.sqli.title);
  assert('ssti proven', byId.ssti.status === 'proven', byId.ssti.title);
  assert('lfi proven', byId.lfi.status === 'proven', byId.lfi.title);
  assert('open redirect proven', byId['open-redirect'].status === 'proven', byId['open-redirect'].title);
  assert('ssrf proven', byId.ssrf.status === 'proven', byId.ssrf.title);
  assert('exposed files proven', byId['exposed-files'].status === 'proven', byId['exposed-files'].note);
  assert('commands that were never selected are reported skipped, not clean',
    byId.upload.status === 'skipped' && /confirm/.test(byId.upload.note), byId.upload.note);
  assert('chains derived from the proven set', report.chains.length >= 2, report.chains.map((c) => c.name).join(', '));
  assert('every result carries a status and a timestamp', report.results.every((r) => r.status && r.at));
  assert('request budget was respected', report.requests <= 520, `${report.requests} requests`);

  const provenFindings = report.results.filter((r) => r.status === 'proven' && r.severity !== 'Info');
  assert('proven findings carry endpoints and evidence', provenFindings.every((r) => r.endpoint && r.evidence));

  const md = markdown(report);
  assert('markdown report lists the checks', md.includes('| Check | Severity | Status | Detail |'));
  assert('markdown report names the proven findings', provenFindings.every((r) => md.includes(r.title)));

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-suite-'));
  const written = writeReport(report, { dir });
  assert('report json written', fs.existsSync(written.jsonPath) && fs.statSync(written.jsonPath).size > 1000);
  assert('report markdown written', fs.existsSync(written.mdPath) && fs.statSync(written.mdPath).size > 500);
  const roundTrip = JSON.parse(fs.readFileSync(written.jsonPath, 'utf8'));
  assert('json report round-trips the summary', roundTrip.summary.proven === report.summary.proven);
  fs.rmSync(dir, { recursive: true, force: true });

  return report;
}

async function main() {
  unitTests();
  await guardTests();

  const lab = await startLab();
  try {
    await evolveRun();
  } finally {
    lab.kill();
  }

  console.log(`\n  ${results.filter((r) => r.status === 'PASS').length} passed, ${failures} failed`);
  if (failures) process.exitCode = 1;
}

main().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});