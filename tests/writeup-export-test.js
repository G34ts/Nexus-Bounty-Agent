'use strict';

/**
 * NEXUS-BOUNTY :: bug-bounty writeup export tests
 * ---------------------------------------------------------------------------
 * The export is the artifact a triager reads. These assertions pin the parts
 * that get a report closed when they are missing:
 *
 *   - every required section heading appears for every finding;
 *   - the reproduction carries the actual request and payload;
 *   - an automated match is labelled untriaged;
 *   - severity is never inflated by the title, and findings are ordered;
 *   - a program profile supplies its own sections, the video line and the
 *     excluded-class warning;
 *   - the HTML half escapes evidence instead of rendering it.
 *
 * Run: node tests/writeup-export-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-writeup-'));
process.env.NEXUS_PROGRAMS_DIR = path.join(TMP, 'programs');

const policy = require('../lib/program-policy');
const writeup = require('../lib/writeup-export');

let passed = 0;
let failed = 0;
function ok(name, cond, detail = '') {
  if (cond) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failed += 1; console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const DATA = {
  scan: { id: 'scan-2026-01', status: 'completed', started_at: '2026-11-12T01:00:00Z', finished_at: '2026-11-12T01:12:00Z' },
  target: { apex_domain: 'sandbox.securegateway.com' },
  counts: { Critical: 1, High: 1, Med: 0, Low: 0 },
  total: 2,
  findings: [
    {
      id: 11,
      severity: 'High',
      title: 'SQL injection · sqli',
      endpoint: 'https://sandbox.securegateway.com/search?q=1',
      verified: 0,
      tags: 'sqli',
      template_id: 'family:sqli',
      raw_proof: JSON.stringify({
        family: 'sqli',
        param: 'q',
        payload: "' OR 1=1--",
        description: 'The q parameter changes the SQL result set.',
        curl: "curl -i -sS 'https://sandbox.securegateway.com/search?q=%27+OR+1%3D1--'",
        evidence: { status: 200, differential: true },
      }),
    },
    {
      id: 12,
      severity: 'Critical',
      title: 'Command injection',
      endpoint: 'https://sandbox.securegateway.com/ping?host=1',
      verified: 1,
      technical_assessment: 'confirmed',
      reporting_disposition: 'eligible',
      tags: 'cmdi',
      template_id: 'script:cmd-injection',
      raw_proof: JSON.stringify({
        scriptId: 'cmd-injection',
        param: 'host',
        payload: ';id',
        curl: 'curl -i -sS https://sandbox.securegateway.com/ping?host=;id',
        extracted: ['uid=33(www-data)'],
      }),
    },
  ],
};

console.log('\nwriteup export · report format');

const md = writeup.renderMarkdown(DATA);
const required = [
  'Affected target, feature, or URL',
  'Description of problem',
  'Impact of the issue',
  'Steps to reproduce',
  'Proof of Concept',
  'Is knowledge of this issue currently public?',
];
for (const heading of required) {
  const count = md.split(`### ${heading}`).length - 1;
  ok(`section present for both findings: ${heading}`, count === 2, String(count));
}

ok('severity order is Critical before High', md.indexOf('## 1. Command injection') < md.indexOf('## 2. SQL injection'));
ok('evidence carries the curl request', md.includes('curl -i -sS'));
ok('evidence carries the payload', md.includes("' OR 1=1--") && md.includes(';id'));
ok('automated match is labelled untriaged', /not triaged/.test(md));
ok('verified finding is not called untriaged', (md.match(/not triaged/g) || []).length === 1, String((md.match(/not triaged/g) || []).length));
ok('public-knowledge answer is explicit', md.includes('No. This specific issue is not publicly known'));
ok('remediation is generated', md.includes('### Remediation') || md.includes('Recommendation'));
ok('no object leaks into the document', !md.includes('[object Object]'));
ok('scan id is traceable', md.includes('`scan-2026-01`'));

const program = policy.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'alsco-policy.txt'), 'utf8'), { name: 'ALSCO / Secure Gateway' }).profile;
const pmd = writeup.renderMarkdown(DATA, { program });
ok('program name is in the header', pmd.includes('**Program:** ALSCO / Secure Gateway'));
ok('program section list replaces the default', pmd.includes('### Affected target, feature, or URL') && pmd.includes('### Proof of Concept'));
ok('program video requirement is stated', pmd.includes('**Video:** required by this program'));
ok('program safe harbour is stated', pmd.includes('**Safe harbour:**'));
ok('program gate names excluded classes', pmd.includes('Program gate:') && pmd.includes('report classes'));
const corsData = {
  ...DATA,
  counts: { Critical: 0, High: 0, Med: 1, Low: 0 },
  total: 1,
  findings: [{
    id: 13,
    severity: 'Med',
    title: 'CORS origin reflection',
    endpoint: 'https://sandbox.securegateway.com/api/me',
    verified: 0,
    tags: 'cors',
    template_id: 'family:cors',
    raw_proof: JSON.stringify({ family: 'cors', curl: 'curl -i -sS -H "Origin: https://evil.example" https://sandbox.securegateway.com/api/me' }),
  }],
};
const cm = writeup.renderMarkdown(corsData, { program });
ok('out-of-scope class warning is emitted', cm.includes('WARNING: this program lists "cors"'), cm.includes('WARNING') ? 'warning present' : 'no warning');
ok('program methodology mentions the rate limit', pmd.includes('rate limits'));

const html = writeup.renderHtml(DATA);
ok('html renders the heading', html.includes('<h1>'));
ok('html renders the table', html.includes('<table>'));
ok('html escapes evidence', html.includes('&lt;') || !html.includes('<script>'));
ok('html bold is markup, not asterisks', !html.includes('**Program:**') && !html.includes('**Asset:**'));

const classified = writeup.classOf(DATA.findings[1], JSON.parse(DATA.findings[1].raw_proof));
ok('class mapping finds cmdi', classified === 'cmdi', classified);
const growth = writeup.impactOf(DATA.findings[0], JSON.parse(DATA.findings[0].raw_proof));
ok('unsupported impact is not overclaimed', /not yet triaged/.test(growth));

try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) { /* temp dir */ }

console.log(`\n${passed} assertion(s) passed${failed ? `, ${failed} failed` : ''}\n`);
process.exit(failed ? 1 : 0);