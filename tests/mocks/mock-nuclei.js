'use strict';
/**
 * DEV ONLY mock of projectdiscovery/nuclei.
 * Surface: `-l <urls> -jsonl -silent -severity ... -o <file>`.
 */

const fs = require('node:fs');

const argv = process.argv.slice(2);
const flag = (name) => {
  const i = argv.indexOf(name);
  return i >= 0 ? argv[i + 1] : null;
};

const listFile = flag('-l');

/* `nuclei -tl` lists matching templates; the orchestrator counts it before the
   scan to decide how many endpoints fit the remaining budget. */
if (argv.includes('-tl')) {
  const count = Number(process.env.NEXUS_MOCK_TEMPLATES || 40);
  for (let i = 0; i < count; i += 1) process.stdout.write(`mock-templates/t${i}.yaml\n`);
  process.exit(0);
}

if (!listFile || !fs.existsSync(listFile)) {
  process.stderr.write('mock-nuclei: missing or unreadable -l file\n');
  process.exit(2);
}

const urls = fs
  .readFileSync(listFile, 'utf8')
  .split(/\r?\n/)
  .map((l) => l.trim())
  .filter(Boolean);

const delay = Number(process.env.NEXUS_MOCK_DELAY_MS || 0);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  const findings = [];

  /* nuclei -stats-json writes one of these to stderr every -si seconds. The
     server turns them into Activity progress frames; the mock reproduces the
     real shape so the smoke test covers that path. */
  const stats = (percent, matched) => {
    const total = Math.max(1, urls.length * 3);
    process.stderr.write(
      JSON.stringify({
        duration: '0:00:02',
        errors: '0',
        hosts: String(urls.length),
        matched: String(matched),
        percent: String(percent),
        requests: String(Math.round((total * percent) / 100)),
        rps: '140',
        startedAt: new Date().toISOString(),
        templates: '1200',
        total: String(total),
      }) + '\n'
    );
  };

  stats(20, 0);
  await sleep(delay);

  /* Iterate TEMPLATES, not URLs. The old loop walked the URL list and stopped
     at index 1, so a scope that admitted a single host produced a single
     finding and the count assertions failed for a reason unrelated to the code
     under test. Two distinct templates on one URL are two findings: the
     fingerprint is (template, matcher, endpoint). */
  const TEMPLATES = [
    { id: 'exposed-panel', name: 'Exposed admin panel', severity: 'high', matcher: 'status-200' },
    { id: 'misconfigured-cors', name: 'Permissive CORS policy', severity: 'medium', matcher: 'origin-reflected' },
  ];
  for (const [i, tpl] of TEMPLATES.entries()) {
    await sleep(delay);
    const url = urls[0] || '';
    const rec = {
      'template-id': tpl.id,
      info: { name: tpl.name, severity: tpl.severity },
      'matched-at': url,
      host: url,
      'matcher-name': tpl.matcher,
      extracted_results: ['admin', 'Access-Control-Allow-Origin: *'],
      request: 'GET / HTTP/1.1\r\nHost: mock\r\nAuthorization: Bearer super.secret.token.value\r\n',
      response: 'HTTP/1.1 200 OK\r\nSet-Cookie: session=abcdef123456; Path=/\r\n\r\nok',    };
    findings.push(rec);
    process.stdout.write(JSON.stringify(rec) + '\n');
  }

  process.stdout.write('[INF] mock-nuclei emitted %d finding(s)\n'.replace('%d', findings.length));
  stats(100, findings.length);

  const out = flag('-o');
  if (out) fs.writeFileSync(out, findings.map((f) => JSON.stringify(f)).join('\n') + '\n', 'utf8');
})();
