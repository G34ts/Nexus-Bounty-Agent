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

  for (const [i, url] of urls.entries()) {
    await sleep(delay);
    if (i > 1) continue; // keep output small
    const rec = {
      'template-id': i === 0 ? 'exposed-panel' : 'misconfigured-cors',
      info: {
        name: i === 0 ? 'Exposed admin panel' : 'Permissive CORS policy',
        severity: i === 0 ? 'high' : 'medium',
      },
      'matched-at': url,
      host: url,
      'matcher-name': i === 0 ? 'status-200' : 'origin-reflected',
      extracted_results: ['admin', 'Access-Control-Allow-Origin: *'],
      request: `GET / HTTP/1.1\r\nHost: mock\r\nAuthorization: Bearer super.secret.token.value\r\n`,
      response: 'HTTP/1.1 200 OK\r\nSet-Cookie: session=abcdef123456; Path=/\r\n\r\nok',
    };
    findings.push(rec);
    process.stdout.write(JSON.stringify(rec) + '\n');
  }

  process.stdout.write('[INF] mock-nuclei emitted %d finding(s)\n'.replace('%d', findings.length));
  stats(100, findings.length);

  const out = flag('-o');
  if (out) fs.writeFileSync(out, findings.map((f) => JSON.stringify(f)).join('\n') + '\n', 'utf8');
})();
