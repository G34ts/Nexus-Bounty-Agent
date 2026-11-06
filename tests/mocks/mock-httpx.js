'use strict';
/**
 * DEV ONLY mock of projectdiscovery/httpx.
 * Surface: `-l <hosts> -silent -json -status-code -title -tech-detect -o <file>`.
 */

const fs = require('node:fs');

const argv = process.argv.slice(2);
const flag = (name) => {
  const i = argv.indexOf(name);
  return i >= 0 ? argv[i + 1] : null;
};

const listFile = flag('-l');
if (!listFile || !fs.existsSync(listFile)) {
  process.stderr.write('mock-httpx: missing or unreadable -l file\n');
  process.exit(2);
}

const hosts = fs
  .readFileSync(listFile, 'utf8')
  .split(/\r?\n/)
  .map((l) => l.trim())
  .filter(Boolean);

const delay = Number(process.env.NEXUS_MOCK_DELAY_MS || 0);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  const records = [];
  for (const [i, host] of hosts.entries()) {
    await sleep(delay);
    const rec = {
      url: `https://${host}`,
      status_code: 200 + (i % 3),
      title: `mock service on ${host}`,
      tech: ['nginx', 'react'],
      host,
      input: host,
    };
    records.push(rec);
    process.stdout.write(JSON.stringify(rec) + '\n');
  }

  // Simulate a debug log line carrying credentials - must be masked downstream.
  process.stdout.write(
    'DEBUG request => GET /admin HTTP/1.1 | Authorization: Bearer super.secret.token.value | Cookie: session=abcdef123456\n'
  );

  const out = flag('-o');
  if (out) fs.writeFileSync(out, records.map((r) => JSON.stringify(r)).join('\n') + '\n', 'utf8');
})();
