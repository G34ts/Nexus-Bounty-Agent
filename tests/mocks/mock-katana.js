'use strict';
/**
 * DEV ONLY mock of projectdiscovery/katana.
 * Surface: `-list <urls> -silent -d 2 -jc -timeout 10 -o <file>`.
 * Emits in-scope endpoints plus one out-of-apex URL to exercise the scope filter.
 */

const fs = require('node:fs');

const argv = process.argv.slice(2);
const flag = (name) => {
  const i = argv.indexOf(name);
  return i >= 0 ? argv[i + 1] : null;
};

const listFile = flag('-list');
if (!listFile || !fs.existsSync(listFile)) {
  process.stderr.write('mock-katana: missing or unreadable -list file\n');
  process.exit(2);
}

const urls = fs
  .readFileSync(listFile, 'utf8')
  .split(/\r?\n/)
  .map((line) => line.trim())
  .filter(Boolean);

const delay = Number(process.env.NEXUS_MOCK_DELAY_MS || 0);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

(async () => {
  const found = [];
  for (const url of urls) {
    await sleep(delay);
    const base = url.replace(/\/+$/, '');
    for (const suffix of ['/login', '/api/v1/users?id=1', '/assets/app.js']) {
      const endpoint = `${base}${suffix}`;
      found.push(endpoint);
      process.stdout.write(`${endpoint}\n`);
    }
  }
  await sleep(delay);
  process.stdout.write('https://evil.other-scope.invalid/shell\n');

  const out = flag('-o');
  if (out) fs.writeFileSync(out, found.join('\n') + (found.length ? '\n' : ''), 'utf8');
  process.stderr.write(`[INF] mock-katana crawled ${urls.length} target(s)\n`);
})();