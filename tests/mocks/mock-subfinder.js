'use strict';
/**
 * DEV ONLY mock of projectdiscovery/subfinder.
 * Mirrors the CLI surface we rely on: `-d <apex> -silent -all -o <file>`.
 * Deliberately emits hostile lines so the scope filter can be tested:
 *   - an out-of-apex host
 *   - a shell-injection attempt
 *   - a wildcard entry
 */

const fs = require('node:fs');

const argv = process.argv.slice(2);
const flag = (name) => {
  const i = argv.indexOf(name);
  return i >= 0 ? argv[i + 1] : null;
};

const domain = flag('-d');
if (!domain) {
  process.stderr.write('mock-subfinder: missing -d\n');
  process.exit(2);
}

const hosts = [
  domain,
  `api.${domain}`,
  `dev.${domain}`,
  'evil.other-scope.invalid',
  `${domain}; rm -rf /`,
  `*.${domain}`,
];

const delay = Number(process.env.NEXUS_MOCK_DELAY_MS || 0);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  process.stderr.write('[INF] mock-subfinder running (dev fixture, no network)\n');
  const out = [];
  for (const host of hosts) {
    await sleep(delay);
    out.push(host);
    process.stdout.write(`${host}\n`);
  }
  const target = flag('-o');
  if (target) fs.writeFileSync(target, out.join('\n') + '\n', 'utf8');
  process.stderr.write(`[INF] mock-subfinder enumerated ${hosts.length} names\n`);
})();
