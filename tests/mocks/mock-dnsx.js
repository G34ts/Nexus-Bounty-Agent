'use strict';
/**
 * DEV ONLY mock of projectdiscovery/dnsx.
 * Surface: `-l <hosts> -silent -json -a -o <file>`.
 */

const fs = require('node:fs');

const argv = process.argv.slice(2);
const flag = (name) => {
  const i = argv.indexOf(name);
  return i >= 0 ? argv[i + 1] : null;
};

const listFile = flag('-l');
if (!listFile || !fs.existsSync(listFile)) {
  process.stderr.write('mock-dnsx: missing or unreadable -l file\n');
  process.exit(2);
}

const hosts = fs
  .readFileSync(listFile, 'utf8')
  .split(/\r?\n/)
  .map((line) => line.trim())
  .filter(Boolean);

const delay = Number(process.env.NEXUS_MOCK_DELAY_MS || 0);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

(async () => {
  const records = [];
  for (const [index, host] of hosts.entries()) {
    await sleep(delay);
    /* One host carries a CNAME so the takeover path is exercised end to end:
       without a provider-backed record the detector has nothing to grade and
       the pass is untested outside its unit tests. */
    const rec = {
      host,
      ttl: 300,
      resolver: ['1.1.1.1:53'],
      a: [`93.184.216.${34 + index}`],
      status_code: 'NOERROR',
    };
    if (index === 1) rec.cname = [`unclaimed-${index}.s3.amazonaws.com`];
    const record = JSON.stringify(rec);
    records.push(record);
    process.stdout.write(`${record}\n`);
  }
  process.stderr.write(`[INF] mock-dnsx resolved ${records.length} host(s)\n`);

  const out = flag('-o');
  if (out) fs.writeFileSync(out, records.join('\n') + (records.length ? '\n' : ''), 'utf8');
})();