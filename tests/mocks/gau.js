#!/usr/bin/env node
'use strict';
const args = process.argv.slice(2);
if (args.includes('--version') || args.includes('-version')) {
  console.log('gau version: 2.2.4');
  process.exit(0);
}
const hasSubs = args.includes('--subs');
let input = '';
process.stdin.on('data', (c) => { input += c.toString('utf8'); });
process.stdin.on('end', () => {
  const host = input.split(/\r?\n/).map((s) => s.trim()).find(Boolean) || 'example.com';
  console.log(`https://${host}/api/v1/orders/42?include=items`);
  console.log(`https://${host}/legacy/export?file=report.csv`);
  if (hasSubs) console.log(`https://api.${host}/v2/users/101`);
  console.log('https://evil-oos.example.net/admin/secret');
  console.log(`https://blocked.${host}/private`);
});
