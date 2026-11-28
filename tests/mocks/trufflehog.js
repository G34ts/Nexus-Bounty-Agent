#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const args = process.argv.slice(2);
if (args.includes('--version')) {
  console.log('trufflehog 3.88.0');
  process.exit(0);
}
const targetDir = args[args.length - 1];
let firstFile = 'bundle_0.js';
try {
  const files = fs.readdirSync(targetDir).filter((f) => f.endsWith('.js'));
  if (files.length) firstFile = path.join(targetDir, files[0]);
} catch (_) {}

console.log(JSON.stringify({
  DetectorName: 'Stripe',
  Verified: true,
  Raw: 'sk_live_SUPERSECRETKEYVALUE9876543210',
  Redacted: 'sk_live_SUPER...3210',
  SourceMetadata: { Data: { Filesystem: { file: firstFile, line: 42 } } },
}));
console.log(JSON.stringify({
  DetectorName: 'GenericApiKey',
  Verified: false,
  Raw: 'unverified_dummy_value_1234567890',
  SourceMetadata: { Data: { Filesystem: { file: firstFile, line: 99 } } },
}));
