#!/usr/bin/env node
'use strict';
const args = process.argv.slice(2);
if (args.includes('-h') || args.includes('--help')) {
  console.log('jsluice - Extract URLs, paths, secrets, and other interesting data from JavaScript');
  process.exit(0);
}
const mode = args[0];
if (mode === 'urls') {
  const idx = args.indexOf('--resolve-paths');
  const origin = idx >= 0 && args[idx + 1] ? args[idx + 1] : 'https://app.example.com';
  console.log(JSON.stringify({
    url: `${origin}/api/v2/profile/update`,
    method: 'PATCH',
    queryParams: ['locale'],
    bodyParams: ['role', 'email', 'user_id'],
  }));
  console.log(JSON.stringify({
    url: 'https://thirdparty-oos.cdn.net/internal/debug',
    method: 'GET',
    queryParams: ['debug'],
    bodyParams: [],
  }));
  process.exit(0);
}
if (mode === 'secrets') {
  const file = args[1] || 'bundle.js';
  console.log(JSON.stringify({
    kind: 'AWSAccessKey',
    severity: 'high',
    filename: file,
    data: { key: 'AKIAIOSFODNN7EXAMPLE99' },
  }));
  process.exit(0);
}
process.exit(0);
