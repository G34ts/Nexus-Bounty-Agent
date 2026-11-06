'use strict';

/**
 * Scanner fixture: a local HTTP server that exposes the exact artefacts several
 * nuclei templates look for, so the severity pipeline can be exercised end to
 * end without pointing the scanner at somebody else's website.
 *
 * This is deliberately vulnerable content served on 127.0.0.1 only. It is a
 * test harness for the parser and the report, not a target.
 *
 *   node tests/fixture-server.js [port]
 */

const http = require('node:http');

const PORT = Number(process.argv[2] || 8099);

const ROUTES = {
  '/.git/config': ['text/plain', '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote "origin"]\n\turl = https://example.invalid/repo.git\n'],
  '/.env': ['text/plain', 'APP_ENV=local\nAPP_KEY=base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nDB_PASSWORD=fixture-not-a-real-secret\n'],
  '/.DS_Store': ['application/octet-stream', 'Bud1\0\0\0\0\0\0\0\0'],
  '/phpinfo.php': ['text/html', '<!DOCTYPE html><html><head><title>phpinfo()</title></head><body><h1>PHP Version 7.4.3</h1><table><tr><td>System</td><td>Linux fixture</td></tr></table></body></html>'],
  '/server-status': ['text/html', '<!DOCTYPE html><html><head><title>Apache Status</title></head><body><h1>Apache Server Status for 127.0.0.1</h1><dl><dt>Server Version: Apache/2.4.41 (Ubuntu)</dt></dl></body></html>'],
  '/wp-login.php': ['text/html', '<!DOCTYPE html><html><head><title>WordPress &rsaquo; Log In</title></head><body><form id="loginform"></form></body></html>'],
};

const server = http.createServer((req, res) => {
  const path = req.url.split('?')[0];
  const entry = ROUTES[path];
  if (!entry) {
    res.writeHead(404, { 'Content-Type': 'text/html' });
    res.end('<!DOCTYPE html><html><head><title>404</title></head><body>not found</body></html>');
    return;
  }
  const [type, body] = entry;
  /* Intentionally no security headers: the missing-header template is itself
     part of the fixture. */
  res.writeHead(200, { 'Content-Type': type, 'Server': 'Apache/2.4.41 (Ubuntu)' });
  res.end(body);
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`fixture listening on http://127.0.0.1:${PORT}`);
  console.log(`routes: ${Object.keys(ROUTES).join(', ')}`);
});

process.on('SIGTERM', () => server.close(() => process.exit(0)));