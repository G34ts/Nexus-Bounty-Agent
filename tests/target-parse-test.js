'use strict';
/**
 * Scan-target grammar: host, host:port and http(s) URLs.
 *
 * The operator asked to scan "not just a bare host" - a service on :8443 or a
 * path-scoped app is a normal target. The scope unit must stay the hostname
 * (that is what subfinder enumerates and what the allow-list vets), while the
 * port and path become seed URLs so httpx and katana probe them.
 *
 * These tests lock down the parser that turns one input string into
 * { host, port, seeds } before any of that reaches argv.
 */

const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert');

const net = require('node:net');

const SRC = fs.readFileSync(path.join(__dirname, '..', 'lib', 'scope-firewall.js'), 'utf8');

function grab(name) {
  const start = SRC.indexOf(`function ${name}(`);
  if (start < 0) throw new Error(`server.js: function ${name} not found`);
  const end = SRC.indexOf('\n}', start);
  return SRC.slice(start, end + 2);
}

const grammarStart = SRC.indexOf('const DOMAIN_RE');
const grammarEnd = SRC.indexOf('\n', SRC.indexOf('const HOST_RE')) + 1;
const GRAMMAR = SRC.slice(grammarStart, grammarEnd);

/* eslint-disable no-new-func */
const { parseScanTarget } = new Function(
  'net',
  `${GRAMMAR}\n${grab('validateDomain')}\n${grab('parseScanTarget')}\nreturn { parseScanTarget };`
)(net);

const cases = [];
const test = (name, fn) => cases.push({ name, fn });

test('bare host: scope unit only, both schemes seeded', () => {
  const out = parseScanTarget('client.example');
  assert.equal(out.ok, true);
  assert.equal(out.host, 'client.example');
  assert.equal(out.port, '');
  assert.deepEqual(out.seeds, ['https://client.example', 'http://client.example']);
});

test('host:port keeps the port and seeds it', () => {
  const out = parseScanTarget('client.example:8443');
  assert.equal(out.ok, true);
  assert.equal(out.host, 'client.example');
  assert.equal(out.port, '8443');
  assert.deepEqual(out.seeds, ['https://client.example:8443', 'http://client.example:8443']);
});

test('host:port/path keeps the path in the seed', () => {
  const out = parseScanTarget('client.example:8080/app/login');
  assert.equal(out.ok, true);
  assert.equal(out.port, '8080');
  assert.equal(out.path, '/app/login');
  assert.equal(out.seeds[0], 'https://client.example:8080/app/login');
});

test('explicit https URL produces one seed, no http fallback', () => {
  const out = parseScanTarget('https://client.example:9443/admin');
  assert.equal(out.ok, true);
  assert.equal(out.scheme, 'https');
  assert.deepEqual(out.seeds, ['https://client.example:9443/admin']);
});

test('explicit http URL is honoured', () => {
  const out = parseScanTarget('http://client.example');
  assert.equal(out.ok, true);
  assert.deepEqual(out.seeds, ['http://client.example']);
});

test('uppercase input is normalised', () => {
  const out = parseScanTarget('CLIENT.Example');
  assert.equal(out.ok, true);
  assert.equal(out.host, 'client.example');
});

test('trailing slash and fragment are dropped', () => {
  const out = parseScanTarget('https://client.example/#/dashboard');
  assert.equal(out.ok, true);
  assert.equal(out.seeds[0], 'https://client.example/');
});

test('port bounds are enforced', () => {
  assert.equal(parseScanTarget('client.example:0').ok, false);
  assert.equal(parseScanTarget('client.example:65536').ok, false);
  assert.equal(parseScanTarget('client.example:65535').ok, true);
  assert.equal(parseScanTarget('client.example:1').ok, true);
});

test('a bare IPv4 literal is a valid target', () => {
  const out = parseScanTarget('192.168.3.2');
  assert.equal(out.ok, true);
  assert.equal(out.host, '192.168.3.2');
  assert.deepEqual(out.seeds, ['https://192.168.3.2', 'http://192.168.3.2']);
});

test('IPv4 with a port keeps the port in the seeds', () => {
  const out = parseScanTarget('192.168.3.2:8080');
  assert.equal(out.ok, true);
  assert.equal(out.host, '192.168.3.2');
  assert.equal(out.port, '8080');
  assert.ok(out.seeds.includes('http://192.168.3.2:8080'));
});

test('IPv4 with a scheme and path preserves both', () => {
  const out = parseScanTarget('http://192.168.3.2/dvwa/login.php');
  assert.equal(out.ok, true);
  assert.equal(out.host, '192.168.3.2');
  assert.deepEqual(out.seeds, ['http://192.168.3.2/dvwa/login.php']);
});

test('malformed dotted quads are still rejected', () => {
  assert.equal(parseScanTarget('192.168.3').ok, false);
  assert.equal(parseScanTarget('192.168.3.2.5').ok, false);
  assert.equal(parseScanTarget('999.1.1.1').ok, false);
});

test('non-http schemes are rejected with a readable reason', () => {
  const out = parseScanTarget('ftp://client.example');
  assert.equal(out.ok, false);
  assert.match(out.reason, /not supported/i);
});

test('credentials in a URL are rejected', () => {
  const out = parseScanTarget('https://user:pass@client.example');
  assert.equal(out.ok, false);
  assert.match(out.reason, /credentials/i);
});

test('wildcards and spaces stay rejected', () => {
  assert.equal(parseScanTarget('*.client.example').ok, false);
  assert.equal(parseScanTarget('client example.com').ok, false);
  assert.equal(parseScanTarget('client.example\r\n').ok, true); // trim only, no interior space
});

test('path traversal is rejected', () => {
  const out = parseScanTarget('https://client.example/../../etc/passwd');
  assert.equal(out.ok, false);
  assert.match(out.reason, /traversal/i);
});

test('invalid hostnames fail the same grammar as scope targets', () => {
  assert.equal(parseScanTarget('localhost').ok, false);
  /* A dotted quad is grammar-valid now; whether it may be scanned is decided by
     vetTarget against scope.json -> privateAllowlist, not by the parser. */
  assert.equal(parseScanTarget('999.1.1.1').ok, false);
  assert.equal(parseScanTarget('client..example').ok, false);
  assert.equal(parseScanTarget('client').ok, false);
});

test('a bare colon is not a port', () => {
  const out = parseScanTarget('client.example:');
  assert.equal(out.ok, false);
  assert.match(out.reason, /host:port/i);
});

/* katana's -cs regex is a second scope gate: katana's own default is the
   registrable domain, which let a real crawl fetch 34.5% off-domain URLs
   (github.com, debian.org, mitre.org) from the target's pages. These cases
   lock down that the pattern admits the apex and its subdomains and nothing
   that merely looks like them. */
{
  const { katanaScopeRegex } = new Function(
    'net',
    `${grab('katanaScopeRegex')}\nreturn { katanaScopeRegex };`
  )(net);

  test('katana scope admits the apex and every subdomain', () => {
    const rx = new RegExp(katanaScopeRegex('nmap.org'));
    for (const url of [
      'https://nmap.org/',
      'https://nmap.org/shared/js/nst.js',
      'http://svn.nmap.org/a',
      'https://a.b.nmap.org/z',
      'https://nmap.org:8443/x',
    ]) {
      assert.ok(rx.test(url), `should be in scope: ${url}`);
    }
  });

  test('katana scope rejects lookalike and sibling domains', () => {
    const rx = new RegExp(katanaScopeRegex('nmap.org'));
    for (const url of [
      'https://evil-nmap.org/',
      'https://notnmap.org/',
      'https://nmap.org.attacker.tld/',
      'https://my-nmap.org.evil/',
      'https://nmapproxy.org/',
      'https://github.com/',
      'https://www.google-analytics.com/',
    ]) {
      assert.ok(!rx.test(url), `must be out of scope: ${url}`);
    }
  });

  test('katana scope for an IPv4 target matches only that address', () => {
    const rx = new RegExp(katanaScopeRegex('198.112.59.4'));
    assert.ok(rx.test('http://198.112.59.4/x'), 'the target itself');
    assert.ok(!rx.test('http://198.112.59.40/'), 'adjacent address');
    assert.ok(!rx.test('http://198.112.59.4.evil.tld/'), 'suffix spoof');
  });
}

let passed = 0;
let failed = 0;
for (const { name, fn } of cases) {
  try {
    fn();
    passed += 1;
  } catch (err) {
    failed += 1;
    console.error(`  FAIL ${name}\n       ${err.message}`);
  }
}

console.log(`  ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);