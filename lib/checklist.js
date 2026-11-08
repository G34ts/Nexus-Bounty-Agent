'use strict';

/**
 * NEXUS-BOUNTY :: scan reference
 * ---------------------------------------------------------------------------
 * The payload forge (lib/hunt.js) answers "what string do I send". This module
 * answers the question that comes before it: "what do I test on this app, in
 * what order, and what has to be true before the result is a finding".
 *
 * Structure:
 *   CLASSES  - one entry per testable behaviour, grouped by hunt phase.
 *              Each carries signals (what to look for on the target), tests
 *              (the concrete request shapes), confirm (the gate that separates
 *              a hit from a report), kill (the false-positive that wastes a
 *              submission) and families (links into lib/hunt.js).
 *   PHASES   - recon -> surface -> auth -> inject -> state -> infra -> chain.
 *              Order matters: a class that needs two sessions is useless before
 *              you have two sessions.
 *   SOURCES  - where each group of classes came from, so a reviewer can audit
 *              provenance instead of trusting the list.
 *
 * Ground rules, same as the rest of the codebase:
 *   - A class is only listed with a `confirm` that is observable in a response.
 *     "Could theoretically" is not a confirm.
 *   - `families` must exist in lib/hunt.js. The test suite fails otherwise, so
 *     a typo cannot silently orphan a class from its payloads.
 *   - Nothing here sends traffic. It returns data; the operator decides.
 */

const hunt = require('./hunt');

/* ========================================================================== *
 * Phases
 * ========================================================================== */

const PHASES = [
  {
    id: 'recon',
    label: 'Recon & surface',
    question: 'What is this app made of, and what did it leave exposed?',
    why: 'Injection testing before you know the stack is guesswork: the same payload proves nothing on Express and everything on a raw PHP endpoint.',
  },
  {
    id: 'surface',
    label: 'Surface & disclosure',
    question: 'What can I read that was never meant to be served?',
    why: 'Source, config and debug output are the cheapest findings and the highest-leverage: a .git dump turns black-box guessing into white-box reading.',
  },
  {
    id: 'auth',
    label: 'Identity & session',
    question: 'Whose account am I, and can I become someone else?',
    why: 'Every other class gets a severity bump behind a login. Two sessions (low, high) turn a reflected string into cross-tenant impact.',
  },
  {
    id: 'inject',
    label: 'Injection',
    question: 'Does my input reach an interpreter?',
    why: 'One request per sink, one differential per payload. The interpreter is inferred from the error, never assumed from the language in the URL.',
  },
  {
    id: 'state',
    label: 'State & business logic',
    question: 'Can I make the app do a thing it would never do for me?',
    why: 'Logic bugs pay more than injections on mature programs and are invisible to every scanner, because nothing in the response looks malformed.',
  },
  {
    id: 'infra',
    label: 'Infra & edge',
    question: 'What sits between me and the origin that I can abuse?',
    why: 'Cache, proxy and header handling turn a harmless reflection into stored XSS for every user, and a redirect into token theft.',
  },
  {
    id: 'chain',
    label: 'Chaining',
    question: 'What does this bug become when it is not alone?',
    why: 'Most submissions that get paid are two mediums. A class that is N/A alone is often High when it feeds another.',
  },
];

/* ========================================================================== *
 * Classes
 * ========================================================================== */

const C = (o) => ({
  signals: [],
  tests: [],
  chain: [],
  families: [],
  auth: false,
  impact: 'Medium',
  ...o,
});

const CLASSES = [
  /* ------------------------------------------------------------- recon */
  C({
    id: 'stack-fingerprint',
    phase: 'recon',
    title: 'Stack fingerprint and version pinning',
    cwe: 'CWE-200',
    impact: 'Info',
    signals: ['Server, X-Powered-By, X-AspNet-Version', 'cookie names (PHPSESSID, JSESSIONID, connect.sid)', 'error page shape', 'asset hash style'],
    tests: [
      'HEAD / — read Server, X-Powered-By, Via, X-Cache and any framework cookie',
      'GET /this-does-not-exist-<rand> — compare the 404 body shape to a known framework default',
      'GET / with Accept: application/json — some APIs answer with a stack trace instead of HTML',
      'Trigger a type error on any numeric param (`?id[]=1`, `?id=abc`) and read the 500',
    ],
    confirm: 'A version string that maps to a real release, or a framework-default 404/500 page. A bare `Server: nginx` is not a version.',
    kill: 'Reporting a header version with no CVE and no reachable feature that uses it.',
    families: [],
  }),
  C({
    id: 'asset-discovery',
    phase: 'recon',
    title: 'Subdomain and asset discovery',
    cwe: 'CWE-200',
    impact: 'Info',
    signals: ['wildcard DNS on the apex', 'CT logs newer than the app', 'staging/dev/uat naming', 'CNAME chains to third parties'],
    tests: [
      'Passive first: CT logs, then the program scope, then permutations of live names',
      'Resolve every candidate; a CNAME to an unclaimed bucket/hosting provider is a takeover lead',
      'Diff the response of an unknown subdomain against a known one — a shared wildcard vhost answers everything',
    ],
    confirm: 'A host that serves different content than the wildcard baseline and is inside scope.',
    kill: 'Reporting a subdomain that only resolves to the same wildcard page as `random.target.example`.',
    chain: ['subdomain-takeover'],
    families: [],
  }),
  C({
    id: 'js-endpoint-mining',
    phase: 'recon',
    title: 'JS bundle endpoint and secret mining',
    cwe: 'CWE-200',
    impact: 'Medium',
    signals: ['webpack/vite chunks', 'sourcemaps served (.js.map)', 'hardcoded base URLs to internal hosts', 'feature flags for unreleased endpoints'],
    tests: [
      'Download every chunk referenced by the entry bundle; grep for `/api/`, `http`, `token`, `secret`, `key`',
      'Request `chunk.js.map` for each chunk — a served sourcemap is a source disclosure',
      'Feed the minified bundle through a string extractor and diff against the documented API surface',
      'Look for a version comment (`/* app v1.4.2 */`) and for `__DEV__` branches left enabled',
    ],
    confirm: 'An endpoint or credential that is not in the public docs, and that a request actually reaches.',
    kill: 'Reporting a key that turns out to be a public client id (Stripe pk_, Firebase apiKey with locked rules, GA id).',
    families: [],
  }),

  /* ----------------------------------------------------------- surface */
  C({
    id: 'vcs-disclosure',
    phase: 'surface',
    title: 'Exposed VCS and backup artefacts',
    cwe: 'CWE-538',
    impact: 'High',
    signals: ['/.git/HEAD returning 200 or 301', '/.svn/entries', '/.hg/', '*.zip / *.tar.gz / *.sql beside an index'],
    tests: [
      'GET /.git/HEAD — `ref: refs/heads/main` means the directory is served',
      'GET /.git/config, /.git/index, then reconstruct with a dumper rather than reporting the 200',
      'Try /.svn/wc.db, /.hg/requires, /.bzr/README',
      'Try index.php~ , index.php.bak, .index.php.swp, app.zip, db.sql',
    ],
    confirm: 'Recovered source or history that contains something exploitable (a secret, an unwired route, a hardcoded admin path). The 200 alone is Low.',
    kill: 'Reporting `/.git/config` 200 with an empty body and stopping there.',
    families: [],
  }),
  C({
    id: 'env-config-leak',
    phase: 'surface',
    title: 'Environment and config exposure',
    cwe: 'CWE-538',
    impact: 'Critical',
    signals: ['.env served as text/plain', 'debug=true in a query or cookie', 'Django/Flask/Rails debug pages', '/actuator, /server-status, /nginx_status'],
    tests: [
      'GET /.env, /.env.local, /.env.production, /config.json, /appsettings.json',
      'Append ?debug=1, ?XDEBUG_SESSION=1, or set a cookie the framework reads (e.g. `debug=1`)',
      'GET /actuator/env, /actuator/heapdump, /server-status, /phpinfo.php',
      'Request a deliberate 500 and read the trace for absolute paths and library versions',
    ],
    confirm: 'A live credential, a signing key, or an internal hostname that a request can reach. A `.env` of placeholders is Low.',
    kill: 'Reporting DB_PASSWORD=changeme as critical.',
    families: [],
  }),

  /* -------------------------------------------------------------- auth */
  C({
    id: 'idor',
    phase: 'auth',
    auth: true,
    title: 'IDOR / BOLA on object references',
    cwe: 'CWE-639',
    impact: 'High',
    signals: ['numeric ids in paths', 'uuid in a query param that the client generated', 'export/report endpoints taking an id', 'GraphQL node(id:)', 'WebSocket payloads carrying a userId'],
    tests: [
      'Two accounts. Log every id account A touches.',
      'Replay A\'s request with A\'s token but B\'s id — 200 with B\'s data is the bug',
      'Swap the id in the body as well as the path; try the sibling route (/api/orders/1 vs /api/order/1)',
      'Try the old API version (/v1/) with the same id — version shadows commonly drop the check',
      'Try PUT/DELETE on an object you can only read',
    ],
    confirm: 'A response containing another tenant\'s data, byte-diffable against your own. A 200 with an empty object proves nothing.',
    kill: 'A 403 that is identical for both accounts. Also: ids that are yours on both sides because the app resolves "me" server-side.',
    chain: ['mass-assignment', 'ato-password-reset'],
    families: [],
  }),
  C({
    id: 'auth-bypass',
    phase: 'auth',
    title: 'Authentication bypass and forced browsing',
    cwe: 'CWE-287',
    impact: 'Critical',
    signals: ['admin routes reachable unauthenticated', 'client-side route guards', 'X-Forwarded-* trusted by middleware', 'JWT in a cookie with no signature check'],
    tests: [
      'Hit every authenticated route with no cookie, an empty cookie, and a garbage cookie',
      'Add X-Forwarded-For: 127.0.0.1, X-Original-URL: /admin, X-Rewrite-URL: /admin',
      'Try /admin, /admin/, /admin/..;/ , /ADMIN, /admin%2f, /;/admin',
      'Forget the password field, send `password[]=`, send a duplicate key (JSON last-wins vs first-wins)',
    ],
    confirm: 'A response that contains privileged data or performs a privileged action without a valid session.',
    kill: 'A 200 that is the login page rendered again, or an SPA shell that returns index.html for every path.',
    families: ['bypass_403', 'jwt'],
  }),
  C({
    id: 'jwt-weakness',
    phase: 'auth',
    title: 'JWT algorithm and claim weaknesses',
    cwe: 'CWE-347',
    impact: 'Critical',
    signals: ['Authorization: Bearer eyJ...', 'jwt in localStorage', 'kid header', 'jku/x5u headers'],
    tests: [
      'Decode the token. Note alg, kid, and which claims the server actually reads',
      'alg:none with the signature stripped — many libraries still accept it',
      'RS256 -> HS256 confusion: sign with the public key as an HMAC secret',
      'kid path traversal / kid SQLi to point at a key you control',
      'Weak secret: offline dictionary against the signature (rockyou-class)',
      'Claim swap: sub/role/tenant without a new signature (if the server does not verify, it will accept)',
    ],
    confirm: 'A token you forged that the server accepts on a protected route, with your chosen claims.',
    kill: 'A decoded token showing `role: admin` in a token you cannot re-sign.',
    families: ['jwt'],
  }),
  C({
    id: 'ato-password-reset',
    phase: 'auth',
    title: 'Account takeover via reset flow',
    cwe: 'CWE-640',
    impact: 'Critical',
    signals: ['reset link built from a Host header', 'token in a URL that is then fetched by a previewer', 'token with low entropy or no expiry', 'email change without re-auth'],
    tests: [
      'Send Host: attacker.example on the reset request — if the link uses it, you have poisoning',
      'Request a reset with a victim email, then add your own domain as a CC/BCC or a second param',
      'Request two resets; compare tokens for a time-based or incremental pattern',
      'Use a token, then reuse it. Then use it after 24h',
      'Change the email on the account without re-entering the password',
    ],
    confirm: 'A token or link you control that changes the victim\'s password, demonstrated on an account you own.',
    kill: 'A reset link that only works for the same browser session that requested it (that is correct behaviour).',
    chain: ['host-header', 'open-redirect'],
    families: ['host_header', 'open_redirect'],
  }),
  C({
    id: 'mfa-bypass',
    phase: 'auth',
    auth: true,
    title: 'MFA / OTP bypass',
    cwe: 'CWE-287',
    impact: 'High',
    signals: ['/verify-otp, /mfa, /2fa routes', 'otp in the response body', 'remember-device cookie', 'backup codes'],
    tests: [
      'No rate limit: loop 000000-999999 and watch for the one 200',
      'Reuse a consumed OTP',
      'Skip the step: go straight to the post-login route with the pre-MFA session cookie',
      'Response manipulation: force the `success:false` to `true` client-side, or delete the otp field',
      'Race two verifications of the same code',
      'Backup code brute force (often a shorter, uncontrolled path)',
    ],
    confirm: 'A session that reaches the post-MFA surface without a valid second factor.',
    kill: 'A UI bypass where the server still returns 401 on the protected data.',
    families: [],
  }),

  /* ------------------------------------------------------------ inject */
  C({
    id: 'xss',
    phase: 'inject',
    title: 'Cross-site scripting',
    cwe: 'CWE-79',
    impact: 'High',
    signals: ['reflected param in the body', 'markdown/HTML renderer', 'filename shown in a listing', 'postMessage listener', 'innerHTML/eval sinks in JS'],
    tests: [
      'Send a unique canary, find every place it lands, note the context (html / attr / js / url)',
      'Pick the payload for that exact context, not the polyglot',
      'If it is blocked, test the sanitizer directly: does it re-parse? mutation-XSS chains',
      'Stored: submit in every field that renders elsewhere (profile, support ticket, invoice)',
      'postMessage: find a listener with no origin check, then frame the page',
    ],
    confirm: 'Execution, not reflection: a dialog, a DOM mutation you can observe, or a callback to your listener.',
    kill: 'A reflection inside `<textarea>` or a JSON content-type with no executable path. A sanitized `<script>` that is inert.',
    chain: ['csrf-missing', 'cors-misconfig'],
    families: ['xss'],
  }),
  C({
    id: 'sqli',
    phase: 'inject',
    title: 'SQL injection',
    cwe: 'CWE-89',
    impact: 'Critical',
    signals: ['numeric id params', 'sort/order/limit params', 'search filters', 'JSON bodies with a where clause', 'a 500 on a single quote'],
    tests: [
      'Send `\'` and read the error / status differential',
      'Boolean pair: `AND 1=1` vs `AND 1=2` — the bodies must differ',
      'Time pair: SLEEP(5) (MySQL), pg_sleep(5) (PG), WAITFOR DELAY (MSSQL) — measure, do not eyeball',
      'UNION with widening NULL counts until the error stops',
      'Then extraction: version(), user(), database() in the reflected column',
    ],
    confirm: 'A repeatable differential (boolean or time) or extracted data that cannot come from anywhere else. A single 500 is a lead, not a finding.',
    kill: 'A 500 on a quote that also 500s on any other character (that is a broken endpoint).',
    families: ['sqli'],
  }),
  C({
    id: 'nosqli',
    phase: 'inject',
    title: 'NoSQL injection',
    cwe: 'CWE-943',
    impact: 'High',
    signals: ['Mongo/Mongoose stack', 'JSON login body', 'params passed straight into a query object'],
    tests: [
      '`{"user":"admin","pass":{"$ne":null}}` on login',
      '`{"$where":"sleep(5000)"}` if $where is allowed',
      'Query param form: `?user[$ne]=x`',
      'Type juggling: send an array where a string is expected',
    ],
    confirm: 'A login bypass or a timing differential that repeats.',
    kill: 'A 500 that says "cast error" — that is a type check, not injection.',
    families: ['nosqli'],
  }),
  C({
    id: 'ssti',
    phase: 'inject',
    title: 'Server-side template injection',
    cwe: 'CWE-1336',
    impact: 'Critical',
    signals: ['name/email templates', 'invoice/report exports', '404 page echoing the path', 'email preview', 'admin-editable notification copy'],
    tests: [
      'Probe the engine family: {{7*7}}, ${7*7}, #{7*7}, <%= 7*7 %>',
      'If 49 appears in the rendered output, identify the engine with a distinctive expression',
      'Escalate to a file read, then to RCE for the specific engine',
      'Test the same input in a field that is only rendered in an email (rendered server-side, not by the browser)',
    ],
    confirm: '7*7 evaluates to 49 in the rendered document, not in a JSON echo of the template source.',
    kill: 'A JSON API that returns `{"template":"{{7*7}}"}` verbatim — the string was stored, not evaluated.',
    families: ['ssti'],
  }),
  C({
    id: 'ssrf',
    phase: 'inject',
    title: 'Server-side request forgery',
    cwe: 'CWE-918',
    impact: 'High',
    signals: ['image/avatar URL import', 'webhook URL', 'PDF/screenshot renderer', 'oEmbed', 'feed reader', 'XML with an external DTD'],
    tests: [
      'Point it at your own listener first — a callback is the only unambiguous proof',
      'Then loopback, then metadata (169.254.169.254), then internal hostnames',
      'If loopback is filtered: octal, decimal, hex, IPv4-mapped IPv6, DNS that resolves to loopback',
      'Redirect-based bypass: your server 302s to 127.0.0.1',
      'Scheme abuse: file://, gopher://, dict://',
    ],
    confirm: 'A callback to your listener, or a response that can only come from inside (a metadata document, an internal banner).',
    kill: 'A 200 with an empty body, or a generic "could not fetch" — the fetch may be failing before the network.',
    chain: ['cloud-metadata'],
    families: ['ssrf', 'cloud_meta'],
  }),
  C({
    id: 'cmdi',
    phase: 'inject',
    title: 'OS command injection',
    cwe: 'CWE-78',
    impact: 'Critical',
    signals: ['ping/nslookup/traceroute features', 'image convert', 'backup/export job', 'filename passed to a shell'],
    tests: [
      'Append `;id`, `|id`, `$(id)`, backticks, `&& id`',
      'If separators are stripped: `${IFS}`, `{id,}`, glob expansion, newline `%0a`',
      'Blind: `; sleep 5`, then out-of-band via a callback host',
      'Windows shapes: `& whoami`, `| whoami`, `%COMSPEC%`',
    ],
    confirm: 'Command output in the response, or a timing delta / callback that repeats.',
    kill: 'A 500 that also happens for a plain invalid hostname.',
    families: ['cmdi'],
  }),
  C({
    id: 'lfi',
    phase: 'inject',
    title: 'Path traversal and local file inclusion',
    cwe: 'CWE-22',
    impact: 'High',
    signals: ['file=, page=, template=, lang= params', 'download endpoints', 'zip extractors', 'log viewers'],
    tests: [
      '`../../../../etc/passwd` and its encoded forms (%2e%2e%2f, ..%5c)',
      'Windows: `..\\..\\..\\windows\\win.ini`',
      'Absolute path: `/etc/passwd`',
      'Wrapper: php://filter/convert.base64-encode/resource=index.php',
      'Null byte where a suffix is appended',
    ],
    confirm: 'The content of a file you cannot otherwise read, with a fingerprint (root:x:0:0, [extensions]).',
    kill: 'A different error page that does not contain file content.',
    chain: ['sqli', 'source-disclosure'],
    families: ['lfi'],
  }),
  C({
    id: 'xxe',
    phase: 'inject',
    title: 'XML external entity',
    cwe: 'CWE-611',
    impact: 'High',
    signals: ['SOAP/SAML endpoints', 'XML body accepted', 'SVG upload', 'docx/xlsx import', 'Content-Type: application/xml'],
    tests: [
      'Declare an external entity pointing at /etc/passwd',
      'Blind: entity pointing at your listener (parameter entity in a DTD)',
      'SSRF via XXE to the metadata endpoint',
      'SVG: put the DOCTYPE inside an uploaded SVG that gets rendered server-side',
    ],
    confirm: 'File content in the response, or a callback from the parser.',
    kill: 'A 400 "malformed XML" that never parses entities (some parsers reject DOCTYPE outright — that is a fix, not a bug).',
    families: ['xxe'],
  }),
  C({
    id: 'deser',
    phase: 'inject',
    title: 'Insecure deserialization',
    cwe: 'CWE-502',
    impact: 'Critical',
    signals: ['base64 blob in a cookie/viewstate', 'Java stack traces', 'Fastjson/Jackson in the dependency list', 'PHP `O:` strings', 'Python pickle in a queue payload'],
    tests: [
      'Decode every opaque cookie; look for `AC ED 00 05`, `O:`, `rO0AB`',
      'Send a malformed blob and read the deserializer name in the trace',
      'For JSON: `{"@type":"java.lang.Class"}` and the JdbcRowSetImpl shape',
      'For .NET: ViewState with a known machineKey, or BinaryFormatter in a form field',
    ],
    confirm: 'Either RCE demonstrated, or a resolver being invoked with an attacker-chosen class (a callback from a JNDI/LDAP fetch counts).',
    kill: 'A base64 blob that decodes to a plain JSON session with no type tags.',
    families: ['deser', 'jndi'],
  }),

  /* ------------------------------------------------------------- state */
  C({
    id: 'mass-assignment',
    phase: 'state',
    auth: true,
    title: 'Mass assignment / parameter pollution',
    cwe: 'CWE-915',
    impact: 'High',
    signals: ['signup/profile accepts a JSON body', 'ORM with auto-binding', 'role/isAdmin/verified fields in the response'],
    tests: [
      'Add fields the UI never sends: role, isAdmin, verified, credits, tenantId, ownerId',
      'Duplicate a key (`{"role":"user","role":"admin"}`) — parser-dependent, the last or first wins',
      'Send the same param in query, body and cookie and see which wins',
      'Try a PATCH with only the privileged field',
    ],
    confirm: 'The field changed in a later read of the same object.',
    kill: 'The field is echoed but not persisted.',
    chain: ['idor', 'auth-bypass'],
    families: ['proto'],
  }),
  C({
    id: 'race-condition',
    phase: 'state',
    auth: true,
    title: 'Race conditions / TOCTOU',
    cwe: 'CWE-362',
    impact: 'High',
    signals: ['coupon redeem', 'withdrawal/transfer', 'invite accept', 'vote/like', 'limited stock'],
    tests: [
      'Fire N identical requests with the same session in a single burst (HTTP/2 single-packet if possible)',
      'Compare the final state against N sequential requests',
      'Target the check-then-write window: redeem a coupon twice, withdraw the same balance twice',
      'Repeat with two different sessions on the same shared resource',
    ],
    confirm: 'A state change that violates the business invariant (balance, stock, one-per-user) and is reproducible.',
    kill: 'Two 200s where the second is an idempotent replay (same row, same result).',
    families: [],
  }),
  C({
    id: 'business-logic',
    phase: 'state',
    auth: true,
    title: 'Business logic and workflow abuse',
    cwe: 'CWE-840',
    impact: 'High',
    signals: ['multi-step checkout', 'approval workflow', 'price calculated client-side', 'negative quantity accepted'],
    tests: [
      'Skip a step: call step 3 directly',
      'Negative / zero values on money and quantity',
      'Change the price or currency in the request body',
      'Reorder: apply the discount after payment is captured',
      'Replay a completed order id',
    ],
    confirm: 'A financial or access outcome that differs from the intended flow, demonstrated end to end.',
    kill: 'A UI-only change where the server recomputes the price (that is correct).',
    families: [],
  }),

  /* ------------------------------------------------------------- infra */
  C({
    id: 'cors-misconfig',
    phase: 'infra',
    title: 'CORS misconfiguration',
    cwe: 'CWE-942',
    impact: 'High',
    signals: ['Access-Control-Allow-Origin reflected', 'ACAO: null accepted', 'ACAO: * with credentials', 'regex-based origin allowlist'],
    tests: [
      'Send Origin: https://evil.example and read ACAO/ACAC',
      'Send Origin: null (sandboxed iframe / data: page)',
      'Prefix/suffix trick: https://target.example.evil.example and https://eviltarget.example',
      'Subdomain trust: https://anything.target.example if any subdomain is takeover-able',
    ],
    confirm: 'ACAO reflecting your origin WITH Access-Control-Allow-Credentials: true, and a response that carries private data.',
    kill: 'ACAO: * without credentials on a public endpoint.',
    chain: ['xss', 'subdomain-takeover'],
    families: ['cors'],
  }),
  C({
    id: 'csrf-missing',
    phase: 'infra',
    auth: true,
    title: 'CSRF on a state-changing request',
    cwe: 'CWE-352',
    impact: 'High',
    signals: ['cookie-only auth', 'no SameSite', 'no CSRF token', 'GET that mutates'],
    tests: [
      'Remove the CSRF token and the Origin/Referer headers entirely',
      'Send a foreign Origin and see if it is rejected',
      'Switch the method: POST -> GET, or multipart -> text/plain (simple request, no preflight)',
      'Check SameSite on the session cookie (None vs Lax vs Strict)',
    ],
    confirm: 'The action succeeds with a cross-site request shape (a real HTML form PoC, not just curl without headers).',
    kill: 'A JSON-only endpoint that requires a custom header — the preflight blocks it.',
    families: [],
  }),
  C({
    id: 'host-header',
    phase: 'infra',
    title: 'Host header injection',
    cwe: 'CWE-644',
    impact: 'Medium',
    signals: ['absolute URLs in emails', 'password reset links', 'cache keyed on Host', 'X-Forwarded-Host read by the app'],
    tests: [
      'Send Host: evil.example and look for it in a link, a redirect or a cached page',
      'X-Forwarded-Host, X-Forwarded-Server, X-Host, Forwarded: host=',
      'Duplicate Host headers',
      'Absolute-form request line: GET https://evil.example/ HTTP/1.1',
    ],
    confirm: 'Your host appears in a link the app sends to a user, or in a response that gets cached for others.',
    kill: 'The Host is echoed in a debug page only you can see.',
    chain: ['ato-password-reset', 'cache-poisoning'],
    families: ['host_header'],
  }),
  C({
    id: 'cache-poisoning',
    phase: 'infra',
    title: 'Web cache poisoning / deception',
    cwe: 'CWE-525',
    impact: 'High',
    signals: ['CDN headers (X-Cache, CF-Cache-Status, Age)', 'unkeyed headers reflected', 'path-normalisation differences'],
    tests: [
      'Find an unkeyed input that lands in the response (X-Forwarded-Host, X-Original-URL)',
      'Poison, then request as a clean client and confirm the poisoned body is served',
      'Deception: /account/profile/nonexistent.css returning the profile page, cached',
      'Parameter cloaking and fat-GET shapes',
    ],
    confirm: 'A second, clean request receives your injected content from cache.',
    kill: 'The header is reflected only when you send it (cache miss every time).',
    families: ['host_header', 'crlf'],
  }),
  C({
    id: 'http-smuggling',
    phase: 'infra',
    title: 'HTTP request smuggling',
    cwe: 'CWE-444',
    impact: 'Critical',
    signals: ['front-end/back-end version mismatch', 'Transfer-Encoding + Content-Length together', 'hop-by-hop header handling'],
    tests: [
      'CL.TE, TE.CL, TE.TE with obfuscated Transfer-Encoding',
      'Time-based confirmation first (a smuggled request that stalls the socket)',
      'Then a differential: smuggle a request to /404 and see it answered on the next connection',
    ],
    confirm: 'A smuggled request affecting a *different* connection, or a measurable timing differential that repeats.',
    kill: 'A single 400 — most modern edges reject both headers outright.',
    families: [],
  }),
  C({
    id: 'crlf-injection',
    phase: 'infra',
    title: 'CRLF / response splitting',
    cwe: 'CWE-93',
    impact: 'Medium',
    signals: ['param reflected into a Location or Set-Cookie header', 'redirect target taken from input'],
    tests: [
      '`%0d%0aSet-Cookie: x=1` in a redirect param',
      'Encoded variants: %0a, %0d, \\r\\n, unicode line separators',
      'Double-encoded where a proxy decodes once',
    ],
    confirm: 'A new header appears in the response that you control.',
    kill: 'The value is URL-encoded back into the header, or the server rejects control chars.',
    families: ['crlf'],
  }),
  C({
    id: 'open-redirect',
    phase: 'infra',
    title: 'Open redirect',
    cwe: 'CWE-601',
    impact: 'Low',
    signals: ['next=, url=, return=, continue=, redirect_uri='],
    tests: [
      '`?next=https://evil.example`',
      'Scheme-relative `//evil.example`, `\\\\evil.example`, `/\\evil.example`',
      'Allowlist bypass: `https://target.example@evil.example`, `https://evil.example#target.example`',
      'Path confusion: `/redirect/https://evil.example`',
    ],
    confirm: 'A 30x whose Location is your host, reachable without auth.',
    kill: 'A redirect that requires a valid session on the same site and only moves within the site.',
    chain: ['ato-password-reset', 'oauth'],
    families: ['open_redirect'],
  }),
  C({
    id: 'cloud-metadata',
    phase: 'infra',
    title: 'Cloud metadata and bucket exposure',
    cwe: 'CWE-918',
    impact: 'Critical',
    signals: ['SSRF', 'S3/GCS/Blob hostnames in JS', 'bucket names in error pages'],
    tests: [
      'From an SSRF: 169.254.169.254/latest/meta-data/iam/security-credentials/',
      'GCP needs Metadata-Flavor: Google; Azure needs Metadata: true',
      'Bucket: list, then read, then check whether the name is claimable',
    ],
    confirm: 'Temporary credentials or object listings you can read.',
    kill: 'A 403 from the metadata endpoint — IMDSv2 enforced.',
    chain: ['ssrf'],
    families: ['cloud_meta', 'ssrf'],
  }),
  C({
    id: 'subdomain-takeover',
    phase: 'infra',
    title: 'Subdomain takeover',
    cwe: 'CWE-350',
    impact: 'High',
    signals: ['CNAME to an unclaimed provider', '"NoSuchBucket", "There isn\'t a GitHub Pages site here", "heroku | no such app"'],
    tests: [
      'Resolve every in-scope host; follow CNAMEs',
      'Fetch the host and match the body against provider fingerprints',
      'Confirm the provider resource is claimable (do NOT actually claim it on a live engagement without written permission)',
    ],
    confirm: 'A dangling CNAME whose target the provider will let you register, plus the provider error page proving it.',
    kill: 'A CNAME to a provider that still serves a valid app (404 from the app, not from the provider).',
    chain: ['cors-misconfig', 'xss'],
    families: [],
  }),

  /* ------------------------------------------------------------- chain */
  C({
    id: 'oauth',
    phase: 'chain',
    title: 'OAuth / OIDC flow abuse',
    cwe: 'CWE-601',
    impact: 'Critical',
    signals: ['/authorize with redirect_uri', 'state param', 'implicit flow', 'id_token with no nonce'],
    tests: [
      'redirect_uri: exact-match bypass (path, subdomain, @, #, trailing slash)',
      'Missing or reusable state -> login CSRF',
      'Missing PKCE on a public client',
      'id_token: alg:none, audience swap, nonce reuse',
      'Pre-account-takeover: register with the victim email before they sign up',
    ],
    confirm: 'A code or token delivered to an origin you control, or a session bound to the attacker\'s identity in the victim\'s browser.',
    kill: 'A redirect_uri that is rejected — that is the control working.',
    chain: ['open-redirect', 'ato-password-reset'],
    families: ['open_redirect', 'jwt'],
  }),
  C({
    id: 'graphql',
    phase: 'chain',
    title: 'GraphQL surface abuse',
    cwe: 'CWE-200',
    impact: 'High',
    signals: ['/graphql, /api/graphql', 'introspection enabled', 'node(id:) relay'],
    tests: [
      'Introspection query; if off, use a field-suggestion probe',
      'node(id:) with another user\'s global id',
      'Batching: N aliases in one request to bypass a rate limit',
      'Field-level auth: request an admin-only field inside a nested object',
      'Depth/alias bomb for DoS (only with explicit permission)',
    ],
    confirm: 'Data from another tenant, or a rate limit that batching actually bypasses.',
    kill: 'Introspection enabled alone — Informational at best.',
    families: ['graphql'],
  }),
  C({
    id: 'file-upload',
    phase: 'chain',
    auth: true,
    title: 'File upload to execution',
    cwe: 'CWE-434',
    impact: 'Critical',
    signals: ['avatar/document upload', 'extension checked client-side', 'filename used in a path', 'SVG allowed'],
    tests: [
      'Content-Type swap with the same bytes',
      'Extension chain: .php5, .phtml, .phar, .jspx, .asp;, double extension .jpg.php',
      'Magic bytes prepended to a valid shell',
      'SVG with a script (stored XSS) when images are served inline',
      'Filename traversal: ../../shell.php',
    ],
    confirm: 'The uploaded file is served back and executed, or the SVG script runs from the storage origin.',
    kill: 'The file is stored but served as application/octet-stream with Content-Disposition: attachment.',
    chain: ['xss', 'lfi'],
    families: ['lfi', 'xss'],
  }),
  C({
    id: 'smuggling-to-cache',
    phase: 'chain',
    title: 'Chain: reflection + cache + admin bot',
    cwe: 'CWE-79',
    impact: 'Critical',
    signals: ['a headless bot visits URLs', 'a cached page', 'a reflected param on a cached path'],
    tests: [
      'Find the bot (report flow, support ticket, preview link)',
      'Reflect a payload into a path the bot will visit',
      'If the page is cached, poison it so the bot gets the payload without the param',
    ],
    confirm: 'The bot executes the payload and calls back (exfiltrate a cookie or a nonce).',
    kill: 'A bot that only visits a whitelisted path.',
    families: ['xss', 'host_header', 'crlf'],
  }),
];

/* ========================================================================== *
 * Provenance
 * ========================================================================== */

const SOURCES = [
  {
    id: 'agentic-bug-hunter',
    name: 'Agentic-Bug-Hunter (reference corpus)',
    note: 'web2-vuln-classes, bug-bounty, triage-validation, web2-recon, security-arsenal, argus',
    contributed: [
      'idor', 'auth-bypass', 'xss', 'ssrf', 'business-logic', 'race-condition', 'sqli',
      'oauth', 'file-upload', 'graphql', 'mass-assignment', 'jwt-weakness', 'cors-misconfig',
      'ato-password-reset', 'ssti', 'subdomain-takeover', 'cloud-metadata', 'http-smuggling',
      'cache-poisoning', 'mfa-bypass', 'xxe', 'lfi', 'deser', 'crlf-injection', 'host-header',
      'nosqli', 'cmdi', 'open-redirect', 'vcs-disclosure', 'env-config-leak', 'js-endpoint-mining',
    ],
  },
  {
    id: 'nexus-own',
    name: 'NEXUS-BOUNTY internal',
    note: 'Class confirmed against this repo\'s payload forge, WAF fixture and hunt pipeline',
    contributed: ['stack-fingerprint', 'asset-discovery', 'smuggling-to-cache'],
  },
];

/* ========================================================================== *
 * Queries
 * ========================================================================== */

const byId = new Map(CLASSES.map((c) => [c.id, c]));

function classes() {
  return CLASSES.map((c) => ({
    ...c,
    payloadCount: c.families.reduce((n, f) => n + (hunt.familyById(f)?.count || 0), 0),
  }));
}

function classById(id) {
  return byId.get(String(id || '').toLowerCase()) || null;
}

function phases() {
  return PHASES.map((p) => {
    const rows = CLASSES.filter((c) => c.phase === p.id);
    return {
      ...p,
      count: rows.length,
      classes: rows.map((c) => c.id),
      critical: rows.filter((c) => c.impact === 'Critical').length,
      authRequired: rows.filter((c) => c.auth).length,
    };
  });
}

function byPhase(phase) {
  const wanted = String(phase || '').toLowerCase();
  return classes().filter((c) => c.phase === wanted);
}

function search({ phase, impact, family, auth, q, limit = 200 } = {}) {
  const needle = String(q || '').trim().toLowerCase();
  return classes().filter((c) => {
    if (phase && c.phase !== String(phase).toLowerCase()) return false;
    if (impact && c.impact.toLowerCase() !== String(impact).toLowerCase()) return false;
    if (family && !c.families.includes(String(family).toLowerCase())) return false;
    if (auth === true && !c.auth) return false;
    if (auth === false && c.auth) return false;
    if (needle && !(
      c.title.toLowerCase().includes(needle) ||
      c.id.includes(needle) ||
      c.cwe.toLowerCase().includes(needle) ||
      c.signals.some((s) => s.toLowerCase().includes(needle)) ||
      c.tests.some((t) => t.toLowerCase().includes(needle))
    )) return false;
    return true;
  }).slice(0, limit);
}

/**
 * Coverage: for a set of payload families the scanner can actually reach, which
 * classes are testable and which fall outside scanner reach and need manual work.
 * Used by the docs page so "not tested" is never silently reported as "clean".
 */
function coverage(armedFamilies = []) {
  const armed = new Set(armedFamilies.map(String));
  const rows = classes().map((c) => {
    const scannerReach = c.families.length === 0
      ? 'manual'
      : c.families.every((f) => armed.has(f))
        ? 'covered'
        : c.families.some((f) => armed.has(f))
          ? 'partial'
          : 'idle';
    return { id: c.id, title: c.title, impact: c.impact, phase: c.phase, families: c.families, scannerReach };
  });
  const tally = rows.reduce((acc, r) => { acc[r.scannerReach] = (acc[r.scannerReach] || 0) + 1; return acc; }, {});
  return { armed: [...armed], tally, rows };
}

/** Ordered runbook for one phase: what to do, in sequence, with the gate. */
function runbook(phase) {
  const wanted = phase ? String(phase).toLowerCase() : null;
  const rows = wanted ? CLASSES.filter((c) => c.phase === wanted) : CLASSES;
  return rows.map((c, i) => ({
    step: i + 1,
    id: c.id,
    title: c.title,
    impact: c.impact,
    auth: c.auth,
    do: c.tests,
    stop: c.confirm,
    reject: c.kill,
    families: c.families,
  }));
}

function counts() {
  return {
    classes: CLASSES.length,
    phases: PHASES.length,
    sources: SOURCES.length,
    authRequired: CLASSES.filter((c) => c.auth).length,
    tests: CLASSES.reduce((n, c) => n + c.tests.length, 0),
    signals: CLASSES.reduce((n, c) => n + c.signals.length, 0),
  };
}

module.exports = {
  PHASES,
  SOURCES,
  CLASSES,
  classes,
  classById,
  phases,
  byPhase,
  search,
  coverage,
  runbook,
  counts,
};