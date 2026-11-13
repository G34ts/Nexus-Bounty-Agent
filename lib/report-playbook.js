'use strict';

/**
 * NEXUS-BOUNTY :: per-class proof standard
 * ---------------------------------------------------------------------------
 * A template is a shape; a class playbook is the standard for what counts as
 * proof. The top-paying writeups in the field all converge on the same five
 * things, and they converge because triagers accept those five and nothing
 * else:
 *
 *   1. ONE request that carries the payload, shown raw.
 *   2. ONE signal in the response that cannot be a coincidence — a marker you
 *      chose, an internal value that is not public, a callback you received.
 *   3. A NEGATIVE CONTROL: the same request with the payload defanged, or as a
 *      different user, producing different output. This is the single line that
 *      converts "a string came back" into "an injection". Writeups that skip it
 *      get argued with in triage; writeups that include it get paid.
 *   4. The CHAIN, when impact needs more than the primitive. Sam Curry's Apple
 *      report ($288k) is a chain: hidden default password -> cs_login ->
 *      brute force 3 chars -> /admin;/ path bypass -> RCE. Each hop had its own
 *      screenshot. A critical whose impact needs 3 hops must show 3 hops.
 *   5. The BOUNDARY crossed, stated as one sentence a non-engineer can repeat.
 *
 * Each entry below encodes, for one class:
 *   proof[]        the artefacts a complete PoC needs, in submission order
 *   screenshot[]   exactly which screens to capture, and what must be visible
 *   notProven[]    the overclaim this class invites, so the draft asks the
 *                  question instead of asserting it
 *   cvss           the default vector when the operator has not set one
 *   escalate[]     the hop that turns a low/med into a high/critical, so a
 *                  report does not settle for the primitive when the chain is
 *                  already reachable
 *   triage[]       the reason this class gets closed as informational, stated
 *                  as a check the operator runs before submitting
 *
 * The vectors default to the *minimal defensible* claim for the primitive as
 * found by a scanner, not the maximum imaginable impact. A report that starts
 * at the maximum and cannot show it gets downgraded; one that starts low and
 * shows the escalation gets raised.
 */

const PLAYBOOK = {
  sqli: {
    label: 'SQL injection',
    cwe: ['CWE-89'],
    cvss: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    proof: [
      'The injected request, raw, with the parameter visible.',
      'The DBMS error or the time delta that proves the parser saw the payload.',
      'A UNION or boolean extraction of a value the application does not expose (version, current user, a row from another table) — the injected string alone is not a read.',
      'The negative control: same request with the quote escaped, returning the normal page.',
    ],
    screenshot: [
      'Burp Repeater with request and response side by side, the payload highlighted, status and length visible.',
      'The extracted value rendered in the response pane, with the enclosing JSON/HTML so a triager can see it is server output and not your text.',
      'The time-based delay graphed or shown as two response timings (injected vs control) if the injection is blind.',
    ],
    notProven: [
      'which tables exist beyond the one value you extracted',
      'whether the DB user can write, or only read',
      'how many rows the endpoint can return in one request',
    ],
    escalate: [
      'stack the DBMS into reading files (LOAD_FILE / pg_read_file) or running a command (xp_cmdshell, COPY TO PROGRAM) — that is RCE, an order of magnitude in payout',
      'prove authentication bypass by extracting a session or a password hash rather than a version string',
      'show the same parameter on an authenticated admin endpoint, which raises PR/S',
    ],
    triage: [
      'a 500 with a stack trace is not SQL injection — it is error disclosure unless the payload changed the query',
      '"SQL syntax error" on a payload with no quote is a parser complaint, not injection',
      'time-based only, with no control timing, is the most commonly disputed claim in the class',
    ],
  },

  xss: {
    label: 'Cross-site scripting',
    cwe: ['CWE-79'],
    cvss: 'AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
    proof: [
      'The exact payload in the exact context, with the surrounding HTML/JS so the escaping failure is visible.',
      'Execution proof, not reflection: `alert(document.domain)` firing, or the value landing in the DOM after render.',
      'For stored: the second request that reads it back, from a different session, with the stored value in the response.',
      'The negative control: a benign marker (`NEXUS1234`) in the same field, showing where the value lands before you weaponise it.',
    ],
    screenshot: [
      'The alert/prompt dialog with the URL bar visible — the URL is the part that makes it XSS and not your console.',
      'DevTools Elements panel showing the payload in the live DOM, not the view-source.',
      'For stored XSS: the victim-side view with the trigger rendered, plus the write request that planted it.',
    ],
    notProven: [
      'that a session is stealable (HttpOnly cookie state was not checked)',
      'that the payload survives the WAF for a different victim or a different browser',
      'impact beyond the one account you tested, unless you demonstrated it cross-account',
    ],
    escalate: [
      'reach an authenticated surface with the stored payload and show it firing in the admin/moderator session — that is privilege escalation, not XSS',
      'chain to account takeover by showing the token is reachable (`document.cookie` non-HttpOnly, or a token in localStorage)',
      'if the payload is wormable (fires for every viewer of a shared object), say so explicitly with the object type — Sam Curry\'s iCloud wormability is what made that report critical',
    ],
    triage: [
      'self-XSS alone is informational; it needs a delivery vector or a CSRF-style trigger',
      'reflection inside `<script>` with correct JSON encoding is usually not exploitable — show the break-out',
      '`alert(1)` on a page with no session and no sensitive origin is a low, and saying "critical" without a chain gets the report downgraded',
    ],
  },

  ssrf: {
    label: 'Server-side request forgery',
    cwe: ['CWE-918'],
    cvss: 'AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N',
    proof: [
      'The request whose parameter carries a URL, raw.',
      'A response that came from the target\'s network, not yours: cloud metadata (`169.254.169.254`), an internal hostname that does not resolve publicly, or an internal service banner.',
      'The collaborator/DNS log line with timestamp if the response itself is blind.',
      'The negative control: an external URL you control returning your own marker, proving the fetcher works and the difference is the destination.',
    ],
    screenshot: [
      'The response body containing the metadata JSON or the internal page — cropped to the screenshot but with the URL bar / request pane visible.',
      'The collaborator interaction log, with the source IP shown as a non-yours address when the program has one.',
      'A diagram is optional; a triager reads the request and the metadata document, not the diagram.',
    ],
    notProven: [
      'that the credentials in the metadata response are usable (they were not tested)',
      'full response read vs blind — say which one you have',
      'lateral reach beyond the single internal address you fetched',
    ],
    escalate: [
      'pull IAM credentials from metadata and use them to list one bucket — that converts SSRF to cloud compromise',
      'reach an internal admin panel and show a screen from it',
      'if the fetcher follows redirects, show the redirect chain reaching an internal host from an allow-listed one',
    ],
    triage: [
      'a request to your own collaborator from the target\'s egress is SSRF but often scored low if egress is expected',
      '"it fetched example.com" is not impact — the destination is the finding',
      'DNS-only interaction with no HTTP fetch is a weaker claim than a full response read; don\'t call it full-read',
    ],
  },

  idor: {
    label: 'Broken object-level authorization (IDOR/BOLA)',
    cwe: ['CWE-639', 'CWE-284'],
    cvss: 'AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
    proof: [
      'Request as user A for an object owned by user B, with both object ids visible.',
      'The response containing B\'s data, with a field only B should see (email, balance, address, private note).',
      'Proof that A and B are different accounts: the login/session for each, or the account settings screen for each.',
      'The negative control: A requesting A\'s own object, and A requesting a non-existent object (404/403), so the bug is authorization and not enumeration.',
    ],
    screenshot: [
      'Two browser windows side by side: account A\'s session with the request, and the response showing B\'s identity.',
      'Account B\'s profile screen confirming the data you received is really theirs.',
      'The object id in the URL/body, not just in a proxy tab — triagers want to see the request the browser made.',
    ],
    notProven: [
      'how many objects are enumerable (only the ones you tested)',
      'whether ids are sequential for all users or only for your test pair',
      'write access — read access is what you demonstrated',
    ],
    escalate: [
      'switch the method: if GET is protected but PUT/DELETE is not, that is integrity loss and a much higher score',
      'walk from one object to an entire account (profile -> email change -> password reset) and show account takeover',
      'test the same id on an admin-only object; a normal user reading admin data raises PR and S',
    ],
    triage: [
      'the most common false positive in the class: two ids that both belong to you, or a shared/public object',
      'if the object is public by design, the finding is that it is *supposed* to be public — check the product docs',
      'a 200 with an empty body is not a read',
    ],
  },

  account_takeover: {
    label: 'Account takeover',
    cwe: ['CWE-287', 'CWE-640'],
    cvss: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    proof: [
      'The full chain, hop by hop, each hop with its own request and response.',
      'The takeover itself: logged in as the victim, showing a victim-only screen (their email, their settings, their data).',
      'The primitive that made it possible, isolated: the token leak, the reset poisoning, the OAuth callback, the predictable id.',
      'The negative control: the same flow against your own account, showing it behaves correctly when the attacker does not control the input.',
    ],
    screenshot: [
      'One screenshot per hop. A chain report with a single screenshot is the most common reason a $5k chain is paid as a $500 bug.',
      'The final session: victim email visible in the account menu, plus a victim-only resource (a private message, an invoice).',
      'The email/SMS received on the attacker-controlled channel, with headers visible for reset poisoning.',
    ],
    notProven: [
      'that the victim needs no interaction, unless you showed the zero-click path',
      'that every account is reachable rather than the one you targeted',
      'that the session survives a password change or a logout-everywhere',
    ],
    escalate: [
      'make it zero-click: remove the "victim opens a link" step and show it still works',
      'make it cross-tenant or cross-organization, which raises S',
      'if the token is long-lived or the reset invalidates nothing, state the persistence window',
    ],
    triage: [
      'account takeover of your own second account with your own action is not ATO — the attacker must not control the victim',
      'a leaked token that expires in 60 seconds and cannot be replayed is a low',
      'pre-account-takeover (registering an unverified email) is a separate, usually lower, finding — say which you have',
    ],
  },

  auth_bypass: {
    label: 'Authentication bypass',
    cwe: ['CWE-287', 'CWE-306'],
    cvss: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
    proof: [
      'The request without valid credentials, raw.',
      'The response that only an authenticated user should receive (a protected page, an API payload with user data, a 200 where 401 was expected).',
      'The negative control: the same request with a bogus credential, returning 401 — proving the bypass is the absence of a check and not an open endpoint.',
      'The identity you landed as, if the bypass logs you in as someone (a default user, an admin, the first row).',
    ],
    screenshot: [
      'The request with no Cookie/Authorization header, and the 200 response.',
      'The resulting page/JSON showing the authenticated state.',
      'For a default-credential bypass: the login form with the credential used, and the resulting session.',
    ],
    notProven: [
      'that every protected endpoint is bypassable (only the one you hit)',
      'that the data returned belongs to another user, unless you showed whose it is',
      'whether the bypass works after logout / on a fresh IP',
    ],
    escalate: [
      'land as an admin rather than an anonymous user — that is admin takeover',
      'combine with a path/header trick (`/admin;/`, `X-Forwarded-For`) exactly as the Apple chain did, and screenshot the matcher rule',
      'show the bypass reaches a write operation (create user, change config), not just a read',
    ],
    triage: [
      'a public endpoint that returns public data is not a bypass',
      'a 200 with a login page body is a redirect for humans, not an auth bypass — check the body',
      'missing auth on a health/metrics endpoint is informational unless the metrics leak secrets',
    ],
  },

  authz: {
    label: 'Broken authorization / privilege escalation',
    cwe: ['CWE-285', 'CWE-269'],
    cvss: 'AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N',
    proof: [
      'The low-privilege session, with its role visible.',
      'The privileged action performed with that session, and the response proving it happened.',
      'The state change read back (the new admin user, the changed config), so the effect is not just a 200.',
      'The negative control: the same action attempted as a role that should be denied, returning 403 — or the same action as the correct role, showing the normal path.',
    ],
    screenshot: [
      'The role/permission screen for the low-priv account.',
      'The privileged request and its 200 response.',
      'The resulting state in the admin UI, read back.',
    ],
    notProven: [
      'that the escalation is persistent (does the role stick after re-login?)',
      'that other users\' data is reachable, unless shown',
      'tenant-wide scope vs one account',
    ],
    escalate: [
      'escalate to a role that can manage other users, then show one user managed — that is tenant takeover',
      'show the escalation survives logout, which makes it persistence',
      'combine with an SSRF/metadata read to get the privileged token without an account',
    ],
    triage: [
      'UI-only hiding of a button is not broken authorization — the request must succeed',
      'a 200 on an admin endpoint that returns an empty list is not access',
      'if the low-priv role is documented as allowed to do it, it is not a finding',
    ],
  },

  logic: {
    label: 'Business logic flaw',
    cwe: ['CWE-840', 'CWE-20'],
    cvss: 'AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    proof: [
      'The intended flow, described in one line, with the request that represents it.',
      'The malformed flow: the request(s) that violate the intent (negative quantity, replay, out-of-order step, currency swap).',
      'The resulting business state: the order total, the balance, the coupon applied twice, the refund issued.',
      'The negative control: the same flow done correctly, producing the correct state.',
    ],
    screenshot: [
      'Before/after of the business object (cart total, wallet balance, order status) — the money number must be visible.',
      'The request that caused the delta, in the proxy.',
      'If multi-step: the sequence in order, numbered.',
    ],
    notProven: [
      'how much money is extractable at scale (you showed one unit)',
      'whether the flaw repeats per account or globally',
      'whether the platform reimburses the loss or absorbs it',
    ],
    escalate: [
      'turn one unit into a repeatable loop and quantify it — "1,000× at $10 = $10k per account" is what makes a logic bug critical',
      'chain to a refund or a payout, which is direct financial loss',
      'show the flaw crosses tenants, which raises S',
    ],
    triage: [
      'the highest-noise class: "I can do X" is not a flaw unless X violates a documented intent',
      'quote the product documentation or the UI text that states the intended behaviour; without it, triage will argue intent',
      'rate-limit-only findings belong in a different report',
    ],
  },

  info_disclosure: {
    label: 'Information disclosure',
    cwe: ['CWE-200', 'CWE-209'],
    cvss: 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    proof: [
      'The request that returns the data, raw.',
      'The specific field that should not be public, quoted, with why it is sensitive (a key, a token, an internal hostname, PII of a real user).',
      'The negative control: the same endpoint as a normal user returning the redacted version, if one exists.',
    ],
    screenshot: [
      'The response with the sensitive field highlighted.',
      'Evidence the field is live (a working token used once, or a hostname that resolves) — a dead key is a low.',
    ],
    notProven: [
      'how many records are exposed (one response is one page)',
      'whether the token is privileged or scoped',
      'whether the data is test data rather than production',
    ],
    escalate: [
      'use the leaked key once and show what it opens — that is a different, much better finding',
      'paginate to prove volume, with a count',
      'find the field on an unauthenticated endpoint; anonymous access raises the severity of the same data',
    ],
    triage: [
      'version banners and stack traces alone are informational in most programs',
      'the most common duplicate class — search before writing',
      'internal hostnames without a reachable service are low',
    ],
  },

  ssrf_cloud: {
    label: 'Cloud metadata / credential exposure',
    cwe: ['CWE-918', 'CWE-522'],
    cvss: 'AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N',
    proof: [
      'The request that reached the metadata service.',
      'The metadata response, cropped to the credential fields (redact the secret but show its shape and the role name).',
      'The action performed with the credential — one API call and its response — proving the credential is live.',
      'Revocation evidence: that you deleted the resources you created and rotated nothing you should not have.',
    ],
    screenshot: [
      'The metadata JSON with the AccessKeyId visible and the SecretAccessKey redacted.',
      'The STS `get-caller-identity` output showing the assumed role.',
      'The single API read you performed, and nothing more.',
    ],
    notProven: [
      'the full permission set of the role (one call proves one permission)',
      'cross-account reach',
      'persistence — you should not be persisting',
    ],
    escalate: [
      'enumerate the role policy, then show one write that matters (a bucket object, a secret)',
      'if the role allows IAM, say so but do not exercise it; the policy read is the evidence',
    ],
    triage: [
      'credential exposure without a use is lower than the same with one read',
      'the program expects you to stop at proof and delete artifacts — say that you did',
      'IMDSv2 enforced means the plain GETs fail; do not report the old path as working',
    ],
  },

  takeovers: {
    label: 'Subdomain takeover',
    cwe: ['CWE-350'],
    cvss: 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',
    proof: [
      'The DNS record pointing at the third-party service (dig/cname output).',
      'The service\'s "no such app" response on that hostname, proving the claim is unclaimed.',
      'The proof you claimed it — a page you control served from the in-scope hostname, with your marker.',
      'The negative control: a sibling subdomain where the claim is taken, returning the service\'s normal error.',
    ],
    screenshot: [
      'The browser loading your marker page at the in-scope hostname, URL bar visible.',
      'The DNS lookup output in a terminal.',
      'The third-party dashboard showing the app you created (redact account details).',
    ],
    notProven: [
      'that cookies are scoped to the parent domain (check the Set-Cookie Domain attribute — this is what turns it into session theft)',
      'that the host serves any authenticated content',
      'mail impact unless you tested MX separately',
    ],
    escalate: [
      'show a parent-domain cookie being sent to your page (a request bin), which is account takeover',
      'combine with an OAuth redirect_uri on that host to steal a token',
      'never leave the claim in place — release it after the screenshot and say so',
    ],
    triage: [
      'a dangling CNAME with no reachable service is not a takeover unless you proved the claim',
      'if the service requires domain verification, it is not claimable',
      'parked pages are not takeover',
    ],
  },

  race: {
    label: 'Race condition',
    cwe: ['CWE-362'],
    cvss: 'AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N',
    proof: [
      'The single-request behaviour (one coupon, one withdrawal).',
      'The concurrent burst: the exact number of parallel requests, the tool, and the resulting double-spend (two coupons applied, balance negative, two identical resources).',
      'Timing evidence: the last-byte sync or the connection reuse that made the window.',
      'The negative control: the same burst sequentially, producing one effect.',
    ],
    screenshot: [
      'The tool\'s output showing N parallel responses with the same success body.',
      'The resulting state (two redemptions in the history, the doubled credit).',
      'The script or the raw tool invocation, so it is reproducible.',
    ],
    notProven: [
      'that every attempt succeeds (report the success rate)',
      'scale — how many times it can be repeated before detection',
      'that the effect is not reversed by a nightly reconciliation job',
    ],
    escalate: [
      'repeat the burst to show it is not a one-off fluke',
      'target a money-moving endpoint (withdrawal, transfer, refund)',
      'show the race survives the application\'s own idempotency key',
    ],
    triage: [
      'a race that needs 10,000 requests to hit once is a low',
      'two successes that are later reconciled away is not impact — check the final state',
      'if the endpoint is naturally idempotent, the finding is not there',
    ],
  },

  file_upload: {
    label: 'Unrestricted file upload',
    cwe: ['CWE-434'],
    cvss: 'AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
    proof: [
      'The upload request with the filename, content type and body.',
      'The stored file being served back, with the URL and the content type the server returns.',
      'For code execution: the file executing (a `.php`/`.jsp`/`.aspx` that ran), or the deserialization payload firing.',
      'The negative control: a benign file of the same type accepted, and a disallowed type rejected — showing the filter exists and was bypassed.',
    ],
    screenshot: [
      'The upload request in the proxy with the filename and Content-Type.',
      'The response URL and the browser rendering the uploaded content from the target origin.',
      'If RCE: the command output in the response.',
    ],
    notProven: [
      'that the file executes rather than downloads (a served `.html` is stored XSS, not RCE)',
      'whether the upload directory is web-reachable for other users',
      'AV scanning state',
    ],
    escalate: [
      'get execution rather than storage — stored XSS on the app origin is already high, RCE is critical',
      'upload into a path that overwrites an existing asset (integrity)',
      'chain with path traversal in the filename to escape the upload dir',
    ],
    triage: [
      'a file that downloads with `Content-Disposition: attachment` is not XSS',
      'if the storage domain is a separate cookieless origin, the XSS impact does not transfer',
      'an avatar upload that accepts SVG but sanitises it is not a finding',
    ],
  },

  deser: {
    label: 'Insecure deserialization',
    cwe: ['CWE-502'],
    cvss: 'AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
    proof: [
      'The request carrying the serialized blob.',
      'The proof of gadget execution: a callback, a DNS interaction, a file written, a command output.',
      'The library and version that supplies the gadget chain, from the response or a leaked dependency manifest.',
      'The negative control: a valid but benign serialized object producing a normal response.',
    ],
    screenshot: [
      'The request with the blob (base64 shown, decoded excerpt in the report).',
      'The collaborator log or the command output.',
      'The stack trace naming the library, when it leaks.',
    ],
    notProven: [
      'that the chain works on the production JVM/CLR version (only the one you hit)',
      'that a WAF will not block it (it did not block you)',
      'impact beyond the process you landed in',
    ],
    escalate: [
      'get command execution, not just a callback — a DNS ping is a low',
      'identify the exact gadget and version so the fix is actionable',
      'if the endpoint is unauthenticated, that is the difference between high and critical',
    ],
    triage: [
      'a serialized cookie that is signed and verified is not vulnerable',
      'a callback from a library that merely resolved a class is not RCE',
      'the class invites overclaiming; state exactly which step executed',
    ],
  },

  oauth: {
    label: 'OAuth / SSO flaw',
    cwe: ['CWE-601', 'CWE-346'],
    cvss: 'AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N',
    proof: [
      'The authorize request with the manipulated `redirect_uri`, `state`, or `response_type`.',
      'The code/token landing at the attacker-controlled destination, with the redirect shown.',
      'The token exchanged and used, or the victim session established, whichever the flaw yields.',
      'The negative control: the same flow with the legitimate redirect_uri, showing the normal path.',
    ],
    screenshot: [
      'The 302 with `Location:` containing your domain and the code.',
      'The code exchanged at the token endpoint, response visible.',
      'The resulting session or the API call made with it.',
    ],
    notProven: [
      'that the client secret is exposed',
      'that the token works for other scopes',
      'that the victim needs no interaction, unless shown',
    ],
    escalate: [
      'go from code leak to a session (exchange it) — a leaked code with a 10s TTL and no exchange is a low',
      'find the `state` missing, then chain with CSRF for silent linking',
      'test the mobile app\'s custom scheme handler, which is where most of the top OAuth bounties live',
    ],
    triage: [
      'a `redirect_uri` that only allows subpaths of a registered domain is often correctly validated — check the exact comparison',
      'a code that requires the client secret to exchange is not stealable without the secret',
      'open redirect on the OAuth domain is a separate, lower finding',
    ],
  },

  graphql: {
    label: 'GraphQL authorization / introspection',
    cwe: ['CWE-285', 'CWE-200'],
    cvss: 'AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
    proof: [
      'The query, raw, showing the operation and the fields.',
      'The response returning another user\'s/tenant\'s data, or a field the role should not see.',
      'The introspection result (or the schema fragment) showing the field exists and is not meant for the role.',
      'The negative control: the same query as the correct role, returning what it should.',
    ],
    screenshot: [
      'GraphiQL/Altair with the query and the response, both visible.',
      'The schema panel showing the field, or the introspection JSON.',
      'The two-session comparison for the cross-user read.',
    ],
    notProven: [
      'the full permission matrix',
      'whether batching amplifies the read (test it if you claim volume)',
      'that mutations are equally exposed unless tested',
    ],
    escalate: [
      'move from query to mutation — a write through GraphQL is far more severe',
      'batch the query to prove volume in one request',
      'find a field resolver without authz on a nested type (the classic BOLA-in-GraphQL)',
    ],
    triage: [
      'introspection enabled alone is informational in most programs',
      'a field that returns null for other users is correctly authorized',
      'an unauthenticated schema is not the same as unauthenticated data',
    ],
  },

  cmdi: {
    label: 'OS command injection',
    cwe: ['CWE-78'],
    cvss: 'AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
    proof: [
      'The injected request, raw.',
      'The command output in the response, or a time delay with a control (blind).',
      'The identity of the process (`id`, `whoami`) — this is the single most useful line in the report.',
      'The negative control: an escaped metacharacter producing no execution.',
    ],
    screenshot: [
      'The response containing the command output.',
      'The request with the payload visible.',
      'For blind: the collaborator log with the timestamp and the sleep delta.',
    ],
    notProven: [
      'the container/host boundary (which one the process is in)',
      'lateral reach from that process',
      'whether the command runs as root unless `id` says so',
    ],
    escalate: [
      'show the process identity and the container, then one read of a secret file',
      'if it runs as root, say so with the `id` output — that is the score',
      'chain to the orchestrator (service account token in the pod) if reachable',
    ],
    triage: [
      'an error message quoting your input is not execution',
      'time-based only, with no control, is disputed',
      'if the parameter is admin-only and documented, severity is lower',
    ],
  },

  lfi: {
    label: 'Path traversal / local file inclusion',
    cwe: ['CWE-22', 'CWE-98'],
    cvss: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    proof: [
      'The traversal payload with the exact depth and encoding.',
      'The file content returned — a system file (`/etc/passwd`, `win.ini`) is the least disputable.',
      'For LFI-to-RCE: the log-poisoning or wrapper step that turned it into execution.',
      'The negative control: the same path without traversal, returning the expected file.',
    ],
    screenshot: [
      'The response containing the file, with the request visible.',
      'The encoding used, in the raw request.',
      'For RCE: the command output.',
    ],
    notProven: [
      'how far up the tree you can go',
      'read of application secrets unless you read one',
      'write access',
    ],
    escalate: [
      'read a config or secret file rather than /etc/passwd — the score follows the data class',
      'reach RCE through log poisoning or a wrapper, and show the execution',
      'if the endpoint is unauthenticated, PR:N and the score follows',
    ],
    triage: [
      '/etc/passwd is a low on its own in most modern programs — read something that matters',
      'a 200 with a normal page and no file content is not LFI',
      'encoded traversal blocked but double-encoded allowed is worth showing explicitly',
    ],
  },

  csrf: {
    label: 'Cross-site request forgery',
    cwe: ['CWE-352'],
    cvss: 'AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N',
    proof: [
      'The state-changing request, with the anti-CSRF token absent or unvalidated.',
      'A working HTML PoC that performs the action from a different origin.',
      'The state change read back (email changed, password set, admin added).',
      'The negative control: the same action with a wrong token, rejected — showing the token is checked elsewhere.',
    ],
    screenshot: [
      'The HTML PoC file, and the browser performing the action.',
      'The resulting state change in the victim account.',
      'The request headers showing no Origin/Referer enforcement and no token.',
    ],
    notProven: [
      'that the action is sensitive enough to matter',
      'that SameSite does not block it (test in a browser, not curl)',
      'chain to ATO unless you completed it',
    ],
    escalate: [
      'target an email/password change and complete the ATO',
      'find the token is validated only on some methods (GET works, POST does not)',
      'combine with a self-XSS into a one-click attack',
    ],
    triage: [
      'logout CSRF is informational',
      'if SameSite=Lax/Strict blocks the cross-site POST, it is not exploitable in a browser',
      'a token that is present but not checked is the finding; a token that is checked is not',
    ],
  },
};

/** Aliases so the renderer can find a playbook from whatever the scanner called it. */
const ALIAS = {
  sqli: 'sqli', sql_injection: 'sqli', sqlinjection: 'sqli',
  xss: 'xss', stored_xss: 'xss', reflected_xss: 'xss', dom_xss: 'xss',
  ssrf: 'ssrf', blind_ssrf: 'ssrf',
  idor: 'idor', bola: 'idor', object_access: 'idor',
  ato: 'account_takeover', account_takeover: 'account_takeover',
  auth_bypass: 'auth_bypass', authentication_bypass: 'auth_bypass', default_login: 'auth_bypass',
  authz: 'authz', privilege_escalation: 'authz', broken_access_control: 'authz', bac: 'authz',
  logic: 'logic', business_logic: 'logic',
  info_disclosure: 'info_disclosure', information_disclosure: 'info_disclosure',
  version_disclosure: 'info_disclosure', stack_trace: 'info_disclosure',
  cloud: 'ssrf_cloud', metadata: 'ssrf_cloud', ssrf_cloud: 'ssrf_cloud',
  takeover: 'takeovers', takeovers: 'takeovers', subdomain_takeover: 'takeovers',
  race: 'race', race_condition: 'race',
  upload: 'file_upload', file_upload: 'file_upload',
  deser: 'deser', deserialization: 'deser',
  oauth: 'oauth', sso: 'oauth', jwt: 'oauth',
  graphql: 'graphql',
  cmdi: 'cmdi', command_injection: 'cmdi', os_command_injection: 'cmdi',
  lfi: 'lfi', path_traversal: 'lfi', traversal: 'lfi',
  csrf: 'csrf',
};

function forClass(name) {
  if (!name) return null;
  const key = String(name).toLowerCase().replace(/^family[:-]/, '').replace(/[\s-]+/g, '_');
  const id = ALIAS[key] || null;
  if (!id) return null;
  return { id, ...PLAYBOOK[id] };
}

/** The default vector for a class, or null when the class has no playbook. */
function defaultVector(name) {
  const entry = forClass(name);
  return entry ? `CVSS:3.1/${entry.cvss}` : null;
}

function cweFor(name) {
  const entry = forClass(name);
  return entry ? entry.cwe.slice() : [];
}

module.exports = { PLAYBOOK, ALIAS, forClass, defaultVector, cweFor };