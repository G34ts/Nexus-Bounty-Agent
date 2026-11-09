# Suites: DVWA audit and adaptive assessment

Two multi-check suites sit on top of the template engine. A template answers
"is this one endpoint vulnerable to this one class". A suite answers "what is
this target, which classes does it signal, and what can I prove right now" —
with one login, one cookie jar, one request budget, and one report.

```
npm run dvwa    -- --target http://192.168.3.2/ --confirm
npm run evolve  -- --target https://target.example/ --max 400
```

Both refuse to start unless `config/scope.json` allows the host. A private lab
must be listed in `privateAllowlist` (the shipped file already allows
`192.168.3.0/24`).

`evolve` accepts `--user`/`--pass` (it finds the login form on `/login`,
`/login.php`, `/signin`, `/auth/login` or the entry page and submits it) or
`--cookie` for a pre-existing session. Without one of those, an app behind a
login exposes only the login form and every class reports "no point selected" —
which is not the same as clean.

---

## 1. `dvwa` — DVWA full-lab audit

Built for a Damn Vulnerable Web Application box, and deliberately DVWA-shaped:
module paths, `user_token` CSRF fields, the `security` cookie, the guestbook
form field names. It logs in, pins the security level, and walks every module.

```
node scripts/run-suite.js dvwa --target http://192.168.3.2/ \
  --user admin --pass password --level low --confirm
```

| flag | meaning |
| --- | --- |
| `--user` / `--pass` | login (default `admin` / `password`, env `DVWA_USER` / `DVWA_PASS`) |
| `--level` | pin `low`/`medium`/`high`/`impossible` (default `low`) |
| `--cookie` | use an existing session instead of logging in |
| `--confirm` | enable intrusive checks: upload→RCE, destructive CSRF proof |
| `--only` / `--skip` | comma-separated check ids |
| `--json` | full report on stdout |
| `--no-report` | skip writing `security-reports/` |

### Checks

| id | severity | what it proves |
| --- | --- | --- |
| `fingerprint` | Info | version, PHP, host OS, disabled functions, security level |
| `edge-filter` | Info | WAF vendor and which payload shapes survive |
| `sqli` | High | error/union with a baseline differential |
| `sqli-blind` | High | boolean oracle (a row must disappear) |
| `xss-reflected` | High | unencoded reflection + context |
| `xss-stored` | High | payload persists across requests |
| `xss-dom` | Med | value lands in a client-side sink |
| `command-injection` | High | `;echo MARKER` echo, then `id`/`whoami`/`uname` |
| `file-inclusion` | High | `/etc/passwd`, `win.ini`, `php://filter` source |
| `file-upload-rce` | Critical | uploads PHP and executes it |
| `csrf` | Med | password changed by a cross-site GET; `--confirm` verifies by logging in with the new password and restores the old one |
| `brute-force` | Med | credential guessing with no lockout |
| `weak-session-ids` | Med | `dvwaSession` increments or is a timestamp |
| `open-redirect` | Med | 302 to an off-site Location |
| `csp` | Low | allowlisted user-content host in `script-src` |
| `auth-bypass` | High | user records readable by ID |
| `api-exposure` | Med | API returns user objects |
| `exposed-files` | High/Low | `.git`, `.env`, `phpinfo`, `server-status`, backups |
| `security-headers` | Low | six headers |
| `cookie-flags` | Low | HttpOnly / Secure / SameSite |
| `default-creds` | High | `admin:password` authenticates |

### Live result on 192.168.3.2

That host sits behind an NGFW that returns a block page with an incident ID.
The suite reports it instead of scoring a false negative:

```
edge     Generic/Chinese NGFW (incident-id) · 61 blocked / 53 passed
HIT  file-upload-rce   Critical  file accepted and executed server-side
HIT  csrf              Med       password changed, verified by login, restored
HIT  auth-bypass       High      3 user records readable by ID
WAF  sqli / sqli-blind / xss-* / file-inclusion   (blocked at the edge)
??   command-injection  High     no output; shell_exec enabled, ping likely absent
```

Six record classes are blocked at the edge from this network position. That is
a coverage gap to re-test from an allowed source, not a clean target.

---

## 2. `evolve` — adaptive, target-agnostic

Knows nothing about the target. Four passes:

1. **See** — fingerprint, headers, cookies, CORS, exposed files.
2. **Map** — crawl the entry page, follow links/forms, read robots, parse a JSON
   route map if the app hands one out, then discover parameter names by
   differential (a name that changes the body is live). REST templates like
   `/api/reports/:id` are instantiated.
3. **Probe** — one combined canary per point (`marker{{7331*7}}<b>marker</b>`),
   then a quote probe. Records, per point: reflection, raw HTML, template
   evaluation, SQL error. Checks are *selected* from those signals.
4. **Prove** — walk that class's ladder, adapt to the edge, require a
   differential/echo proof. Anything unproven is labelled `blocked`,
   `inconclusive` or `not-vulnerable` with the reason attached.

### Checks

`fingerprint`, `headers`, `cookies`, `cors`, `exposed-files`, `discover`,
`edge-filter`, `probe`, `xss`, `sqli`, `ssti`, `lfi`, `open-redirect`, `ssrf`,
`crlf`, `host-header`, `methods`, `idor`, `api`, `login`, `upload`.

### Status vocabulary

| status | meaning |
| --- | --- |
| `proven` | demonstrated, with endpoint, payload and evidence |
| `blocked` | the edge answered, the payload never reached the app — **not clean** |
| `not-vulnerable` | every payload reached the app and the primitive did not land |
| `skipped` | no candidate / intrusive without `--confirm` |
| `inconclusive` | answered, but the signal cannot separate the cases |
| `error` | transport failure; the check did not complete |

The `blocked` vs `not-vulnerable` split is the point of the whole design. A
scanner that reports "0 findings" after a WAF ate every quote is lying to you.

### Live result on the fixture lab

```
proven  discover   27 live paths, 7 params discovered
proven  xss        /xss?q=<script>…
proven  sqli       /sqli?id=1'-- -
proven  ssti       /ssti?name={{51317}} → 51317
proven  lfi        /lfi?file=../../../../etc/passwd
proven  redirect   /crlf?next=//example.org/nexus
proven  ssrf       /ssrf?url=http://127.0.0.1:8141/ → metadata fields
chains  Internal access, Session theft
```

### Execution model

- One `Session` owns the cookie jar, the request budget, manual redirects and a
  real multipart encoder (`node:http` rather than `fetch`, which strips `Host`,
  `Cookie` and `Origin`).
- Every check ends in exactly one status. A check that throws becomes `error`
  with the message; it never silently disappears.
- `--confirm` is required for `upload` and for the destructive CSRF round-trip.
- Reports land in `security-reports/<suite>-<host>-<stamp>.{json,md}`.

### WAF adaptation

`lib/scripts/waf.js` recognises twelve edge products (Cloudflare, Akamai,
Sucuri, Imperva, F5, Barracuda, FortiWeb, AWS, ModSecurity, SafeDog, Wallarm
and the generic "incident ID" page). Each vulnerability class has an ordered
ladder of encodings; when a rung gets through, the session stores it and the
next check on that target starts there.

Example from the live DVWA box: a plain quote is blocked, `1'#` passes but is a
no-op, `1'/*!50000UNION*/SELECT` is blocked — so SQL injection is reported
`blocked`, not "vulnerable" and not "clean". The CSP check found the opposite: a
plain `pastebin.com` URL is blocked, `pastebin.com.` (trailing-dot FQDN) passes
and is allowlisted by the policy, so that one is a real bypass.

---

## Limits, stated up front

- No headless browser: DOM XSS is reported from the sink, not from execution.
- No OAST collaborator: blind SSRF/XXE without a visible response are out of
  scope for these suites; use the template library with an external collector.
- IDOR is a numeric sweep with one identity, reported as `likely`.
- `evolve` selects classes by signal and parameter name; a parameter that is
  live but silent (no reflection, no error, no delta) is missed by design.
- Upload proof guesses the served path; a mismatch is reported as "accepted,
  execution not confirmed", never as RCE.

## Tests

```
npm run suites:test     # 45 assertions: primitives + evolve end-to-end on the lab
npm test                # full suite
```