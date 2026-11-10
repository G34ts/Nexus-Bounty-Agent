# Script library

The script library is the part of NEXUS-BOUNTY that *acts* on a target instead
of only scanning it. A template is a small, reviewed Node module with a
declared severity, parameters, and a `run(ctx)` function. The engine gives it a
scope-gated HTTP client, a request budget, a timeout, and a structured finding
sink; the UI and the API give the operator a place to run it and a history to
read afterwards.

It is deliberately not a general-purpose exploit framework. Each template
proves one class, records the evidence, and stops. Confirmation, chaining and
business-logic work still belong to a human with Burp.

---

## Why a separate layer

Nuclei is a template matcher: it sends a request and compares the response to a
signature. That is excellent for known CVEs, exposed panels, default logins and
misconfigurations. It does not answer "what happens if I put a quote in `id`" or
"does this endpoint reflect an arbitrary Origin with credentials". Those need a
payload, a baseline and a family-specific comparison.

The script library is that layer:

| Layer | Question it answers | Output |
|---|---|---|
| nuclei | does a known template match? | a finding with a template id |
| active probe (`lib/inject.js`) | does a payload in a discovered parameter change the response? | a triage finding |
| script library (`lib/scripts/`) | can I prove this class on this endpoint, with a reproducible request? | a finding plus the request/evidence |

---

## Layout

```
lib/scripts/
  registry.js          loads, validates and indexes templates
  engine.js            scope-aware HTTP client, budget, timeout, findings
  guard.js             config/scope.json enforcement for the CLI
  util.js              shared parsers (forms, scripts, JWT, DB errors)
  templates/
    *.js               one template per file
scripts/run-script.js  CLI runner
tests/scripts-test.js  every template against the lab + persistence tests
```

The server imports the registry and engine directly and exposes them over HTTP
and WebSocket; there is no second execution path to keep in sync.

---

## Template contract

```js
'use strict';

module.exports = {
  id: 'xss-reflect',                 // lowercase kebab-case, unique
  name: 'Reflected XSS',
  category: 'Injection',
  severity: 'High',                  // Critical | High | Med | Low
  description: 'What it proves and what it does not.',
  tags: ['xss', 'reflection'],
  intrusive: false,                  // true = state-changing; API needs confirm:true
  params: [
    {
      name: 'path',                  // JS-safe name, becomes ctx.params.path
      label: 'Endpoint path',
      type: 'string',                // string | number | boolean | select | textarea
      default: '/xss',
      required: false,
      placeholder: '/search',
      help: 'Where to send the payload.',
    },
  ],
  async run(ctx) {
    const res = await ctx.http(ctx.params.path, { method: 'GET' });
    if (!res.ok) return ctx.log(`request failed: ${res.error}`);
    if (!res.body.includes('<script>alert(1)</script>')) return;
    ctx.finding({
      severity: 'High',
      title: 'Reflected XSS in q',
      endpoint: res.url,
      param: 'q',
      payload: '<script>alert(1)</script>',
      confidence: 'confirmed',
      evidence: { status: res.status, sample: res.body.slice(0, 300) },
    });
  },
};
```

### `ctx` surface

| Member | Purpose |
|---|---|
| `ctx.target` | normalised target URL string |
| `ctx.base` | `URL` object for the target |
| `ctx.params` | merged parameters (defaults applied, numbers/booleans coerced) |
| `ctx.http(pathOrUrl, opts)` | bounded request; see below |
| `ctx.url(path, query)` | build a URL relative to the target |
| `ctx.log(line)` | append to the run log (streamed to the UI) |
| `ctx.finding({...})` | record a structured finding |
| `ctx.sleep(ms)` | await a delay (capped at 30 s) |
| `ctx.marker(prefix)` | unique marker for reflection tests |
| `ctx.burst(requests, opts)` | last-byte-sync concurrent send; same result shape as `ctx.http`. See [family-scripts.md](family-scripts.md#concurrency-the-race-family) |
| `ctx.roles` | names of the configured identities (`[]` when none) |
| `ctx.roleHeaders(name)` | headers for one role, for a hand-built request |
| `ctx.budget` | `{ used, max }` |

### `ctx.http` options

| Option | Default | Notes |
|---|---|---|
| `method` | `GET` | any HTTP verb |
| `headers` | `{}` | `Origin`, `Host`, `Cookie` are allowed (raw http client) |
| `body` | — | string, Buffer, or object (JSON + Content-Type) |
| `timeoutMs` | 12000 | clamped 500–60000 |
| `redirect` | `manual` | the response's `location` is exposed, never followed |
| `insecure` | false | accept self-signed TLS |
| `allowCrossHost` | false | refuse cross-host by default |
| `as` | — | identity from `--roles-file`: a role name, or `anon` to strip credentials. `ctx.burst` accepts it per request too |

A network error or timeout returns `{ ok:false, error, timeMs }`; it does not
throw. A budget exhaustion throws `BUDGET`, and the engine keeps the findings
collected so far.

---

## Roles (two identities)

One run used to carry one identity (`--cookie`). The classes that pay on an API
need two: `idor-cross-account` must read an object as its owner and then as an
unrelated account before it can claim broken authorization.

```bash
node scripts/run-script.js idor-cross-account \
  --target https://target.example/api/reports/1 \
  --roles-file roles.json \
  --param path=/api/reports/ --param victimId=1 --param attackerId=2
```

`roles.json` is a JSON array, a name → entry map, or a map of bare credential
strings. Each entry accepts `cookie`, `authorization`, `token` (shorthand for
`Authorization: Bearer …`) and `headers`. At most eight identities, names are
`[a-z0-9_-]{1,32}`.

```json
[
  { "name": "victim",   "cookie": "sid=…", "authorization": "Bearer alice" },
  { "name": "attacker", "token": "bob" }
]
```

Engine semantics (`lib/scripts/roles.js`):

- `as` replaces `Cookie` and `Authorization` instead of merging, so a role is
  always exactly the identity the file describes.
- `as: 'anon'` removes both headers.
- Unknown names throw and list what is available — no silent fallback.
- `Host`, `Content-Length`, `Transfer-Encoding` and `Connection` are rejected:
  a role carries identity, not framing.
- `ctx.roles` lists the names; `ctx.roleHeaders(name)` returns one role's
  headers for a hand-built `ctx.raw()` request.
- Nothing serialises a credential: `tests/roles-test.js` scans the whole run
  result for the sentinel values and fails if one appears.

Budget is shared across identities, so a two-account template costs what its
requests cost, not double.

## Execution lifecycle

1. **Registry validation.** On first use the registry loads every file in
   `templates/`, validates the shape, rejects duplicate ids, and sorts by
   category/name. A malformed template fails at boot, not mid-engagement.
2. **Scope gate.** The API reuses the server's `vetTarget()`; the CLI uses
   `lib/scripts/guard.js` reading `config/scope.json`. Out-of-scope, private
   addresses not in `privateAllowlist`, and non-http(s) schemes are rejected
   before a socket opens.
3. **Run row.** `script_runs` gets a row (`srun_…`, status `running`, params).
4. **Execution.** The engine applies defaults, enforces the budget, exposes the
   event stream, and races the template against the run timeout.
5. **Persistence.** Every finding goes through `store.addFinding()` with
   `template_id: script:<id>`, so it lands in the same lifecycle/diff/report
   path as a nuclei hit.
6. **History.** The run is finalised with status, request count, finding count
   and the result JSON. A crash leaves `running`; boot reap marks it `failed`.

---

## HTTP API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/scripts` | templates, categories, active runs |
| GET | `/api/scripts/:id` | one template's metadata (no `run`) |
| POST | `/api/scripts/run` | start a run |
| GET | `/api/scripts/runs?limit=` | recent runs |
| GET | `/api/scripts/runs/:id` | one run, including result |

### Start a run

```bash
curl -sS -X POST http://127.0.0.1:3117/api/scripts/run \
  -H 'Content-Type: application/json' \
  -d '{
    "id": "cors-misconfig",
    "target": "https://target.example/api/me",
    "params": { "path": "/api/me" },
    "maxRequests": 20,
    "persist": true
  }'
```

Response `202`:

```json
{ "ok": true, "runId": "srun_mw8wdmge_24afac", "status": "running" }
```

Add `"wait": true` to block until the run finishes and receive the full run
object. The UI uses the WebSocket events (`script-log`, `script-finding`,
`script-done`) and the history endpoint instead.

Intrusive templates (`cache-poisoning`, `cmd-injection`, `sqli-time`,
`race-condition`, `default-creds`) require `"confirm": true`; without it the API
returns `400 CONFIRM_REQUIRED`.

### Events

The WebSocket is the same `/ws/terminal` channel. Frames:

```json
{ "type": "script-log", "runId": "srun_…", "scriptId": "xss-reflect", "data": { "line": "..." } }
{ "type": "script-finding", "runId": "srun_…", "scriptId": "xss-reflect", "data": { "severity": "High", "title": "..." } }
{ "type": "script-done", "runId": "srun_…", "data": { "status": "completed", "findings": 1, "requests": 3 } }
```

---

## CLI

```bash
npm run script -- --list

npm run script -- xss-reflect \
  --target https://target.example/search

npm run script -- sqli-error \
  --target https://target.example/product \
  --param id=1 --param path=/product

npm run script -- race-condition \
  --target https://target.example/redeem \
  --confirm --json
```

Exit codes: `0` run completed (findings may be zero), `1` run failed, `2` bad
arguments/unknown template, `3` scope rejected.

Options: `--param k=v`, `--header name:value`, `--cookie`, `--max`,
`--timeout` (seconds, per request), `--run-timeout` (seconds), `--insecure`,
`--confirm`, `--json`.

The CLI reads `config/scope.json`. A private lab must be in `privateAllowlist`;
the default file already allows `192.168.3.0/24`, which covers the DVWA lab at
`192.168.3.2`.

---

## UI

The sidebar item **Scripts** opens:

- **Library** — search, category chips, and one card per template with severity
  and an `intrusive` marker.
- **Run panel** — target URL, template parameters rendered from metadata, a
  request budget, an optional delay, and an optional Cookie header. Intrusive
  templates show a confirmation checkbox; the Run button is disabled until it is
  checked.
- **Output** — streamed logs and findings as the template runs, plus the final
  status/request/finding counts.
- **Recent runs** — one row per run; click a row to load its logs into the
  output. Findings are already in the main findings table because they persist
  through the normal lifecycle path.

---

## DVWA walkthrough

DVWA is a lab, not a bug bounty target. It is useful because every template can
be tested against a real login page and a real WAF.

1. Add the lab to `config/scope.json` if it is not already covered:
   `"privateAllowlist": ["192.168.3.0/24"]`.
2. Confirm DVWA is reachable: `curl -I http://192.168.3.2/login.php`.
3. Set the security level to **Low** in the DVWA UI. The scanner's stored
   session cookie may still be `security=impossible`; set it in the browser for
   the template runs, or pass a Cookie header from a Low session.
4. In the Scripts page, select a template and set the target to
   `http://192.168.3.2/`. For path-based templates set the `path` parameter,
   e.g. `xss-reflect` → `/vulnerabilities/xss_r/?q=test`, `sqli-error` →
   `/vulnerabilities/sqli/?id=1`.
5. Run. The output shows the status, the payload and the evidence. A WAF block
   page is a 302/403 and produces no finding; that is the correct result.

Useful DVWA paths for each class:

| Template | Path |
|---|---|
| `xss-reflect` | `/vulnerabilities/xss_r/?name=test` |
| `sqli-error` / `sqli-boolean` | `/vulnerabilities/sqli/?id=1` |
| `cmd-injection` | `/vulnerabilities/exec/?ip=127.0.0.1` |
| `lfi-traversal` | `/vulnerabilities/fi/?page=include.php` |
| `open-redirect` | any `?next=` handler |
| `cors-misconfig` | `/` (DVWA does not set ACAO; this is a negative test) |

If a DVWA scan through the pipeline returns nothing even at Low, check two
things before blaming the template: the stored session's `security` cookie and
the WAF profile. The active-probe stage logs `blocked by a WAF page` when the
F5 policy is the blocker.

---

## Adding a template

1. Create `lib/scripts/templates/<id>.js` with the contract above.
2. Add the id to `tests/scripts-test.js` with a lab path and parameters.
3. Add a fixture route to `tests/lab-server.js` if the lab cannot prove it yet.
4. Run `node tests/scripts-test.js`; the template must produce at least one
   finding on the lab. A template that only works on a real target is not ready.
5. Document the class in `docs/scripts-research.md` (source writeups and
   severity rationale).
6. Run `npm test`; the smoke suite checks the registry/API surface.

Rules of thumb:

- Prefer a unique marker over a destructive command.
- Return after the first proof; do not spray a family.
- Record the request, the response fragment and the payload in `evidence`.
- Mark state-changing templates `intrusive: true` and keep the action
  reversible / unique.
- Never put a secret in the evidence unredacted.

---

## Test coverage

`tests/scripts-test.js` runs all 45 templates against `tests/lab-server.js`
(45/45), asserts four **clean-negative controls** (a hardened sibling for each
of the new templates must produce zero findings), checks the scope guard
(out-of-scope, loopback, allowlisted lab) and exercises the `script_runs`
persistence path. `tests/smoke-test.js` adds five API assertions: library
exposure, detail metadata, scope rejection, `CONFIRM_REQUIRED`, and history
readability.

`npm test` runs 33 suites / 641 assertions, including `tests/writeups-test.js`
(28 assertions: case integrity, ladder ordering, escalation monotonicity,
false-positive verdict coverage and the pre-filing gate).

---

## Family probes (one template per payload family)

`lib/scripts/family-templates.js` exposes the 19 active-probe declarations as
normal registry templates: `family-xss`, `family-sqli`, `family-ssrf`,
`family-ssti`, `family-lfi`, `family-open-redirect`, `family-xxe`,
`family-cmdi`, `family-crlf`, `family-nosqli`, `family-jwt`, `family-graphql`,
`family-proto`, `family-cloud-meta`, `family-bypass-403`, `family-cors`,
`family-host-header`, `family-deser`, `family-jndi`.

Each takes `method`, `body`, `contentType`, `perFamily` and `maxRequests`, calls
the same `runProbe({families:[id]})` the batch probe uses, and names its source
writeup in the description. Run one with
`npm run script -- family-xss --target "https://host/search?q=1"`; state-changing
families are intrusive and need `--confirm`.

## Advanced set (second generation)

The 30 templates above are class probes that work on a known-vulnerable app. The
advanced set targets the boundaries that are specific to a real deployment:

| Template | The boundary it attacks |
|---|---|
| `oauth-redirect` | redirect_uri allow-list parser (userinfo/suffix/scheme-relative) |
| `cache-deception` | cache vs origin path classification (`.css` on a private route) |
| `mass-assignment` | request-body → model binding (role/isAdmin) |
| `jwt-kid` | token header → key-file path (traversal to an empty key) |
| `graphql-bola` | resolver ownership check (aliases read several ids) |
| `upload-stored-xss` | upload → response Content-Type (SVG served active) |
| `reset-poisoning` | Host header → absolute reset link |
| `nextjs-middleware-bypass` | middleware vs route handler (CVE-2025-29927) |
| `price-manipulation` | client quantity → server total |
| `request-smuggling` | front-end vs back-end framing (CL.TE / TE.CL) |

### Third generation (writeup-driven, control-tested)

Six templates from the 2025 writeup set. Each has a lab fixture and a **hardened
sibling**: the clean-negative assertion is part of `tests/scripts-test.js`, so a
template that cannot report "not vulnerable" fails the suite.

| Template | The boundary it attacks | Hardened sibling (clean negative) |
|---|---|---|
| `jwt-alg-confusion` | verifier trusts the token's `alg`; HS256 signed with the public key | `/jwt-rs/admin-strict` pins RS256 → 0 findings |
| `oauth-state-missing` | authorize issues a code with no / unissued `state` | a server that demands state → 400, 0 findings |
| `graphql-suggestions` | schema recovered from "Did you mean" with introspection off | defers to `graphql-introspection` when it is on |
| `secret-in-js` | bundle + source map + lazy chunks, classified | a bundle with only a `pk_live_` key → 0 confirmed |
| `email-html-injection` | stored HTML in a transactional email body | reflection in the web app only → nothing reported |
| `csrf-token-absent` | state change + no token + foreign Origin accepted | `/api/csrf/profile-guarded` → 0 findings |

Run them like any other template. `secret-in-js` and `email-html-injection` are
the two that need a parameter pointed at the right surface:

```bash
npm run script -- secret-in-js --target https://target.example/ --param path=/
npm run script -- email-html-injection --target https://target.example/api/profile \
  --param renderPath=/api/email/preview --param field=displayName --confirm
npm run script -- csrf-token-absent --target https://target.example/api/profile \
  --param field=nickname --param tokenHeader=X-CSRF-Token --confirm
```

`secret-in-js` classifies every candidate rather than reporting it:
`credential` (reported, confirmed), `public-by-design` (pk_live_, Firebase
apiKey — discarded with the reason in the log), `placeholder` (EXAMPLE, test_,
docs context — discarded), and `entropy-only` (reported as `heuristic`, never
confirmed). Design and sources: [`docs/writeups.md`](writeups.md).

`ctx.raw()` is the new primitive behind the last one: it writes a hand-built
request on a raw socket, so duplicate `Content-Length` and `Transfer-Encoding`
headers survive to the wire. `ctx.burst()` remains the race primitive. Design,
severity ladder and sources: `docs/advanced-research.md`.

```bash
npm run advanced -- --list
npm run advanced -- --target https://target.example --confirm
```

## Limits and roadmap

- **No browser execution.** DOM XSS and client-side prototype pollution need a
  headless browser; the templates that could reach them are server-side only.
- **No OAST listener.** Blind SSRF/XXE/JNDI report "reached" when the response
  or timing proves it; a real collaborator is the next step.
- **No form discovery.** The pipeline's endpoint artifact is katana URLs (GET).
  Body templates need an explicit target/body; a form/JSON parser is the next
  increment.
- **No account pair management.** `idor-numeric` takes one token and a guessed
  id; a two-account session vault would make it a true cross-account test.
- **Rate limiting is per run, not global.** Use the delay knob on fragile
  targets; the API's 120 req/min load shedder still applies to the HTTP calls
  that start runs, not to the template's outbound requests.

---

## OPSEC notes

- The engine sends a browser-shaped User-Agent by default; override it per run.
- `ctx.http` refuses cross-host requests unless a template explicitly asks. The
  SSRF templates put the internal URL in the *parameter*, they do not fetch it
  themselves.
- Redirects are never followed automatically; the `Location` header is
  inspected, so a malicious redirect cannot bounce the runner onto an
  out-of-scope host.
- The API binds loopback by default and inherits the project's Host-header
  rebinding guard and optional `X-Nexus-Token`.
- Intrusive templates are gated twice: the metadata flag and the API
  `confirm:true` requirement. The UI maps that to a checkbox.