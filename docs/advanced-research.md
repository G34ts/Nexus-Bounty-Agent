# Advanced research → the second-generation template set

`docs/scripts-research.md` covers the first pass: 173 disclosed HackerOne
reports across 21 vulnerability types, the SSRF/deserialization indexes, and the
30 templates that came out of it. This page is the second pass. It exists
because the first set could prove a class on a DVWA box but not the bugs that
actually pay on a modern target: parser confusion, trust boundaries between
hops, object-level authorization in APIs, and protocol-level framing.

The rule is unchanged: **one template = one class, one proof, one stop.** A
template is not a mini exploitation framework. It sends the smallest request
that demonstrates the primitive and attaches the evidence a triager needs.

## Sources read in this pass

| Source | What it contributed |
|---|---|
| [PortSwigger — HTTP Desync Attacks](https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn) | CL.TE / TE.CL framing disagreement, timing as the low-noise detector, ~$70k in reported bounties |
| [PortSwigger — Web cache deception](https://portswigger.net/web-security/web-cache-deception) | The cache/origin path-parsing gap; why it is not cache poisoning |
| [PortSwigger — OAuth 2.0 authentication vulnerabilities](https://portswigger.net/web-security/oauth) | `redirect_uri` validation flaws (prefix, userinfo, scheme-relative) as an account-takeover chain |
| [PortSwigger — JWT attacks](https://portswigger.net/web-security/jwt) | `kid` injection, algorithm confusion, why a header is attacker-controlled input |
| [PortSwigger — GraphQL API vulnerabilities](https://portswigger.net/web-security/graphql) | Aliases and batching turn one request into many object reads |
| [PortSwigger — File uploads](https://portswigger.net/web-security/file-upload) | Extension/MIME tricks; the proof is active content served back |
| [Vercel — postmortem on the Next.js middleware bypass](https://vercel.com/blog/postmortem-on-next-js-middleware-bypass) | CVE-2025-29927: `x-middleware-subrequest` skips the authorization middleware |
| [HackerOne #1439593 — GitLab arbitrary file read](https://hackerone.com/reports/1439593) | Critical 9.6; a parser/symlink bug in an import pipeline, not a `../` in a URL |
| [HackerOne #767770 — GitLab private objects](https://hackerone.com/reports/767770) | Mass assignment through a nested `attributes` field defeats a naive `_ids` block |
| [HackerOne #300305 — Shopify race](https://hackerone.com/reports/300305) | TOCTOU across an email-validation transaction |
| [HackerOne #488147 — PayPal cache poisoning](https://hackerone.com/reports/488147) | Unkeyed request material becomes stored XSS for every visitor |
| [HackerOne #2262382 — SSRF via Analytics](https://hackerone.com/reports/2262382) | URL-fetch feature → internal AWS metadata → temporary credentials |
| [HackerOne #1481207 — GitLab stored XSS](https://hackerone.com/reports/1481207) | Stored XSS with a CSP bypass is a different price bracket from reflected |
| [HackerOne #1200647 — Grafana CRLF](https://hackerone.com/reports/1200647) | Header injection reaching an SMTP parameter became RCE |
| [HackerOne #1529790 — Kafka Connect JNDI](https://hackerone.com/reports/1529790) | Format/parser recognition before gadget work |

## Severity ladder, and what each rung actually needs

The point of the ladder is not the label. It is that a low and a critical often
share a request shape and differ only in what the response lets you prove.

### Low — hardening and information exposure

Missing headers, directory listing, source maps, GraphQL introspection enabled.
Cheap to find, usually duplicate-heavy, but they map the surface: a source map
names internal routes, a directory listing names an upload path, introspection
names the mutations that the BOLA test will use.

Automated as: `security-headers`, `directory-listing`, `source-map-exposure`,
`graphql-introspection`.

### Medium — a real flaw whose impact depends on a chain

Open redirect, host-header injection, CRLF, 403 bypass, introspection. On their
own these are P4/P5. The report only becomes interesting when it is placed in a
chain:

```
open redirect → OAuth redirect_uri allow-list → code delivered to attacker
host header  → password-reset link       → token delivered to attacker
CRLF         → response header           → cache poisoning / cookie split
403 bypass   → hidden admin route        → IDOR or upload
```

Automated as: `open-redirect`, `host-header-injection`, `crlf-injection`,
`403-bypass`, `oauth-redirect` (the chain, priced High).

### High — confirmed data access or a strong primitive

IDOR/BOLA, SSRF that reaches metadata, LFI that reads a file, XXE that resolves
an entity, cache poisoning that stores a response, mass assignment that persists
a role, upload that serves active content, negative-quantity logic, reset
poisoning, cache deception, race conditions on a one-use action.

The proof standard here is a **read-back or a differential**, not a banner:

- IDOR: fetch your object, then the neighbour with the same token.
- Mass assignment: write the field, then read the profile again.
- Cache deception: seed with a cookie, fetch without one.
- Race: count successes, with a control request that must succeed exactly once.
- Price: add a negative quantity, read the total.

Automated as: `idor-numeric`, `ssrf-internal`, `lfi-traversal`, `xxe`,
`cache-poisoning`, `cache-deception`, `mass-assignment`, `graphql-bola`,
`upload-stored-xss`, `reset-poisoning`, `price-manipulation`, `race-condition`.

### Critical — auth bypass or code execution

JWT `alg:none`, JWT `kid` traversal to a chosen key, command injection, SSTI
with an evaluated product, error-based SQLi on an endpoint that returns the
driver error, JNDI lookup, deserialization that reaches a parser, and the
Next.js middleware bypass. A desync window is reported Critical as a class but
with `confidence: likely` until a follow-up request proves the smuggled prefix.

Automated as: `jwt-none`, `jwt-kid`, `cmd-injection`, `ssti`, `sqli-error`,
`deserialization-detect`, `jndi` (family), `nextjs-middleware-bypass`,
`request-smuggling`.

## What the templates needed from the engine

The first-generation engine had `ctx.http()` only. That is enough for a reflected
XSS probe and not enough for any of the classes above. The additions, and the
reason each one exists:

| Need | Primitive | Why `fetch`/`http.request` was not enough |
|---|---|---|
| Duplicate/conflicting framing headers | `ctx.raw(path, opts)` on `node:net`/`node:tls` | `node:http` normalises `Content-Length`/`Transfer-Encoding` and rejects the pair; the bytes never reach the wire |
| Post-connect simultaneous send | `ctx.burst(requests)` | `Promise.all(http())` staggers on connect (71 ms measured on loopback) |
| A token signed with an attacker-chosen key | `util.signHs256(payload, key, header)` | `jwt-none` only covers the unsigned case; `kid`/`jku` need a real HMAC |
| Multipart upload with a chosen filename/MIME | raw body + `Content-Type: multipart/form-data` | a form encoder rewrites the filename |
| Many object reads in one request | GraphQL aliases | one request per id is slower and noisier |
| A credential-free verification fetch | second `ctx.http()` without the cookie | same-session re-fetch proves nothing about the cache |

`ctx.raw()` returns `{ ok, status, headers, body, timeMs, timedOut, raw }`. A
timeout is a result, not an exception: in desync work the hang is the evidence.
It keeps the same host gate and budget as `ctx.http()`.

## The advanced set

| Template | Class | Proof | Severity |
|---|---|---|---|
| `oauth-redirect` | OAuth redirect_uri | 3xx to attacker host carrying `code`/`token` | High |
| `cache-deception` | Web cache deception | private marker without a cookie + cache HIT | High |
| `mass-assignment` | Mass assignment | field persisted, read back | High |
| `jwt-kid` | JWT kid traversal | admin endpoint accepts empty-key HMAC | Critical |
| `graphql-bola` | GraphQL BOLA | aliases return other users' objects | High |
| `upload-stored-xss` | Upload stored XSS | fetched upload is `image/svg+xml` with the marker | High |
| `reset-poisoning` | Host-header reset poisoning | reset link on the attacker host | High |
| `nextjs-middleware-bypass` | CVE-2025-29927 | 403 → 200 with the loop header | Critical |
| `price-manipulation` | Business logic | negative quantity accepted, total below zero | High |
| `request-smuggling` | CL.TE / TE.CL | probe hangs far past a fast baseline | Critical (likely) |

Run them:

```bash
npm run advanced -- --list
npm run advanced -- --target https://target.example --confirm
npm run advanced -- --target https://target.example --only jwt-kid,oauth-redirect
```

The runner checks scope once through `lib/scripts/guard.js`, skips intrusive
templates unless `--confirm`, and writes `security-reports/advanced-<host>-*.json`.

## Why these are not DVWA scripts

A DVWA module gives you the vulnerable parameter: `/vuln/xss_r?name=`. These
templates have to find or assume a trust boundary:

- **A hop, not an endpoint.** Smuggling is a property of the front-end/back-end
  pair; the same request is harmless when sent directly to the origin.
- **A cache, not the app.** Cache deception is a disagreement between two
  components about whether `/account/foo.css` is static.
- **A claim, not a parameter.** JWT `kid` and mass assignment attack the
  serializer, not the query string.
- **A relationship, not an id.** GraphQL BOLA asks whether the resolver checks
  ownership; a numeric IDOR asks whether the route does.
- **A sequence, not a request.** The race template's value is the control
  request plus the burst shape; a loop of `curl` measures the wrong thing.

## False-positive guards

Every template carries at least one control so a stub or a blocking proxy cannot
look like a finding:

- `oauth-redirect` requires both an off-origin `Location` and grant material.
- `cache-deception` requires the private marker *and* a stored copy (HIT or
  identical body), and starts from a session that can actually read the page.
- `mass-assignment` requires a persisted read-back, not an echoed write.
- `jwt-kid` rejects a 401/403 or an error body even with a 200-shaped proxy page.
- `graphql-bola` ignores the caller's own object and requires a different id.
- `upload-stored-xss` requires an active response type, not just the marker.
- `nextjs-middleware-bypass` requires the control to be non-200 and the bodies
  to differ; a public route is not reported.
- `price-manipulation` requires the attack total to be both below baseline and
  non-positive.
- `request-smuggling` requires a fast baseline; a slow endpoint is skipped rather
  than reported.

## Limits

- **Timing is not proof of exploitability.** `request-smuggling` reports the
  desync window as `likely`. Confirming it needs a follow-up request that returns
  the smuggled prefix, which is target-specific and can poison other users; that
  step is deliberately manual.
- **No OAST listener.** Blind SSRF/XXE/JNDI still report "reached" only when the
  response or timing proves it.
- **No browser execution.** DOM XSS, client-side prototype pollution and
  postMessage bugs need a headless browser; the upload template proves the file is
  served as active content, not that a browser executed it.
- **Upload execution is not tested.** The proof is stored XSS via SVG/HTML. A PHP
  webshell needs a server that executes it; the template does not pretend
  otherwise.
- **JWT work needs a token endpoint.** `jwt-kid` fetches a legitimate token first;
  a target with no token-issuing route needs the token supplied manually.
- **GraphQL BOLA assumes an id-taking query.** It does not introspect to discover
  the schema; run `graphql-introspection` first and adjust `fields`/query shape.

## Test coverage

- `tests/scripts-test.js` runs every template, including the nine new lab-backed
  ones, against `tests/lab-server.js` and fails if any stops proving its class.
- `tests/smuggling-test.js` proves the raw primitive puts conflicting headers on
  the wire, that a desync fixture is reported, and that a fast 400 is not.
- `tests/scan-probe-test.js` proves the scan stage persists `family:<id>`
  findings and survives a blocked family.
- `tests/burst-test.js` pins the race primitive's arrival spread.