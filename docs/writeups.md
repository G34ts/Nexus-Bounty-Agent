# Writeup knowledge base — cases, bypass ladders, and false positives

The writeup library answers the question the scanner cannot: *which case is
this, what proves it, what do I try when the obvious payload is filtered, and
when should I stop before filing a report that gets closed as invalid.*

Three surfaces:

| Layer | Question | Module |
|---|---|---|
| active probe (`lib/inject.js`) | does a payload in a parameter change the response? | — |
| script library (`lib/scripts/`) | can I prove this class on this endpoint, reproducibly? | `registry`, `engine` |
| **writeup KB (`lib/writeups.js`)** | **is this the real case, what is the proof, what is the control, what is the bypass, and does it clear the invalid-close bar?** | this |

Read it from the CLI (`npm run writeups -- …`), the API
(`GET /api/writeups`, `/api/writeups/:id`, `/api/writeups/fp`) or directly in
Node. Nothing in it touches the network.

---

## Case record shape

```js
{
  id: 'idor-cross-account',      // stable slug, matches a hunt family where one exists
  class: 'Broken Object Level Authorization',
  cwe: 'CWE-639',
  severity: 'High',              // what the *evidence* supports at detection
  scenario: '…',                 // when you are looking at this in an engagement
  confirm:  '…',                 // the observation that turns suspicion into a finding
  reject:   '…',                 // the negative control — MANDATORY on every case
  bypass: [ { when: '…', do: '…' } ],   // ordered cheapest-first
  chains: [ { to: 'Critical', how: '…' } ],  // escalation, only after demonstrated
  refs: [ '…' ],
}
```

Two invariants are test-enforced (`tests/writeups-test.js`):

1. **every case has a negative control.** A case with no `reject` is a hunch,
   and hunches are what get closed as informative;
2. **an escalation chain never demotes severity.** `escalate()` returns the
   higher rung, and the test walks every chain asserting
   `severityRank(chain.to) >= severityRank(case.severity)`.

Severity vocabulary is `Low → Med → High → Critical` (`SEVERITY_ORDER`).
Note `Med`, not `Medium` — the three-character form is why the id/severity
validators check membership and shape rather than a blanket length.

---

## What is in it (current counts)

```
40 cases · 111 bypass rungs · 48 escalation chains · 24 false-positive classes
Critical 7 · High 25 · Med 4 · Low 4
```

The first pass was 28 cases built around what actually paid in 2025 (access
control, SSRF→IMDS, SSTI, smuggling, desync). The second pass added the
classes that *look* payable and get closed, plus the four that convert a cheap
bug into an account takeover:

| Added case | Severity | Why it is in the library |
|---|---|---|
| `csrf-state-change` | Med | the most-filed class; the `reject` field is the whole value |
| `account-takeover-reset` | Critical | reset-token and host-header chains are where IDOR money ends |
| `mfa-bypass` | Critical | response manipulation and flow-skip, both consistently Critical |
| `graphql-suggestions` | Low | introspection-off schema leak; Low alone, High when a mutation is exposed |
| `subdomain-takeover` | High | Critical the moment the hostname is in cookie or OAuth scope |
| `vcs-exposure` | High | `.git`/`.env`/source-map; bare version disclosure is ineligible, a live secret is not |
| `api-key-in-js` | High | the public-by-design vs credential distinction is the entire report |
| `session-fixation` | High | missing rotation on privilege change |
| `business-logic-negative` | High | negative quantity / price tampering, proven on the charged amount |
| `ldap-xpath-injection` | High | enterprise auth filter injection |
| `dependency-confusion` | Critical | CI install scripts with deploy credentials |
| `websocket-hijack` | High | cookie-authenticated socket with no Origin check |

---

## The false-positive taxonomy

`FALSE_POSITIVES` is a separate list, because a case library that only tells
you what to hunt produces exactly the reports programs now reject in volume.
Each entry:

```js
{
  id: 'cors-permissive',
  class: 'CORS reflects any origin (no credentials, no data behind it)',
  closes: 'informative',   // invalid | informative | duplicate | out-of-scope | noisy
  because: '…',            // the triager's actual reasoning
  flip:    '…',            // the evidence that turns it into payable work
  test:    '…',            // what to run before filing
}
```

Verdicts are drawn from HackerOne's *Core Ineligible Findings* list
(published/updated 2025-05-19), which is the canonical enumeration of what most
programs copy verbatim: self-XSS, self-DoS, clickjacking/CSRF without a
sensitive action, permissive CORS without impact, version/banner disclosure,
open redirect without chained impact, TLS/email-auth/cookie hardening, CSP
opinions, most rate-limiting issues, hazardous testing, and physical access.
Added on top of that list, from observed closures: SPA catch-all 200s,
"403→200" with no content difference, IDOR on public objects, introspection
alone, user enumeration alone, and unverified scanner/AI output.

`ai-slop` is deliberate. 2025 saw programs publicly complain about mass
unverified submissions; the gate for that class is two responses: the effect
*and* the control that proves it is not a catch-all.

```bash
npm run writeups -- fp                       # every class
npm run writeups -- fp --closes invalid      # only the invalid closures
npm run writeups -- fp "cors"                # search
npm run writeups -- fp check cors-permissive # the pre-filing gate
```

---

## CLI reference

```bash
node scripts/writeups.js list [--severity High]
node scripts/writeups.js search "graphql"
node scripts/writeups.js show ssti-jinja
node scripts/writeups.js bypass ssti-jinja "quotes"     # narrow the ladder to the observed filter
node scripts/writeups.js brief idor-cross-account       # paste-ready report block
node scripts/writeups.js stats
node scripts/writeups.js fp [q] [--closes invalid|informative|duplicate|out-of-scope]
node scripts/writeups.js fp check <id>
```

## API

```
GET /api/writeups?q=&class=&severity=&limit=
GET /api/writeups/:id?observed=quotes
GET /api/writeups/fp?q=&closes=&limit=
GET /api/writeups/fp/:id
```

`:id?observed=` returns the whole ladder plus the rungs that match the filter
you observed, which is the shape an operator wants mid-engagement: "I got a
quote filter, which rung now".

---

## Second-generation script templates

Five templates were added alongside this pass. Each ships with a lab fixture
**and a hardened sibling** — the clean-negative control is part of the test,
not an afterthought, because a probe that cannot say "not vulnerable" is a
finding generator.

| Template | Class | The control it must pass |
|---|---|---|
| `jwt-alg-confusion` | RS256→HS256 with the public key as HMAC secret | `/jwt-rs/admin-strict` pins RS256 → 0 findings |
| `oauth-state-missing` | authorize issues a code with no/unissued `state` (login CSRF) | a server that demands state returns 400 → 0 findings |
| `graphql-suggestions` | schema recovered from "Did you mean" with introspection off | defers to `graphql-introspection` when introspection is on |
| `secret-in-js` | bundle + source map + lazy chunk, classified not sprayed | a bundle with only a `pk_live_` key → 0 confirmed |
| `email-html-injection` | stored HTML in a transactional email | reflection in the web app only → 0 findings |
| `csrf-token-absent` | state-change + no token + foreign Origin accepted | `/api/csrf/profile-guarded` (Origin + token) → 0 findings |

### Design rules these follow

- **Prove the sink, not the symptom.** `email-html-injection` refuses to fire
  without the rendered mail body; `secret-in-js` classifies every match as
  `credential | public-by-design | placeholder | entropy-only` and only reports
  the first as confirmed.
- **Log the negative.** Every template that decides "not vulnerable" writes the
  reason to the run log. An operator needs to record a clean result.
- **Restore state.** `csrf-token-absent` and `email-html-injection` put the
  original value back — and carry the CSRF token on the restore so a guarded
  endpoint does not 403 and leave the probe value behind.
- **One rung, then stop.** `email-html-injection` returns after the first
  confirmed payload rather than spraying a mailbox.

### Known pitfall: `__typename` is not introspection

A GraphQL server that blocks `__schema` still answers `__typename`, because it
is a legal field on every type. Probing with it makes a locked schema look
open. Only `__schema` and `__type` are introspection; both the template and the
lab fixture match on those.

### Known pitfall: double-escaped quotes in GraphQL errors

A JSON-encoded GraphQL body double-escapes the quotes in its message, so
`"user"` arrives as `\"user\"`. The suggestion parser normalises `\"` before
extracting names; without that it pulls `user\` and every verification fails for
the wrong reason.

---

## Extending it

Adding a case is a data edit, not a code change: append to `CASES` with all
seven required fields (`id`, `class`, `cwe`, `severity`, `scenario`, `confirm`,
`reject`) and run `node tests/writeups-test.js`. The suite will reject a case
with no control, a severity outside the vocabulary, a malformed CWE, a chain
that demotes, and an id that is not a slug.

Adding an FP class: append to `FALSE_POSITIVES` with `id`, `class`, `closes`,
`because`, `flip`, `test`. The suite checks the verdict is in the vocabulary
and that all four prose fields are populated.

Adding a template: `docs/scripts.md` § "Adding a template" — and the fixture
must include the hardened sibling, or the clean-negative assertion cannot be
written.

---

## Honest limits

- **40 cases is a starting library, not a corpus.** A library that claims
  "every writeup low→critical" is lying; the shape (case → proof → control →
  ladder → chain) is what makes it extensible without code changes.
- **Sources are current as of the 2025/2026 reporting cycle** — the HackerOne
  9th Hacker-Powered Security Report (IDOR $7.61M / 6,016 valid reports, +29%
  report volume YoY; Improper Access Control $8.80M / 8,787), the HackerOne
  Core Ineligible Findings list (page updated 2025-05-19), the 2025
  Cloudflare/Akamai/Netlify desync class, and PortSwigger's class write-ups.
  Anything a program changed after that needs a program-policy read, not a
  library entry.
- **False-positive verdicts are program-dependent.** The list is the default
  that most programs copy; a program that explicitly scopes an item on it wins.
  Read the policy before testing.
- **No OAST, no browser.** Blind SSRF/XXE report on response or timing; DOM
  XSS and client-side prototype pollution need a headless browser and remain
  out of scope for this layer.