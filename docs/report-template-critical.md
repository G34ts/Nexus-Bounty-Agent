# The finding report: canonical and long form

What a triager does with a critical report in the first ninety seconds: read the
title, look for the affected URL, try to reproduce it, and decide whether the
impact is real. Anything that slows those four steps gets the report closed or
downgraded — HackerOne's own quality guidance says the same thing in one line:
*comprehensive yet concise, enough to verify without back-and-forth*.

That is the **canonical** profile: nine sections, one finding, paste it into the
form. A blog writeup has a different job — it teaches. That is the **longform**
profile: context, reconnaissance, the chain hop by hop, what did not work, and a
timeline. Same evidence model, two shapes.

```
node scripts/report-template.js --finding 12                                  # canonical, stdout
node scripts/report-template.js --finding 12 --out reports/f-12.md            # canonical, file
node scripts/report-template.js --finding 12 --profile longform \
     --images shots/ --chain chain.json --out reports/writeup.md              # blog draft
GET /api/findings/12/template?profile=longform&format=md                      # same, over HTTP
```

## What the paid writeups taught, and where it lives

Twenty-five findings in a corpus of 6,421 writeups, sorted by payout, share a
shape. The numbers below come from the `writeups.json` corpus itself: 6,421
entries, 1,615 with a numeric bounty (25.2%), median $1,500, mean $6,755.

| What they do | Why it matters | Where it is in the template |
| --- | --- | --- |
| Show **one request** carrying the payload, raw | A triager reproduces from the request, not from your prose | §5 Request |
| Show **one signal** that cannot be coincidence | A marker you chose, an internal value, a callback | §5 Response + Evidence |
| Show the **negative control** | Converts "a string came back" into "an injection" | §5 Negative control, §8 |
| Show the **chain hop by hop**, one screenshot each | A $5k chain paid as a $500 bug is a one-screenshot report | §3.5, §10 in long form |
| State the **boundary crossed** in one sentence | The sentence a non-engineer forwards to legal | §2 Trust boundary |
| Say **what is not proven** | The line that separates a credible critical from an inflated one | §2 "does not claim", §8 long form |
| **Score it properly** | "Critical" without a vector reads as a wish | §3.3 Why this severity |
| Show **escalation they did not take** | Proves the ceiling was considered, not guessed | §3.4 Escalation path |
| Pass the **class triage check** | Every class has one reason it gets closed as informational | §10 Preflight |

Sam Curry's Apple engagement ($288,500) is the clearest case: hidden default
password → `cs_login` → brute force a three-character username → `/admin;/` path
bypass → RCE. Five hops, a screenshot each. The `chain` input exists for exactly
that shape.

## 1. Affected target, feature, or URL

**What goes here** — enough for the triager to open the exact thing you tested,
in the exact state you tested it.

- Program / policy name and the scope row that authorises the host (wildcard,
  URL, domain).
- Host, full URL **with the path**, HTTP method, and the parameter/body
  field/header that carries the payload.
- Authentication state: anonymous, normal user, admin, second tenant. Name the
  role, not "logged in".
- Environment: production, staging, or a program-provided test environment. A
  critical that turns out to be staging is a downgrade.
- First seen / last seen, and the scanner reference (finding id, scan id,
  fingerprint) so the report can be tied to a run.

**Checklist** — no bare domain without a path; no "the API" without an endpoint;
no role left implicit.

## 2. Description of problem

**What goes here** — three to six sentences a triager can restate:

1. what the feature normally does;
2. what input you supplied and where it reached;
3. what the server did with it;
4. which trust boundary that crosses (user → other user, anonymous → data,
   tenant → tenant, internet → internal network).

Then, explicitly:

- **Class and CWE.** "SQL injection, CWE-89." Not "a security issue".
- **What the evidence proves.** One sentence, tied to the marker in the PoC.
- **What it does not prove.** "Read access to the `orders` table structure;
  row-level access was not established." This single line is what separates a
  credible critical from an inflated one.
- **Variant analysis.** Other endpoints or parameters with the same pattern —
  tested and untested, listed separately.

The draft fills the "does not claim" list from the class playbook
(`lib/report-playbook.js`), so the overclaim this class invites is a checkbox the
operator clears, not a sentence they forget to write.

## 3. Impact of the issue

Split it. Triagers forward the business half to people who do not read HTTP.

### 3.1 Technical impact
- What the attacker gains (data read, code execution, account takeover, state
  change), and under which preconditions.
- Blast radius: one object, one user, one tenant, every user.

### 3.2 Business impact — answer each or delete the line
- **Data at risk:** name the class (PII, KYC documents, card data, API keys,
  balances, internal config). "Sensitive data" is not a data class.
- **Users affected:** a number with its basis ("all 2.4M accounts", "accounts of
  the merchant tenant", "the single account tested").
- **Financial exposure:** unit cost × plausible volume — fraud, refunds, credits,
  fines. If unknown, say unknown; a made-up number is worse.
- **Regulatory / contractual:** GDPR notification duty, PCI DSS scope, SOC 2,
  program-specific clauses.
- **Reputation / trust:** what customers or partners would have to be told.
- **Business disruption:** does exploitation stop a flow (payments, login, KYC)
  or only read data?

> Rule of thumb from the programs that publish guidance (GitHub, Goldman Sachs,
> most large policies): one vulnerability per report, no stretched impact, and
> the classification follows data exposed × privilege obtained × users affected.

### 3.3 Why this severity — the vector, computed

A band is not a score. The template computes **CVSS v3.1** from the real vector
(`lib/cvss.js`, FIRST's arithmetic, unit-tested against the published reference
values):

```
node -e "console.log(require('./lib/cvss').score('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N'))"
→ base 6.5, Med, impact 3.595, exploitability 2.835
```

Resolution order: an explicit vector on the finding wins; otherwise the class
playbook's **minimal defensible** default; otherwise a TODO. If the finding says
*Critical* and the vector computes 6.5, the report says so in a visible block
instead of quietly picking one.

### 3.4 Escalation path

Each class playbook lists the hops that raise the score — SSRF to metadata
credentials, XSS on an admin surface, IDOR PUT when GET is protected. A report
that settles for the primitive when the chain is reachable is under-paid.

### 3.5 Attack chain

When the impact needs more than one request, the chain is a table here and a
full section in long form. Each hop: title, request, result, and what it
unlocked. Each hop needs its own screenshot.

## 4. Steps to reproduce

**What goes here** — numbered, deterministic, from a clean state.

**Prerequisites**
1. Account of role X, created how.
2. Tooling (curl / Burp / browser + version), proxy, extensions.
3. Base URL and any data the account must already own.

**Steps**
1. Open `<URL>` as `<role>` in `<flow>`.
2. Do `<action>` that reaches the parameter.
3. Send the exact request (copy-pasteable, cookie redacted but present).
4. Observe `<signal>`.
5. Repeat as a second user / without the session — the negative control.

**Expected behaviour** then **Actual behaviour**. Both in one sentence each.

**Checklist** — a colleague who has never seen the target can follow it without
asking a question; every step has a URL and a role; the payload is exact.

## 5. Proof of Concept

**What goes here** — the smallest artefact that proves the claim, plus the
signal that makes it unambiguous.

- Raw request (method, path, headers that matter, payload).
- Response excerpt containing the marker — the reflected value, the file
  content, the callback log line, the row count difference.
- The payload in one line, quoted, with encoding preserved.
- **The negative control**, stated with its response code and the one-line
  difference.
- Screenshot or short recording with tokens, PII and out-of-scope data blurred.

The class playbook adds a **per-class PoC standard** — the checklist a triager in
that class applies — and the **screenshots to capture**, phrased so the operator
knows what must be visible in frame.

**Different from "supporting evidence":** the PoC is the *demonstration*; the
evidence section is the *provenance*. Do not merge them.

### Screenshots

`--images` takes a directory (every image, natural sort, filename becomes the
caption and the leading number the step) or a JSON manifest:

```json
["shots/01-request.png", {"path": "shots/02-response.png", "caption": "B's tenant returned", "step": 3}]
```

A path that does not exist on disk renders as a TODO row, **never** as a broken
`![]()`. A draft must not claim an artefact it cannot see, and `--out` makes the
paths relative to the output directory so the links work when the Markdown is
opened from where it was written.

## 6. Is knowledge of this issue currently public?

Short section, three lines:

- CVE(s) the probe cited — and the sentence that a family probe proves the
  primitive, not that CVE.
- CWE / OWASP class reference for the weakness type.
- Vendor advisory status: checked NVD, the vendor changelog, GitHub advisories,
  and public writeups. If you did not check, say so instead of claiming private.

If the program's template marks this optional and you genuinely do not know,
delete the section rather than write "unknown" five times.

## 7. Remediation

Three horizons, then the control mapping:

- **Immediate (hours):** the stop-gap that works without a deploy — disable the
  feature, WAF rule, rotate the secret.
- **Short term (days):** the code-level fix (parameterised query, output
  encoding, authorization check on the object owner, allow-list).
- **Verification:** the request to replay after the fix and the result that
  proves it — 403/400, marker absent, callback not received.
- **MITRE D3FEND:** the defensive technique ids that detect or remove the
  primitive (the generator fills these when the class maps, e.g. `D3-DQSA —
  Database Query String Analysis` for CWE-89).
- **Detection:** what to log and alert on — the parameter in access logs, the
  callback domain, the error signature.

## 8. Supporting evidence

**What goes here** — provenance, not a second demo:

- Scan id, status, start time; finding id, fingerprint, first seen, seen count,
  lifecycle state.
- The scan artifacts that back the finding (subs/hosts/live/endpoints lists,
  tool logs), by filename.
- Request count the probe sent, so the target owner can find the traffic.
- **Negative controls:** what you tested that did *not* fire. This is the line
  that turns "reflected string" into "injection".
- Data handling: what was redacted, where evidence is stored, when it is deleted.
- The raw evidence record (the finding's proof JSON), trimmed to what matters.

## 9. Methodology and scope

- Testing window in the program's timezone.
- Tools and versions (subfinder, httpx, katana, nuclei, this console, manual
  browser replay).
- Technique / template / family.
- Rate limits used, and that they stayed inside the program's limit.
- In-scope assets tested, and what was deliberately not touched (other tenants,
  destructive actions, DoS).
- Authorisation: the program policy or safe-harbour statement under which the
  test ran.
- Data handling and retention.

## 10. Preflight — clear every box before submitting

1. Reproduced once more from section 4, on a clean session.
2. Severity and CVSS vector agree, every metric justified.
3. Re-read the impact section as the program's engineer: would you pay for this?
4. Confirm the asset is in scope *today* (scope lists change).
5. Search for a duplicate.
6. Redact tokens, cookies, PII, and anything outside the finding.
7. Attach the PoC and the evidence list; keep one vulnerability per report.
8. Clear the **class-specific triage check** — the playbook lists the reasons
   this class gets closed as informational, as things that must *not* apply.

---

# Long form (blog writeup)

Eleven sections. The order is a teaching order, not a form order: a reader
decides in the summary whether to read on, and a reader who reproduces the bug
wants the context before the payload.

| # | Section | What it must contain |
| --- | --- | --- |
| 1 | Summary | four sentences: service, bug, what an attacker gets, impact |
| 2 | Context | what the product does, for someone who has never used it |
| 3 | Reconnaissance | the tool and the output that led to this endpoint |
| 4 | The vulnerability | the observation, the hypothesis, the confirmation |
| 5 | Proof of Concept | request, response, steps, screenshots |
| 6 | The attack chain | hop by hop, each with request, result, screenshot, and what it unlocked |
| 7 | Impact | as an attacker, as the business, what makes it worse, what makes it better |
| 8 | What did not work | not proven + ruled out — the section most writers skip |
| 9 | Remediation | root cause, stop-gap, verification, detection, what the vendor did |
| 10 | Timeline | found / reported / triaged / fixed / disclosed, and the reward |
| 11 | Appendix | scan provenance, negative control, raw evidence record |

The sidecars are plain JSON so they can be written by hand:

```json
// chain.json
[{"title": "Leak the reset token", "request": "GET /api/reset?email=victim",
  "result": "200 with the token in the body", "image": "shots/03.png",
  "unlocked": "the token is not bound to the session"}]
```

```json
// attempts.json
[{"tried": "double-encoded traversal", "result": "403 from the WAF"}]
```

```json
// timeline.json
{"found": "2026-11-10", "reported": "2026-11-12", "triaged": "2026-11-13"}
```

A hop's screenshot is matched to the manifest **by file name**, so `shots/03.png`
in `chain.json` finds `assets/shots/03.png` in the manifest without the operator
having to keep two paths in sync.

## The playbook

`lib/report-playbook.js` holds one entry per class, and every entry answers the
same five questions:

- `proof[]` — the artefacts a complete PoC needs, in submission order.
- `screenshot[]` — exactly which screens to capture, and what must be visible.
- `notProven[]` — the overclaim this class invites, as a question to answer.
- `escalate[]` — the hop that turns the primitive into the payout.
- `triage[]` — why this class gets closed as informational, as a check to clear.
- `cvss` — the minimal defensible default vector.
- `cwe` — the weakness ids the class maps to, used when the probe supplies none.

Classes covered: sqli, xss, ssrf, idor, account_takeover, auth_bypass, authz,
logic, info_disclosure, ssrf_cloud, takeovers, race, file_upload, deser, oauth,
graphql, cmdi, lfi, csrf. A class with no entry degrades to TODOs — it never
invents a proof standard it does not have.

## Tests

```
node tests/report-template-test.js            # the nine sections, backwards compatible
node tests/report-template-longform-test.js   # cvss, playbook, images, chain, overclaims
```

Both run inside `npm test`.