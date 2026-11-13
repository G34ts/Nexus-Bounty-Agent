# The critical-finding report template

What a triager does with a critical report in the first ninety seconds: read the
title, look for the affected URL, try to reproduce it, and decide whether the
impact is real. Anything that slows those four steps gets the report closed or
downgraded — HackerOne's own quality guidance says the same thing in one line:
*comprehensive yet concise, enough to verify without back-and-forth*.

This template is the shape `node scripts/report-template.js --finding <id>`
renders. The sections are fixed; the prose is yours. Every `<!-- TODO -->` in a
generated draft is a question only the operator can answer, and none of them are
optional for a critical.

```
Title: <class> in <feature> allows <actor> to <outcome>
Example: SQL injection in the coupon-validation endpoint allows an unauthenticated
         user to read arbitrary rows from the orders database
```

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

## 3. Impact of the issue

Split it. Triagers forward the business half to people who do not read HTTP.

**Technical impact**
- What the attacker gains (data read, code execution, account takeover, state
  change), and under which preconditions.
- Blast radius: one object, one user, one tenant, every user.

**Business impact** — answer each or delete the line:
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
- Screenshot or short recording with tokens, PII and out-of-scope data blurred.

**Different from "supporting evidence":** the PoC is the *demonstration*; the
evidence section is the *provenance*. Do not merge them.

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

## Before you submit

1. Reproduce it once more from the steps, on a clean session.
2. Re-read the impact section as the program's engineer: would you pay for this?
3. Confirm the asset is in scope *today* (scope lists change).
4. Search for a duplicate.
5. Redact tokens, cookies, PII, and anything outside the finding.
6. Attach the PoC and the evidence list; keep one vulnerability per report.

## Generating the draft

```bash
node scripts/report-template.js --finding 100                 # Markdown to stdout
node scripts/report-template.js --finding 100 --out reports/critical-100.md
node scripts/report-template.js --latest --severity Critical  # newest critical
node scripts/report-template.js --list --severity Critical    # pick an id
```

Generated from the persisted finding, so the CVE/CWE/D3FEND lines come from the
catalog and the KB, and the TODO markers are exactly the parts a scanner must not
invent: business impact, negative controls, remediation wording, authorisation.