# Handover — candidate triage, 2026-11-18

**DB before:** 175 findings · 174 candidates · 1 untestable · 0 reportable
**DB after:** 175 findings · 0 candidates · 16 verified (informational) · 16 refuted · 143 untestable · **0 reportable**

Backup before the batch:

```
C:\Users\Josua\AppData\Local\Temp\nexus-pre-triage-20261119.db
```

## How it was done

`scripts/triage-candidates.js` is dry-run by default. It groups by detector,
keeps the oldest row per fingerprint, classifies the rest, and (with `--apply`)
posts batches to the local `/api/findings/proof/batch` route. Every row got a
`finding_reviews` entry with `reviewer=batch-triage-2026-11-18` and a reason code.

## Results

| Outcome | Count | Meaning |
|---|---:|---|
| `untestable` | 143 | Not reportable yet; mostly duplicates, lab artifacts, or missing control |
| `verified` + `informational` | 16 | Real observation, no demonstrated payout |
| `refuted` | 16 | Stored evidence contradicts the claim |
| `candidate` | 0 | Queue drained |
| `verified` + `eligible` | 0 | Nothing silently promoted to a report |

### Why 143 are untestable

- **73 duplicate rows** — same fingerprint as an older row; kept the oldest.
- **53 lab/placeholder artifacts** — `192.168.*`, `testasp.vulnweb.com`,
  `/metrics`, `your-store.myshopify.com`; not client targets.
- **5 missing-control real-target claims** — host-header reflection (#87/#89),
  request-smuggling (#146/#149), Bumble command-injection (#173).
- **5 CVE matches** without extracted proof (#93–95, #100, #123).
- **5 rate-limit observations** — six attempts without 429 is not proof.
- **1 SSTI** without an evaluated-expression control (#174).

### Refuted (16)

JNDI reflected only (5), SSRF status-only / WAF block (2), CRLF no injected
header (1), SQLi configuration boilerplate (1), IDOR same shell body (1), race
on a GET page (1), default-creds redirect (1), API-auth public shell (1), open
redirects that stayed on-site (3). Each row carries the exact reason.

### Informational (16)

Missing security headers, clickjacking, CORS `*` without credentials, TLS SAN
mismatches, CSP weaknesses, `.DS_Store` exposure. These are **verified but not
eligible**, so they cannot enter a report.

## Precision after triage

Labels now exist, but every detector is still below the 10-label gate:

- `script:security-headers` 5/5, `insufficient`
- `script:tls-certificate-audit` 5/5, `insufficient`
- `family:jndi` 0/4, `insufficient`
- all others ≤4 labels

No detector is demoted yet. This is correct: a 4-label 0% is a small sample, not
a verdict.

## What to do next

1. Open **Proof → Untestable** and run the five missing-control claims through
   the Proof Lab. Start with request-smuggling and host-header, then Bumble
   command injection.
2. Re-run the CVE matches with a targeted check; a version/path match is a lead.
3. The 16 informational rows are closed for reporting; do not re-promote them
   without a concrete impact.
4. Keep the triage script dry-run-first. It is intentionally rule-based and
   prints every action before applying anything.