# Bug bounty research → script library

This is the research trail behind the 30 templates. It is not a literature
review; it is the set of patterns that changed what the library automates, and
the severity calibration that keeps a low-impact bug from being reported as a
critical one.

## Sources

- **HackerOne disclosed-report dataset**
  (`codebygk/hackerone-bug-bounty-reports`): parsed 173 reports across 21
  vulnerability-type files (SSRF, SQLi, XSS, IDOR, race/TOCTOU, CRLF,
  deserialization, XXE, open redirect, path traversal, HTTP smuggling, command
  injection, business logic, CSRF, authorization). This is the source of the
  report links and bounty figures below.
- **securehyperloop.com** — curated SSRF and deserialization writeup indexes
  (90 SSRF reports, 37 deserialization reports, with platform severity where
  disclosed).
- **bugbounty.info** — SSRF-to-cloud-RCE chain and open-redirect chain
  playbooks.
- **aw-junaid/bug-bounty** — CRLF, NoSQL, prototype pollution and header
  injection methodology sheets.
- **PortSwigger Web Security Academy** — the lab classes the templates mirror
  (SSRF, XXE, deserialization, JWT, race conditions, cache poisoning).

## What the reports changed

### 1. A low alone is usually a chain component

Open redirect reports top out around **$2,400** and are frequently rated P4.
The value appears when the redirect sits inside an OAuth `redirect_uri`
allowlist or an SSRF allowlist. The template still reports the redirect, but the
severity is **Med** and the description says "chain component", not "critical".

Representative: [Open Redirect in Action Pack, $2,400](https://hackerone.com/reports/1865991),
[XSS and Open Redirect on MoPub Login, $1,540](https://hackerone.com/reports/683298).

### 2. SSRF is priced by what it reaches

Blind SSRF that only times out is a different finding from SSRF that reads
`169.254.169.254` and returns an IAM role. The top report in the sample is
[$25,000 for SSRF via Analytics Reports](https://hackerone.com/reports/2262382);
the pattern is always "URL-fetching feature → internal service → metadata
credentials → cloud permissions". The template therefore tests loopback, IPv6
loopback, integer-form loopback, AWS/GCP metadata and `file://` in one run and
reports the strongest evidence it gets.

Representative: [SSRF on project import, $10,000](https://hackerone.com/reports/826361),
[Blind SSRF in matrix preview_link, $6,000](https://hackerone.com/reports/1960765),
[Full-read SSRF in Lark Docs, $5,000](https://hackerone.com/reports/1409727).

### 3. IDOR is still the highest-return access-control class

Six-figure totals are common. The reports share a shape: an object id in the
path or JSON body, no ownership check, and a response that differs only by
owner. The template does the minimum proof: request your object, request the
neighbouring id with the same token, compare the bodies.

Representative: [Private objects exposed through project import, $20,000](https://hackerone.com/reports/767770),
[IDOR to add secondary users at PayPal, $10,500](https://hackerone.com/reports/415081),
[IDOR on TikTok Ads endpoint, $2,500](https://hackerone.com/reports/1527906).

### 4. Race conditions are cheap to test and expensive to ignore

The pattern is always check-then-act across an await or a transaction boundary:
redeem a coupon, confirm an email, join a group, withdraw. The lab fixture
reproduces the TOCTOU window explicitly; the template fires N concurrent
requests and counts successes.

Representative: [Race condition bypasses a verification check, $3,000](https://hackerone.com/reports/2110030),
[TOCTOU in partner email confirmation, $15,250](https://hackerone.com/reports/300305),
[duplicated payments via race, $0 but valid](https://hackerone.com/reports/429026).

### 5. Cache poisoning turns an unkeyed header into stored XSS

The PayPal sign-in chain is the canonical example: an unkeyed header poisons a
cached response, and the stored copy serves the payload to other users. The
template uses a unique query marker and a harmless header value, poisons only
that URL, and verifies a `HIT` without the header.

Representative: [Stored XSS on PayPal sign-in via cache poisoning, $18,900](https://hackerone.com/reports/488147),
[bypass that re-enabled it, $20,000](https://hackerone.com/reports/510152).

### 6. CRLF is a header-injection primitive, not a curiosity

A decoded CRLF that reaches the response headers is cookie splitting, cache
poisoning or response-body XSS. The report set includes a **$5,000 Grafana RCE
via SMTP parameter injection** and a **$600 CRLF in undici via Host**.

Representative: [Grafana RCE via SMTP parameter injection, $5,000](https://hackerone.com/reports/1200647),
[CRLF in undici via host, $600](https://hackerone.com/reports/1878489).

### 7. Deserialization is a format-recognition problem first

You cannot build a gadget chain until you know which parser is on the other
side. The template sends the magic prefixes for Java, PHP, Python pickle,
node-serialize, .NET BinaryFormatter and fastjson; a response that names the
deserializer is the finding, and gadget work comes after.

Representative: [Kafka Connect RCE via JAAS JndiLoginModule, $5,000](https://hackerone.com/reports/1529790),
[RCE on rubygems.org, $1,500](https://hackerone.com/reports/274990),
[Pickle deserialization in XComs, $540](https://hackerone.com/reports/2334460).

### 8. XSS severity depends on context and persistence

Reflected XSS pays around **$3,000–$5,000**; stored XSS with a CSP bypass pays
**$13,950–$16,000**. The template records the reflection context (HTML,
attribute, script) so the report can say which one it is, and it does not claim
stored XSS.

Representative: [Reflected XSS on sh.reddit.com, $5,000](https://hackerone.com/reports/1549206),
[Stored XSS in GitLab Notes with CSP bypass, $13,950](https://hackerone.com/reports/1481207),
[Stored XSS via Kroki diagram, $13,950](https://hackerone.com/reports/1731349).

### 9. SQLi is still worth automating, but the proof matters

Error-based is the cheapest proof; boolean and time-based are fallbacks when
errors are masked. The sample includes a **$4,500** SQLi and a **$2,000** Solr
injection; the common thread is a parameter that reaches the query, not a
particular DBMS.

Representative: [drivegrab SQL injection, $4,500](https://hackerone.com/reports/273946),
[Solr injection in user_id, $2,000](https://hackerone.com/reports/952501).

### 10. Path traversal pays for file read, not for `../`

The top reports are **$12,000–$29,000** arbitrary file reads in import and
upload pipelines. The template checks `/etc/passwd`, `win.ini`, the process
environment and the encoded variants, and reports the file marker it actually
read.

Representative: [arbitrary file read in UploadsPipeline, $29,000](https://hackerone.com/reports/1439593),
[path traversal in NuGet Package Registry, $12,000](https://hackerone.com/reports/822262).

---

## Template → class → evidence

| Template | Class | What proves it | Typical severity |
|---|---|---|---|
| `security-headers` | hardening | missing CSP/XFO/HSTS/referrer | Low |
| `exposed-files` | exposure | readable `.git/HEAD`, `.env`, credentials | High |
| `directory-listing` | exposure | `Index of /` | Low |
| `source-map-exposure` | exposure | readable `.map` with `sources` | Low/Med |
| `api-key-leak` | secrets | key-shaped string in JS | High/Critical |
| `cors-misconfig` | browser | ACAO reflects Origin + ACAC true | High |
| `open-redirect` | browser | cross-host `Location` | Med |
| `host-header-injection` | browser | probe host in body/link | Med |
| `cache-poisoning` | browser | `X-Cache: HIT` with injected value | High |
| `clickjacking` | hardening | no XFO/frame-ancestors | Low |
| `403-bypass` | access control | 403 → 200 via header/path | Med/High |
| `http-method-tamper` | hardening | dangerous `Allow`, TRACE echo | Low/Med |
| `xss-reflect` | injection | raw payload in HTML/attr/script | High |
| `sqli-error` | injection | DB error string | Critical |
| `sqli-boolean` | injection | true/false body delta | High |
| `sqli-time` | injection | sleep delta vs baseline | High |
| `lfi-traversal` | injection | `root:x:0:0`, `[extensions]` | High |
| `cmd-injection` | injection | marker echoed by shell | Critical |
| `ssti` | injection | `1337*7` → `9359` | Critical |
| `crlf-injection` | injection | injected response header | Med |
| `ssrf-internal` | injection | loopback/metadata marker | High |
| `xxe` | injection | entity resolves a file | High |
| `nosql-injection` | injection | 401 → 200 with token | High |
| `graphql-introspection` | API | `__schema` returned | Med |
| `jwt-none` | API | unsigned admin token accepted | Critical |
| `deserialization-detect` | injection | parser named in response | High |
| `prototype-pollution` | injection | merge walks `__proto__` | High |
| `idor-numeric` | access control | neighbour object returned | High |
| `race-condition` | logic | >1 success on one-use action | High |
| `default-creds` | access control | valid weak pair | High |

---

## Severity calibration used in the templates

- **Critical**: direct auth bypass or code execution (`jwt-none`,
  `cmd-injection`, `sqli-error`, `ssti`).
- **High**: confirmed data access or a strong primitive (`ssrf-internal`,
  `idor-numeric`, `lfi-traversal`, `xxe`, `cache-poisoning`,
  `cors-misconfig`, `race-condition`, `default-creds`).
- **Med**: a real flaw whose impact depends on a chain (`open-redirect`,
  `host-header-injection`, `crlf-injection`, `403-bypass`,
  `graphql-introspection`).
- **Low**: hardening or information exposure (`security-headers`,
  `clickjacking`, `directory-listing`, `source-map-exposure`).

These are triage severities, not CVSS. A program may pay a low for one and a
critical for another; the report should carry the evidence, not the label.

---

## What was deliberately not automated

- **Mass exploitation / credential stuffing.** `default-creds` tries a short
  list against one login and stops. It is not a password sprayer.
- **Destructive race payloads.** The template uses a unique code and a
  reversible action; it does not replay a withdrawal or a delete.
- **Blind OAST.** Without a collaborator, blind SSRF/XXE/JNDI are reported as
  "reached" only when the response or timing proves it; no fake "confirmed".
- **Cloud credential use.** `ssrf-internal` proves metadata is reachable and
  stops. It does not call `sts:GetCallerIdentity` with the leaked key.
- **WAF evasion at scale.** The templates are deterministic probes; evasion is
  a separate, target-specific exercise.

---

## Source links

- HackerOne disclosed reports dataset:
  https://github.com/codebygk/hackerone-bug-bounty-reports
- SSRF writeup index: https://securehyperloop.com/bug-bounty/ssrf
- Deserialization writeup index:
  https://securehyperloop.com/bug-bounty/deserialization
- SSRF → cloud metadata → RCE:
  https://bugbounty.info/Chains/SSRF-to-Cloud-RCE
- Open redirect chain:
  https://bugbounty.info/Attack-Surface/Web/Infrastructure/Open-Redirect
- CRLF methodology:
  https://github.com/aw-junaid/bug-bounty/blob/main/methodologies/web%20penetration/CRLF%20Injection.md
- NoSQL methodology:
  https://github.com/aw-junaid/bug-bounty/blob/main/resources/cheatsheets/NoSQL%20Injection.md
- Prototype pollution:
  https://github.com/aw-junaid/bug-bounty/blob/main/resources/cheatsheets/Prototype%20Pollution.md
- 403 bypass:
  https://github.com/aufzayed/bugbounty/blob/main/403-bypass/README.md
- Cache poisoning handbook:
  https://github.com/mirshad0w/bug-bounty-handbook/blob/main/24-cache-poisoning.md