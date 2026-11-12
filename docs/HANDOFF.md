# Handoff — CVE explorer + program intake + writeup export (2026-11-12, session 3)

State on disk; `origin/main` is this session's HEAD after the push. The
`2026-11-10` handoff below stays as history.

## Verified before push

```
npm test                    → 45 suites / 876 assertions / 0 failures
program-policy-test         → 36 assertions
writeup-export-test         → 28 assertions
cve-explorer-api-test       → 32 assertions (real server, throwaway DB)
cve-library-test            → 53 assertions
smoke-test                  → 106 assertions
browser (real server 8137)  → CVE search + detail, program match/apply/save,
                              report picker + writeup links, 0 JS errors,
                              0px overflow at 1440/1240/1024/900/390
```

## What landed

**One CVE explorer** — `public/index.html` / `app.js` replace the old band card
with a single filter row (year · type · CVE id · severity · KEV · has-a-probe),
a bounded table and a detail panel under it. New API: `GET
/api/cve/library/facets`, `/rows`, `/row/:id`. `lib/cve-catalog.js` gained
`facets()`, `lookup()`, `scannableOnly`, `YEARS`, `YEAR_OPTIONS`.

**Per-year filters** — 2002→current year, generated from the catalog
(`facets.options`), used by the scan form, the CVE card and the `cve-sweep`
template. Range parsing still works for the API/CLI. 2026 is visible: 88,220
rows that a 2020-2025 preset hid.

**KEV preset** — `KEV + 19 family probes`: `cveYears=all`, `cveKevOnly`,
`cveMaxFamilies=19`, `libraryScripts` = 19 `family-*` ids, `libraryIntrusive`,
`libraryBudget=2000`, rate 10, 90 min. Arithmetic: 19 × 12 ≈ 228 requests
against a 2000 cap (8.7×). Non-KEV presets reset these fields.

**Program intake** — `lib/program-policy.js`, `POST /api/program/intake`,
profile CRUD under `/api/program/profiles`, `config/programs/` (gitignored).
The Scope card's **Program conditions** modal previews assets, prohibitions,
excluded classes, the scan-option patch, the library allowlist and a safe
execution plan. ALSCO's brute-force contradiction resolves to a 5-attempt cap
with the conflict recorded.

**Writeup export** — `lib/writeup-export.js`, `GET
/api/scans/:id/writeup.{md,html}` (optional `?program=<slug>`). Report page has
a scan picker, program picker, section checklist and three downloads; the report
modal links the same writeups.

## Open items (honest)

1. **The KEV preset was not executed against a live target this session.** Its
   option payload is inside every validator bound (rate 10, libraryBudget 2000,
   19 scripts, cveMaxFamilies 19) and the 228-request arithmetic is printed in
   the card, but no scan was started; the next session should run it against a
   lab/DVWA host and confirm the library stage reports `19 templates` and a
   `cve band` line for every family.
2. **`normaliseScanOptions` has no unit export.** The preset path is validated
   by reading the bounds and by the API validator; a direct unit test would
   require extracting the normaliser from `server.js`.
3. **Report program auto-select across a real reload** was not verified: the
   browser harness resets localStorage between calls, so the manual
   program-selection path was verified and the stored-slug path was only
   code-checked.
4. **No new upload/2FA script template.** The program plan gives capped manual
   checks (extension list, content marker, 5-attempt 2FA logic test) because a
   generic upload bypass template would need a spec-compliant multipart client
   and a safe, non-shell proof; adding one is the next natural step.

---

# Handoff — writeup KB + third-generation templates (2026-11-10, session 2)

State on disk and pushed. `origin/main` = `d8a030b`.

## Verified before push

```
npm test   → 33 suites / 674 assertions / 0 failures
scripts-test → 45/45 templates prove on the lab, 4/4 clean-negative controls quiet
writeups-test → 28 assertions
smoke-test → 98 assertions (incl. 5 new writeup-API assertions)
```

The suite that was at 20 passed / 1 failed at the end of the last session is
green: the failure was the blanket `length > 3` id check, which rejected the
legitimate slug `403-bypass`. Ids are now validated against the registry's own
rule (`/^[a-z0-9][a-z0-9-]{1,40}$/`) plus a "not a bare number" guard.

## What landed

**Writeup KB** — `lib/writeups.js`, 40 cases (28 → 40), 111 rungs, 48 chains,
plus `FALSE_POSITIVES` (24 classes). CLI `npm run writeups -- …`
(list/search/show/bypass/brief/stats/fp), API `/api/writeups`,
`/api/writeups/:id?observed=`, `/api/writeups/fp`, `/api/writeups/fp/:id`.
Docs: `docs/writeups.md`.

**Six templates** — `jwt-alg-confusion`, `oauth-state-missing`,
`graphql-suggestions`, `secret-in-js`, `email-html-injection`,
`csrf-token-absent`. Each has a lab fixture and a hardened sibling.

## Three defects found while proving the new templates

1. `graphql-suggestions` probed introspection with `__typename`. That is a legal
   field on every type, so a *locked* schema answered it and the template
   concluded introspection was open. Only `__schema`/`__type` are introspection.
2. GraphQL error bodies double-escape quotes (`\"user\"`), so the suggestion
   parser recovered `user\` and every verification failed for the wrong reason.
   The parser now normalises `\"` first.
3. `csrf-token-absent` restored state without the CSRF token, so on a guarded
   endpoint the restore 403'd and left the probe value in the profile — exactly
   the side effect an intrusive template must not have.
4. (API, found by curl) `/api/writeups/fp` was shadowed by `/api/writeups/:id`.
   Express matches in registration order; the fp routes now register first and
   a smoke assertion pins it.

## Next session — suggested order

1. **Scan-level roles** (`docs/TODO-tomorrow.md` §2). `lib/probe-stage.js` still
   runs family probes with one identity even though the engine accepts
   `options.roles`. That is the highest-value open item: it is why access-control
   families under-report during a scan.
2. **Templates that need a new primitive, not a new file:**
   `websocket-hijack` (no WS client in `ctx`), `session-fixation` (no pre-auth
   session mint), `subdomain-takeover` (DNS + provider fingerprint — belongs in
   recon, not the request engine), `dependency-confusion` (registry resolution,
   no HTTP target). Do not write these as request templates; they will be
   wrong in a way that looks right.
3. **Writeup KB growth**: frames broken by framework (Spring, Rails, Next,
   Laravel) rather than more classes. The class list is past the point of
   diminishing returns; the per-framework bypass tables are not.

## Ground truth to reuse

The honest-sourcing notes live in `docs/writeups.md` § "Honest limits". The
HackerOne 9th report numbers used in the case refs are: IDOR $7.61M / 6,016
valid reports / +29% report volume YoY; Improper Access Control $8.80M / 8,787 /
+18%; XSS $8.38M / 13,197 / −14%. Do not cite a number that is not in that
table.

---

# Session 3 — pulled the remote endpoint's 6 commits, fixed the library stage

`origin/main` at pull time: `68f19b3` (39 suites / 732 assertions on the remote).
After this pass: 39 suites / **753 assertions**, 0 failures, all local-verified.

## What came in from the other endpoint

Six commits: SOCKS5 dialer (`lib/socks5.js`), parameter seeding on parameterless
endpoints, the Script Library scan stage (`lib/library-stage.js`), a 20k script
budget ceiling, the BOLA-as-GraphQL-introspection severity fix, and the
192.168.7.241/.242 lab allowlist. Fast-forwarded clean — no local divergence.

## Four defects found by exercising the new stage (all fixed)

The remote's own tests proved the stage wires up; none of them exercised it
against a target that *reflects* its input, which is where scanning actually
happens. Testing it there produced four real problems:

1. **`ssrf-internal` reported SSRF on any page that echoed the parameter** — at
   High. A 404 page does this. Now it re-requests a dead host in the same
   parameter and rejects the marker if removing the echoed value removes it.
2. **`crlf-injection` reported response splitting on a reflected page** — at Med,
   same root cause: it accepted a body match. Now requires the header on the wire.
3. **Every injection template was aimed at the first query string found**, which
   on a real crawl is a pagination cursor. `chooseTarget()` now scores endpoints
   against the family vocabulary with a strong/weak tier. Watch the SSRF case:
   `next` is in the SSRF vocabulary but is a *redirect* parameter, and ranking it
   strong sent the probe at a redirect handler while `?url=` went untested.
4. **Auto-fill overwrote `nextjs-middleware-bypass`'s payload value**, so the
   CVE check tested nothing.

Plus one bug of my own making (`endpoint is not defined`) caught by the new test.

## The lesson worth keeping

The pattern behind 1 and 2 is the one that produces most false positives in this
whole codebase: **the payload travels in the request, so a reflection looks like
proof**. Any body-based match needs a control that distinguishes "the app
processed this" from "the app printed this back". When adding a template, ask
which of the two it is.

## Next

- `library-select-test.js` is in the chain; keep the vulnerable/reflecting sibling
  pairs when adding templates.
- Still open from the remote's TODO: a roles field in the Advanced panel (roles
  are API-only today), and multi-round `burst()`.
