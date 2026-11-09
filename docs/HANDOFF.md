# Handoff — family scripts (19 payload families × one verifier each)

Written at the point the session paused. Everything below is the state on disk,
not a plan.

## What this change does

Before: the payload forge (`lib/hunt.js`) had 19 families, and the active probe
(`lib/inject.js`) had 19 inline probe functions. The two were joined by
`familyPayloads(family)`, so the scan could inject payloads but could not name
what ran, could not show a per-family status, and could not tell "the edge ate
the payload" from "the app answered and did not flinch".

After: `lib/scripts/family-scripts.js` declares one **script per family**:

```
id, name, severity, cwe, verify, selector (score), ladder, payloads (from hunt)
```

`lib/inject.js` attaches the verifier to each declaration at load
(`attachProbes(PROBES)`), and `runProbe` now drives the scripts instead of the
old map. Every run returns 19 rows:

```
{ id, name, severity, cwe, status, findings, requests, targets, bypass, note, endpoints }
```

Statuses: `proven | blocked | no-signal | not-applicable | skipped | error`.
`blocked` means the edge answered and the payload never reached the app; it is
never counted as a negative. When the plain payloads are blocked, the script
retries one encoded rung (`double-url`) and records `bypass`; an encoded pass
that never verifies still leaves the family `blocked`.

## Where it is wired

| surface | detail |
| --- | --- |
| Scan | `options.activeProbe` → `runActiveProbeStage()` → per-script log lines, `templateId: family:<id>` on persisted findings |
| API | `GET /api/families/scripts`, `POST /api/families/run` (same handler as `/api/inject/run`), `GET /api/inject/families` now returns `scripts` too |
| UI | Payloads → **Active probe** card: target URL or scan, optional Cookie, request budget, "Run 19 family scripts", 19 status rows rendered live |
| CLI | `npm run inject -- --target …` (existing) now uses the script layer |

## Verified

- `node tests/inject-test.js` → **23/23**, all 19 families prove their class on
  the lab (23 findings: 19 family hits + control assertions).
- `node tests/family-scripts-test.js` → **23/23**: declarations, selector
  scoring, 19/19 proven end-to-end, WAF block page yields `blocked` + 0 findings.
- Live DVWA through the API (`POST /api/families/run`, security=low, cookie):
  **217 requests**, 19 rows:
  - `proven`: open_redirect, host_header
  - `blocked`: xss, sqli, ssti, lfi, xxe, crlf, nosqli, deser, jndi
  - `no-signal`: cmdi, cors
  - `not-applicable`: ssrf, jwt, graphql, proto, cloud_meta, bypass_403
  Report: `security-reports/family-scripts-dvwa-20261109-092616.json`
- Live DVWA through the **UI** (browser): 19 rows rendered, `open_redirect`
  proven on the single-URL run, 47 requests, no console errors.

## Removed component

**PPTX report export** (`lib/report-export.js: pptx()`, `GET
/api/scans/:id/export.pptx`, the "Export PPTX" button, the `pptxgenjs`
dependency).

Reason: no bounty platform or client workflow consumes a slide deck; the
markdown/PDF report carries the same findings; it was the only consumer of a
heavy dependency. PDF and HTML export are untouched.

Candidate for a later decision (not removed): the pixel office is decorative
and has no security signal, but it is a deliberate UI feature and removing it
is a product decision, not a correctness one.

## Left to do

1. Run `npm test` on the whole chain (family-scripts-test was just added; the
   suite count should be 520 assertions / 23 files).
2. Add `docs/family-scripts.md` (the design + status vocabulary above is the
   draft) and a README/CHANGELOG entry for the script layer.
3. The UI note cell truncates with an ellipsis; a `title` attribute is a nice
   touch but not required.
4. Optional: a `targetsPerFamily` control in the UI (the API already accepts
   it) for cheaper runs on large endpoint lists.
5. Commit this work and push (the branch `feat/script-library` is merged; this
   is on `main`).

## Files touched in this pass

```
lib/scripts/family-scripts.js      new — 19 declarations, selector, encodings
lib/inject.js                      runProbe drives scripts; per-script rows; encoded retry
server.js                          /api/families/scripts, /api/families/run, scan stage rows, pptx route removed
public/index.html                  Active probe: target URL, Cookie, script rows container
public/app.js                      runProbeFromUi → /api/families/run, renderProbeScripts; pptx button removed
public/app.css                     .probe-script-row styles
tests/family-scripts-test.js       new — 23 assertions
lib/report-export.js               pptx() removed
package.json                       families:test, pptxgenjs removed
```