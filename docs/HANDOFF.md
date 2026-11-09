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
| UI | Payloads → **Active probe** card: target URL or scan, optional Cookie, request budget, targets-per-family, "Run 19 family scripts", 19 status rows rendered live |
| CLI | `npm run inject -- --target …` (existing) now uses the script layer |

## Verified this pass

- `npm test` → **23 suites, 463 assertions, 0 failed**, exit 0.
- `node tests/scripts-test.js` → **43/43, 30/30 templates prove their class**.
- `node tests/family-scripts-test.js` → 19 declarations, selector scoring,
  19/19 proven end-to-end, WAF block page yields `blocked` + 0 findings.
- Live server (`PORT=3131 node server.js`) → `/api/families/scripts` returns 19;
  `/` serves the targets-per-family field; `/app.js` carries the handler change.
- Live UI (browser, lab on :8251): 19 rows rendered, `xss proven` on
  `http://127.0.0.1:8251/xss?q=1` (33 requests, 1 finding), note tooltip reads
  `raw payload reflected unescaped · 1 request(s) · 1 finding(s) · CWE-79 · High`,
  0 console errors.
- Prior live DVWA run (API, security=low, 217 requests) is unchanged in shape:
  `proven`: open_redirect, host_header; `blocked`: xss, sqli, ssti, lfi, xxe,
  crlf, nosqli, deser, jndi; `no-signal`: cmdi, cors; `not-applicable`: ssrf,
  jwt, graphql, proto, cloud_meta, bypass_403.
  Report: `security-reports/family-scripts-dvwa-20260911-092616.json`.

## Fixed this pass: the race family never fired

`tests/scripts-test.js` was 41/2 — `race-condition` reported **0 findings on a
vulnerable endpoint**. Root cause was not the verifier:

- the old template fired 20 `ctx.http()` calls through `Promise.all`;
- instrumenting the lab showed the 20 requests **arriving across 71 ms** while
  the lab's check-then-act window is 40 ms;
- the first request committed, the other 19 correctly got `409`, so the family
  read as a clean negative. It passed only when run in isolation (faster
  connects) — i.e. it was flaky in the worst direction: silently blind.

Fix, in two parts:

1. **`ctx.burst(requests, opts)`** in `lib/scripts/engine.js` — last-byte-sync
   send. Opens a socket per request on raw `node:net`/`node:tls` (not
   `ClientRequest`, which buffers and re-staggers on flush), writes the request
   minus its final byte, then writes that byte on every socket in one synchronous
   pass. Server-side arrival spread: **1.74 ms over 20 peers**. For reference,
   the floor for a bare `net.Socket` write loop on this host is ~5 ms and a
   `ClientRequest` flush staggers at 46 ms. `opts.lastByteSync === false` falls
   back to a gated flush for peers that need a well-formed request.
2. **`race-condition.js` rewritten on `burst()` + a control request.** The
   control sends a fresh value once and must succeed; if it does not, the
   endpoint rejects the request shape and the burst would measure nothing, so
   the script returns without claiming a negative. That also stops a stub that
   answers `200` to everything from reading as a 20/20 race.

Five consecutive `scripts-test.js` runs: `30/30`, stable.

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

1. `npm test` is green; keep it that way before the next push.
2. Optional: the probe note cell is one line with an ellipsis plus a `title`
   tooltip (done). A click-to-expand row would show the full evidence inline
   without a hover.
3. Optional: `targetsPerFamily` is in the UI (done). A per-family override
   (`xss=3,sqli=10`) is the natural next step if large scans need finer control.
4. Optional: `burst()` currently produces one burst per run. A multi-round burst
   (n×concurrency, same value) is the next increment for a target that rate-limits
   a single wide burst.

## Files touched this pass

```
lib/scripts/family-scripts.js      new — 19 declarations, selector, encodings
lib/inject.js                      runProbe drives scripts; per-script rows; encoded retry
lib/scripts/engine.js              new ctx.burst() (last-byte-sync concurrent send)
lib/scripts/templates/race-condition.js  rewritten on burst() + control request
server.js                          /api/families/scripts, /api/families/run, scan stage rows, pptx route removed
public/index.html                  Active probe: targets-per-family field
public/app.js                      renderProbeScripts: title tooltip; targetsPerFamily in payload
public/app.css                     .probe-script-row styles
tests/family-scripts-test.js       new — 23 assertions
tests/scripts-test.js              30/30 templates, race-condition fixed
lib/report-export.js               pptx() removed
package.json                       families:test, pptxgenjs removed
docs/family-scripts.md             new — design, status vocabulary, burst, limits
docs/scripts.md                    ctx.burst row in the context table
README.md / CHANGELOG.md           script-layer + burst entry
```

## Run it

```
PORT=3118 node server.js
```
→ Payloads → Active probe → paste URL + Cookie → "Run 19 family scripts".
A bare URL marks most families `not-applicable` (no parameter shape); a shaped
URL such as `/xss?q=1` is what makes the families applicable.