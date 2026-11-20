# Handoff — proof provenance + repro export (2026-11-20)

**Branch:** `main` · **Gate:** `npm test` EXIT=0 · **104 suites · 1,944 assertions · 0 failures**

Two non-scanning capabilities added, plus the root-cause fix for the
"labels drop before they climb" risk discussed in the prior handoff.

## 1. Proof provenance (the fix)

**Root cause:** experiments carry `detector_version`, but scans stamped the *app*
version (`nexus/0.7.3`) there. An experiment from a superseded (buggy) proof logic
was indistinguishable from one made by the fixed logic, so false-positive precision
was silently inflated and re-running looked like a mysterious regression.

**Fix (reuses the existing field, no new column):**
- Templates declare `proofVersion` (registry passthrough, default 1). The 14
  templates whose proof logic materially changed in the P0-B round are bumped to 2.
- Scan paths now stamp `detector_version = <id>:proof<N>` (`lib/proof-provenance.js`
  `proofIdentity`), at the 3 library-stage sites and the proof-lab run.
- `isStale()` flags an experiment only when its template's proof logic changed
  (`proofVersion >= 2`) and the recorded identity differs. Family/CVE/nuclei
  detectors are not template-tracked and are never flagged. **Stale ≠ false** — it
  means "re-verify before trusting it as a label." Nothing invents a verdict.

**Measured on the office DB:** 59 findings have experiments; **27 are stale**
(security-headers 7, request-smuggling 6, clickjacking 4, cmd-injection 3,
tls-certificate-audit 2, default-creds/open-redirect/exposed-files/ssti/api-auth 1 each).
This is the bounded re-verify queue — the "drop" is now explicit and auditable.

## 2. Repro export (bounty submission value)

`lib/repro.js` + `GET /api/findings/:id/repro` (`?format=md` for markdown) package a
finding + its latest experiment into a replayable recipe: the request (`curl`),
baseline/test/control refs, ordered steps, and retained responses. **Sends nothing.**

Honest about provenance: library-stage experiments retain only the URL + counts, so
the recipe says so and suggests a Proof Lab re-run to capture bodies. Proof-lab
experiments retain responses, so those carry real statuses. Non-GET requests flag
that the body/headers were not stored. No invented headers or bodies.

## Endpoints

```
GET /api/proof/stale                 -> { count, rows:[{findingId, detector, recorded_version, current_version, ...}] }
GET /api/findings/:id/repro          -> { curls, steps, evidence, observed, limitations, markdown }
GET /api/findings/:id/repro?format=md-> text/markdown
```

## Files

```
lib/proof-provenance.js              NEW  proof identity + staleness
lib/repro.js                         NEW  reproduction packaging
lib/scripts/registry.js              MOD  proofVersion passthrough
lib/scripts/templates/*.js           MOD  14 templates proofVersion:2
lib/library-stage.js                 MOD  stamp proof identity (3 sites)
server.js                            MOD  stamp + 2 endpoints
database/db.js                       MOD  findingExperimentRows, latestExperiment
tests/provenance-repro-test.js       NEW  22 assertions
```

## Skipped / honest limits

- No live probes fired; the 27 stale leads still need Proof Lab re-verification,
  which is scope-blocked for the live hosts (empty `scope-targets.json`).
- Repro cannot reconstruct non-GET bodies/headers from library-stage evidence
  (they were never stored); it declares this instead of guessing.
- No UI added for the two endpoints yet (API-first); a stale-queue card and a
  "Copy repro" button are the natural next surface.

## Next

1. Import the authorized program scope, then re-run the 27 stale leads through
   Proof Lab to earn current-identity controls.
2. Surface the stale queue + repro in the Proof console.