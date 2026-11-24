# Handover — funnel implementation, 2026-11-18

**Gate:** `npm test` EXIT=0 · 90 suites · 1,631 assertions · 0 failures

This implements the evaluation's P0/P1 funnel fixes: coverage → verification →
labels, plus CI and the category quick win.

## Structure added

```
lib/net-harvest.js                 headless XHR/fetch endpoint discovery
lib/detector-precision.js          (existing) now fed by trainingLabelRows
database/db.js                     hasExperiment, trainingLabelRows
server.js                          net-harvest stage, triage experiments,
                                   safe library default, precision API source
scripts/backfill-triage-labels.js  dry-run-first label backfill
.github/workflows/ci.yml           Windows + Linux gate with KB cache
public/*                           precision card, net-harvest toggle
tests/net-harvest-test.js          URL rules + real browser pass
```

## 1. Coverage: headless network harvest

- `netHarvestAuto` (default on) runs when the crawl yields <5 endpoints and no
  proxy is configured. `netHarvest:true` forces it.
- Opens up to 3 live pages, records xhr/fetch/document requests, drops static
  assets and challenge paths, scope-gates every URL, caps at 200 requests.
- Additive: a browser failure never removes crawler results.
- Browser-verified against a local fixture: captured `/api/items?id=1` and
  `/api/users?role=admin`, dropped the off-host request.

## 2. Verification: safe library default

- `libraryStage` now defaults to **on** (`body.libraryStage !== false`).
  The existing safe `DEFAULT_TEMPLATES` subset runs; intrusive templates still
  require `libraryIntrusive`.
- UI checkbox already existed and is checked; API default now matches it.

## 3. Labels: one experiment-backed source

- `writeProof` attaches a `stage=triage` experiment when a verdict is refuted or
  manually confirmed eligible and no experiment exists. Informational/duplicate
  rows do **not** become training labels.
- `store.trainingLabelRows()` is the single source for `/api/precision` and the
  library demotion gate.
- `scripts/backfill-triage-labels.js` attached 10 historical refutations.

**Gate after backfill:**

```
labels: 20 / 40   (missing 20)
classes: 15 / 2
hosts: 6 / 2
contexts: 2 / 2
```

Only the label count is missing now. The next 20 labels should come from Proof
Lab runs on the untestable leads, not from more bulk triage.

## 4. Reliability / quick wins

- CI on `ubuntu-latest` + `windows-latest`, Node 22, `npm ci`, KB cache restore,
  `kb:cves` + `cve:catalog`, then `npm test`.
- `Access Control` → `Access control`; registry test asserts case-normalized
  categories.
- Precision card on the Proof page: detector, labels, precision, status.

## Next

1. Run Proof Lab on the five missing-control claims + CVE leads + SSTI #174 to
   produce the remaining 20 experiment-backed labels.
2. Add `ctx.control()` to the top verifiers that still lack a recorded control.
3. Scan-failure diagnosis (32 failed / 28 killed) and retry.
4. Batch undo + keyboard triage; candidate appendix export.