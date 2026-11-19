# Handoff — continue on the other endpoint

**Repo:** `https://github.com/G34ts/Nexus-Bounty-Agent`
**Branch:** `main` · **HEAD:** `b22ed2d` · remote verified in sync
**Gate:** `npm test` EXIT=0 · 90 suites · 1,631 assertions · 0 failures
**Runtime used:** Windows 11, git-bash, Node v24.22.1, better-sqlite3, Edge/Chromium via Playwright fallback.

This is the single continuation note. It supersedes the older scattered handoffs
for “what to do next.” Read this first, pull, run the gate, then take the queue.

---

## 1. Pull and verify

```bash
git clone https://github.com/G34ts/Nexus-Bounty-Agent.git
cd Nexus-BountyAgent
git checkout main
git pull --ff-only origin main
npm ci
npm run kb:cves        # fresh clone: derived index is gitignored
npm run cve:catalog
npm test
git ls-remote origin refs/heads/main   # expect b22ed2d…
```

If `kb-test` is red on a fresh checkout, it is almost always the stale/missing
derived index. Rebuild first; do not edit the assertion.

---

## 2. Current state (measured)

| Metric | Value |
|---|---:|
| findings | 175 |
| candidates | 0 |
| verified + eligible (reportable) | **0** |
| verified + informational | 16 |
| refuted | 16 |
| untestable | 143 |
| reviews | 175 |
| experiment-backed training labels | **20 / 40** |
| classes / hosts / contexts | 15 / 6 / 2 (all satisfied) |
| gate missing | **20 more labels** |
| experiments | 1,877 (49 proven) |
| scans | 155 (95 completed, 32 failed, 28 killed) |
| assets | 715 (667 endpoint, 22 URL) |
| templates / families | 100 / 19 |
| templates without `ctx.control()` | 73 |

The queue is drained. The bottleneck is **verification yield and labels**, not
detection breadth. Do not add more scanners before closing the leads below.

---

## 3. Priority queue

### P0-A — Produce the next 20 labels with Proof Lab

Run these untestable leads through `POST /api/proof/:id/run`, inspect the
baseline/test/control diff, then record a verdict. A control-linked run permits
`verified` without `manual-confirmation`; a refutation attaches a triage
experiment automatically.

| IDs | Class | Target |
|---|---|---|
| #87, #89 | host-header injection | looker.wolt.com, brand-insights.wolt.com |
| #146, #149 | request smuggling (CL.TE) | www.bybit.com, testnet.bybit.com |
| #173 | command injection (`host`) | www.bumble.com |
| #174 | SSTI (`name`) | www.bumble.com |
| #93, #94, #95 | CVE-2022-40624 (pfBlockerNG) | *.util.wolt.com |
| #100 | CVE-2022-44727 (PrestaShop SQLi) | crypto.com |
| #123 | CVE-2026-33032 (Nginx UI) | rpc.testnet.arc.network |
| #108, #110, #116, #121, #150 | rate-limit (weak signal) | crypto/deriv/arc/bybit |

Example:

```bash
curl -s -X POST http://127.0.0.1:3000/api/proof/173/run \
  -H 'content-type: application/json' \
  -d '{"templateId":"cmd-injection","params":{"path":"/","param":"host"},"confirm":true}'
```

Then verdict:

```bash
curl -s -X POST http://127.0.0.1:3000/api/findings/173/proof \
  -H 'content-type: application/json' \
  -d '{"state":"verified"}'        # only if the run attached a control_ref
# or {"state":"refuted","reason_code":"reflection-not-execution","reason":"…"}
```

**Acceptance:** 20 more experiment-backed labels; gate `ok:true`; no
`verified+eligible` without a control or explicit `manual-confirmation`.
These 16 leads may yield fewer than 20 labels if some stay inconclusive — run
new safe-library scans on in-scope targets to make up the difference.

### P0-B — Control coverage

73 templates never call `ctx.control()`, so their experiments lack a
`control_ref` and the control contract forces manual confirmation. Add explicit
negative controls to the highest-value verifiers first:

`cmd-injection`, `ssti`, `sqli-error`, `sqli-boolean`, `open-redirect`,
`host-header-injection`, `idor-numeric`, `default-creds`, `api-auth-missing`,
`exposed-files`, `cors-misconfig`, `clickjacking`, `security-headers`,
`tls-certificate-audit`, `rate-limit-login`, `request-smuggling`,
`ssrf-internal`, `lfi-traversal`, `xxe`, `nosql-injection`.

Each needs a lab fixture + hardened sibling + zero-finding control in
`tests/scripts-test.js`. **Acceptance:** the top 20 emit a `control_ref`.

### P1 — Reliability and workflow

1. **Scan-failure diagnosis.** 32 failed + 28 killed scans. Add a reason table
   (timeout, missing tool, scope, WAF, restart) and a retry path. Surface it in
   the Scans view.
2. **Batch undo + keyboard triage.** Bulk refute is one audit row today; add a
   one-click revert and `j/k` navigation + `v/r/u` verdict keys.
3. **Candidate appendix export.** Reports are empty until triage; add a separate
   “withheld candidates” export so an empty report is not the only output.
4. **Demotion review UI.** Precision card exists; before a ≥10-label demotion
   changes a scan, require an explicit override and audit it.

### P2 — Technique expansion (only after P0)

OAuth/OIDC flow abuse, GraphQL deep exploitation (suggestions/alias batching),
advanced cache poisoning/deception, multi-pass parser differentials, roles/BOLA
matrix UI, WAF encoding ladder, candidate aging. Mobile/cloud/CI/CD belong in
separate modules, not the web pipeline.

---

## 4. Traps that cost time (read before editing)

1. **WAF classifier suppression.** `lib/waf-block.js` treats bodies like
   `{"error":"forbidden"}`, `"blocked"`, `"access denied"` as a block page and
   suppresses the finding. Lab fixtures use `400` with a neutral body
   (`{"error":"role not permitted"}`), never “forbidden”.
2. **`node -e` in this shell.** Multi-line `node -e` can fail with
   `stdin is not a tty`. Write a scratch `.js` file and run it with
   `NODE_PATH=…/node_modules node file.js`.
3. **CRLF checkout.** The `patch` tool can inject 2–4 spaces of indentation.
   Prefer exact-string replacement; always `node --check`.
4. **Fresh-clone KB cache.** `config/.cache` is gitignored; `kb-test` fails until
   `npm run kb:cves && npm run cve:catalog`. CI now does this.
5. **Lab only.** Fixtures bind `127.0.0.1` / `.invalid`. Use
   `NEXUS_PRIVATE_ALLOWLIST=127.0.0.1/32` for local scans; never point tests at
   the operator’s real DB or public targets.
6. **Labels need experiments.** A review alone is not a training label.
   `ranking.labels()` joins reviews to experiments; precision now uses the same
   `trainingLabelRows()`. Do not “fix” the gate by counting opinions.
7. **Category casing.** Fixed (`Access control`), with a registry guard. Keep
   new templates lowercase-consistent.
8. **No OpenAPI.** Explicitly excluded by the operator. Do not reintroduce it.

---

## 5. Do not

- Do not add more scanners without a proof path.
- Do not lower the 40-label / 2-context gate.
- Do not train on lab artifacts, duplicates, or unreviewed candidates.
- Do not mark `verified + eligible` without a control or explicit manual override.
- Do not force-push `main`; if rejected, `git pull --rebase`, retest, push.

---

## 6. File map

```
lib/net-harvest.js               headless endpoint discovery (new)
lib/detector-precision.js        precision + demotion gate
lib/proof-gate.js                reportability rules
lib/ranking.js                   P4/P5 ranking + label gate
lib/library-stage.js             safe subset + demotion filter
database/db.js                   proof_state, trainingLabelRows, hasExperiment
server.js                        proof routes, batch, harvest stage, defaults
scripts/triage-candidates.js     dry-run-first bulk triage
scripts/backfill-triage-labels.js dry-run-first label backfill
tests/net-harvest-test.js        harvest contract + browser pass
tests/proof-gate-test.js         proof/batch/control/labels
tests/precision-test.js          demotion threshold
.github/workflows/ci.yml         Windows + Linux gate
docs/EVALUATION-2026-11-18.md    full evaluation + scores
```

---

## 7. First hour on the other endpoint

1. Pull, `npm ci`, rebuild KB, `npm test` (expect 90/1,631 green).
2. Start the server, open Proof → Untestable, confirm the 16 leads above.
3. Run Proof Lab on #173 and #174 (Bumble) first — highest chance of a real
   control-linked verdict.
4. Record verdicts; recheck `/api/learning/metrics` gate.
5. If labels < 40, run a safe-library scan on an in-scope target with
   `netHarvestAuto` on and triage the new candidates.
6. Commit + push with the gate green; report the pushed hash.