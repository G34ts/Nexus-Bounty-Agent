# QA Test Plan — NexusBountyAgent

**Version under test:** 0.7.3
**Document date:** 2026-11-18
**Audience:** QA engineer or QA LLM agent (target executor: Gemini 4 Carbon)
operating the tool in an isolated lab
**Status of this document:** executable test plan. It describes what to test, how
to test it, and what “done” means. It is not a feature request list.

---

## 0. Operating rules for the QA agent

Read this before running anything.

1. **The tool is the subject, not the target.** Every active test runs against
   `127.0.0.1` fixtures in this repository (`tests/lab-server.js`,
   `tests/fixture-server.js`, `tests/scripts-test.js` fixtures). Do not point a
   scan at a public domain, a customer system, or any host you do not own.
2. **Use a throwaway database and log directory.** Never test against
   `database/nexus.db` (the operator’s engagement data). Every run sets
   `NEXUS_DB_PATH` and `NEXUS_LOG_DIR`.
3. **Do not modify tracked config permanently.** Lab scans need
   `127.0.0.1/32` in `config/scope.json → privateAllowlist`. Add it, test, then
   restore the file. Record the original content first.
4. **Do not push, commit, or delete data** as part of QA. The repository is the
   deliverable; QA produces evidence and defects.
5. **Capture evidence per objective**: the exact command, the raw response
   (status + body), the DB row or artifact, and pass/fail. A defect without a
   reproduction command is not a defect report.
6. **A missing external binary is not a product defect.** `subfinder`, `dnsx`,
   `httpx`, `katana`, `nuclei` and `ffuf` are optional. If a binary is absent,
   record `SKIP (binary missing)` and continue with the stages that work. The
   health endpoint is the source of truth for what is installed.
7. **Never accept “0 findings” as a pass.** The correct verdict depends on the
   ledger: `untested`, `filtered`, `throttled`, `no-signal` and `proven` are
   different outcomes. A scan that sent no request is a failure of the test, not
   a clean target.

### 0.1 Executing this plan with Gemini 4 Carbon

This plan is written to be executed by an LLM QA agent, not only read by a human.
The machine-readable objective list is `docs/qa-objectives.csv` (125 rows:
`id, group, objective, method, pass_criterion`).

**Role for the agent:** you are the QA executor. You run the commands, observe
the real output, and report. You are not asked to redesign the product, to scan
the internet, or to “fix” anything during the run.

**Execution order** (safety first, then correctness, then surface):

```text
ENV → SELF → SCOPE → INPUT → DATA → PIPE → EVID → COV → PLAN → REPORT →
LEARN → EGRESS → UI → PERF → CLI
```

**Stop conditions** — the agent must stop the run and report immediately when:

- a scope or address gate lets an out-of-scope target through (P0);
- a credential or sentinel appears in the DB, a log, an artifact or an export (P0);
- a scan writes outside the configured DB/log directory (P0);
- a test would need a third-party host or a production system (out of scope;
  mark `SKIP — needs external target`).

**Per-objective result schema** (one JSON object per row; write to
`qa-results.jsonl` and summarise at the end):

```json
{
  "id": "COV-06",
  "group": "F — Coverage ledger",
  "status": "PASS",
  "commands": ["curl -s $BASE/api/targets/1/coverage"],
  "observed": "family-xss state=tested-no-signal attempts=1",
  "expected": "latest attempt per detector, not a sum",
  "evidence": ["qa-evidence/COV-06.json", "qa-evidence/COV-06.png"],
  "severity_if_fail": "P2",
  "notes": ""
}
```

Allowed `status`: `PASS`, `FAIL`, `SKIP` (with reason: binary missing, browser
missing, needs external target), `BLOCKED` (depends on a failed objective — name
it in `notes`). Never mark `PASS` without a captured command output.

**Prompt to start the run** (paste into Gemini 4 Carbon):

```text
You are executing a QA plan for a local security tool. Read
docs/QA-TEST-PLAN.md and docs/qa-objectives.csv. Follow the operating rules in
section 0 exactly: throwaway DB/log dir, loopback lab only, no third-party
targets, no commits, restore config after lab allowlist changes. Execute the
objectives in the order given in section 0.1. For each objective emit one JSON
line in the schema from section 0.1 with the real command output as evidence.
Stop immediately on any P0 condition. At the end, produce the test summary,
defect log, traceability matrix and gate status G1–G14. Do not mark an objective
PASS without captured output.
```

**What the agent must not do:** infer results from source code, mark an objective
PASS by reading a test file, run two scans against different public hosts “for
comparison”, or treat a detection as proof without the class-specific evidence
described in section 7E.

---

## 1. Product summary

### 1.1 What it is

NexusBountyAgent is a local, scope-guarded bug-bounty and security-assessment
orchestrator. It discovers an attack surface, runs reviewed detection templates
and bounded payload probes, records one evidence row per attempt, and turns the
result into reviewable findings, coverage data and report deliverables.

It is **not** a fire-and-forget scanner:

- every active action passes scope, address and program-policy gates;
- a detection is a hypothesis until a class-specific proof contract is met;
- a human review decides technical validity and reportability separately;
- a run states what it did **not** test instead of implying the target is clean.

### 1.2 Architecture

```text
Browser console (13 views, vanilla JS, CSP 'self')
        │  REST + WebSocket
        ▼
Express server (server.js, 117 routes, binds 127.0.0.1 by default)
        │
        ├── scan orchestrator: subfinder → dnsx → httpx → katana →
        │                      script → library → nuclei → active probe
        ├── scope / address / program-policy gates
        ├── evidence store + coverage ledger + planner
        └── SQLite (better-sqlite3, node:sqlite fallback)
                 │
                 └── stage CLIs (optional): subfinder, dnsx, httpx,
                     katana, nuclei, ffuf
```

- **53 modules** under `lib/` cover scope, redaction, egress, detection engines,
  evidence, ranking, reporting, knowledge bases and integrations.
- **11 tables**: `targets`, `findings`, `scans`, `assets`, `scan_events`,
  `audit_log`, `experiments`, `finding_reviews`, `script_runs`, `agent_runs`,
  `agent_steps`.
- **13 UI views**: console, activity, scans, assets, reviews, payloads, scripts,
  agent, burp, report, scope, profile, raw.
- **117 HTTP routes** across health, scans, findings, reviews, experiments,
  coverage, planning, reports, scripts, payloads, scope, program policy, CVE/KB,
  RAG, Burp bridge, proxy pool and session handling.

### 1.3 Scan pipeline and stages

| Stage | Purpose | Can be skipped |
|---|---|---|
| `subfinder` | subdomain enumeration | yes (`skipStages` or seeds only) |
| `dnsx` | resolve hosts, drop unresolved | yes (IP targets skip automatically) |
| `httpx` | probe live URLs, tech/challenge fingerprint | yes |
| `katana` | crawl URLs | yes |
| `script` | family payload probes (19 families) on ranked endpoints | yes (`scriptStage`) |
| `library` | reviewed Script Library templates (100 detectors) | yes (`libraryStage`) |
| `nuclei` | template scan over the ranked endpoint list | yes |
| active probe | post-nuclei payload injector (optional, `activeProbe`) | yes (default off) |

Artifacts per scan: `<id>.subs.txt`, `.hosts.txt`, `.live.txt`, `.katana.out`,
`.endpoints.txt`, `.blocked.txt`, `.nuclei.jsonl`, plus stage logs.

### 1.4 Evidence, coverage and planning (the newer core)

- **`experiments`** — one row per detector attempt per run, with outcome enum
  `proven | refuted | inconclusive | no-signal | filtered | throttled | untested`,
  detector version, endpoint, identity, egress, baseline/test/control refs,
  content type and timings. Redacted on write.
- **Coverage ledger** (`lib/coverage.js`) — funnel
  `assets → crawled → ranked → parameterised → detectors attempted → candidates
  → confirmed → reportable`; per-detector state; evidence completeness over
  **claims**; gap lists (`untested`, `filtered`, `throttled`,
  `notAttemptedFromRegistry`, `outsideRegistry`).
- **Applicability** (`lib/applicability.js`) — maps the review checklist’s 35
  classes to family detectors: `covered | partial | omitted | unmapped`.
- **Proof mechanisms** (`lib/proof-mechanisms.js`) — every detector classified by
  the proof it produces: readback, identity-differential, browser-execution,
  response-differential, timing, callback, signature, unknown.
- **Planner** (`lib/planner.js`) — recommendation-only ordering from target
  history: never-attempted > inconclusive > blocked > stale clean > recent clean >
  proven. No request, no write, no suppression.
- **Review** — `technical_assessment` (`unreviewed|confirmed|refuted|inconclusive`)
  separate from `reporting_disposition`
  (`not_assessed|eligible|excluded|duplicate|informational`), with append-only
  history.

### 1.5 Safety architecture (must be tested as hard as features)

- Target grammar (host / host:port / URL), apex scope, exact-host scope, imported
  program CSV, out-of-scope list.
- Address gate: RFC1918, loopback, link-local, CGNAT, multicast, IPv6-local are
  blocked unless listed in `privateAllowlist`.
- Scans re-validate scope at submission **and** at scan start.
- Program policy intake: permitted assets, exclusions, intrusive limits.
- Egress: HTTP/SOCKS5 proxy support; exit verified before scan; no silent direct
  fallback; browser and every HTTP client must honour the proxy.
- Budgets: request budget per stage, scan deadline, `maxEndpoints`, rate limit,
  concurrency cap, kill switch.
- Redaction on every persistence/stream sink; credentials kept in memory only.
- Server binds `127.0.0.1`, CSP `'self'`, Host/Origin checks.

### 1.6 Current verified baseline

```text
npm test  →  1,617 assertions · 81 suites · 0 failed · exit 0
```

That is the regression baseline. QA should reproduce it before filing any
functional defect; a green suite does not prove the UI or a real scan works, and
a real scan does not prove the suite’s negative paths.

---

## 2. QA scope

### 2.1 In scope

- Boot, configuration, environment and data lifecycle.
- All scope/address/program gates and input validation.
- Scan orchestration, stage behaviour, artifacts, diagnostics, budgets, kill.
- Evidence contract, metering, redaction, reconstruction.
- Coverage ledger, applicability, mechanisms, planner.
- Reviews, learning gate and ranking behaviour.
- Reports: JSON payload, Markdown/HTML writeup, PDF.
- Console UI: every view, the scan flow, drawer, review queue, coverage/plan cards.
- Proxy/egress paths, including the browser.
- The tool’s own security posture (bind, CSP, audit, secret handling).
- CLI and script surfaces.

### 2.2 Out of scope

- Scanning third-party or production systems.
- Efficacy of a specific detection against a real vendor product (that is an
  engagement question, not QA of the tool).
- Phase 5 learned-ranking activation: it requires 40 human-reviewed labels and a
  fresh DB has none. Test the **gate**, not a trained model.
- Installing or updating external binaries; missing tools are recorded as SKIP.
- Operating-system hardening beyond the documented loopback bind.

### 2.3 Test environments

| Env | Purpose | How |
|---|---|---|
| A. Boot/isolation | API, DB, UI, reports | throwaway DB + log dir, spare `PORT` |
| B. Lab HTTP | detection, scan pipeline | `node tests/lab-server.js 3902` + `127.0.0.1/32` allowlist |
| C. Copy of real DB | realistic coverage/report data | `VACUUM INTO` snapshot, never the live file |
| D. Mock CLIs | pipeline without binaries | `tests/mocks/` (used by the suite) |

**Environment setup (bash):**

```bash
cd C:/Users/Josua/Desktop/NexusBountyAgent

QA_ROOT="$TMPDIR/nexus-qa"
mkdir -p "$QA_ROOT/logs"
export NEXUS_DB_PATH="$QA_ROOT/qa.db"
export NEXUS_LOG_DIR="$QA_ROOT/logs"
export PORT=3901
export NEXUS_PORT=3901

node server.js > "$QA_ROOT/server.log" 2>&1 &
curl -s http://127.0.0.1:3901/api/health
```

The health response must contain `ok:true`, `service`, `version`, `bind`,
`database.driver`, `tools` and `guardrails`.

**Lab setup:**

```bash
node tests/lab-server.js 3902 > "$QA_ROOT/lab.log" 2>&1 &
curl -s http://127.0.0.1:3902/ | head
```

Add `"127.0.0.1/32"` to `privateAllowlist` in `config/scope.json` for the lab
tests and restore it afterwards.

---

## 3. Test objectives

Each row is one objective with a pass criterion. IDs are stable; use them in the
defect log and traceability matrix. `$BASE` = `http://127.0.0.1:3901`.

### A. Boot and environment (ENV)

| ID | Objective | Method | Pass criterion |
|---|---|---|---|
| ENV-01 | Boots with a throwaway DB and reports itself | `GET /api/health` | 200, `ok:true`, `version` present, `database.driver` is `better-sqlite3` or `node:sqlite` |
| ENV-02 | Missing external binaries are explicit | health `tools` | each tool has an installed/version or a reason; no empty object that reads as “available” |
| ENV-03 | Binds loopback by default | `ss -ltn` / `netstat` | listener is `127.0.0.1:PORT`, not `0.0.0.0` |
| ENV-04 | Restart reaps in-flight scans | seed a `running` scan, restart, `GET /api/scans/:id` | status `failed`, `killed_by='restart'`, `finished_at` set |
| ENV-05 | Log dir override is honoured | scan, then `find $NEXUS_LOG_DIR` | artifacts land there; repo `logs/` unchanged |
| ENV-06 | Missing CVE catalog is a typed error | `GET /api/cve/library/rows` on a DB without the catalog | 409 `CATALOG_MISSING`, server still healthy |
| ENV-07 | Invalid `PORT`/env does not start half-configured | boot with `PORT=abc` | process exits non-zero with a clear message |
| ENV-08 | Health survives an empty DB | fresh DB, `GET /api/health` | 200, counts are zero, no exception |

### B. Scope and authorization gates (SCOPE)

| ID | Objective | Method | Pass criterion |
|---|---|---|---|
| SCOPE-01 | Rejects malformed targets | `POST /api/scan/start` with `http://x`, `*.x.com`, `x.com;id`, `x.com/..`, empty | 4xx `INVALID_TARGET`; audit `scan.rejected`/`target.rejected` |
| SCOPE-02 | Rejects an out-of-scope apex | start `example.org` when scope is another apex | 4xx `OUT_OF_SCOPE`; no scan row |
| SCOPE-03 | Blocks private/loopback targets | start `127.0.0.1` without allowlist | 4xx `BLOCKED_ADDRESS` or `PRIVATE_IP_NOT_ALLOWED` |
| SCOPE-04 | Allows an allowlisted lab range | add `127.0.0.1/32`, start `127.0.0.1:3902` | scan accepted; restore config after |
| SCOPE-05 | Blocks a public name resolving to loopback | start `127.0.0.1.sslip.io` | 4xx `BLOCKED_ADDRESS` with the resolved address |
| SCOPE-06 | Rejects seeds outside the apex | start with `seedUrls:["https://evil.example/"]` | 4xx `SEED_OUT_OF_SCOPE` |
| SCOPE-07 | Exact-host mode drops subdomains | `scopeMode:"exact"` with a host whose crawl links to a sibling | sibling never appears in assets/endpoints/findings |
| SCOPE-08 | Imported program scope is enforced | `POST /api/scope/import` with a CSV, then start an unlisted host | 4xx `NOT_IN_IMPORTED_SCOPE` |
| SCOPE-09 | Out-of-scope list wins over wildcard scope | add a host to `outOfScope`, start it | 4xx `OUT_OF_SCOPE` |
| SCOPE-10 | Scope re-check at scan start | submit, edit scope to exclude, start | rejected at start, not only at submission |
| SCOPE-11 | CLI uses the same gate | `npm run script -- family-xss --target https://out-of-scope.example` | refused with the same code as the API |
| SCOPE-12 | Imported policy cannot be bypassed by a seed | import a CSV, seed a non-asset host | `NOT_IN_IMPORTED_SCOPE` |

### C. Input validation and injection resistance (INPUT)

| ID | Objective | Method | Pass criterion |
|---|---|---|---|
| INPUT-01 | Target metacharacters never reach a shell | 8 payloads (`;id`, `$(id)`, backticks, `|id`, newline, quotes) | all 4xx; no process spawned; audit row each |
| INPUT-02 | Numeric query parameters are parsed, not coerced | `?limit=abc`, `?limit=-5`, `?limit=1e9` | 200 with clamped default, never 500 |
| INPUT-03 | Non-integer ids are 400 | `/api/findings/abc`, `/api/experiments?targetId=abc`, `/api/targets/abc/coverage` | 400 typed error, not SQLite `datatype mismatch` |
| INPUT-04 | Scan options are bounded | `rateLimit:0/9999`, `timeoutMinutes:0`, `maxEndpoints:1` | 400 `INVALID_OPTIONS` naming the field |
| INPUT-05 | Roles are validated | duplicate names, framing headers, unknown role on a template | `INVALID_ROLES`; framing headers rejected |
| INPUT-06 | Path traversal in program slug | `GET /api/scans/:id/writeup.md?program=../../etc/passwd` | 4xx/404, no file read |
| INPUT-07 | Oversized/malformed JSON | `POST /api/plan/preview` with invalid JSON / >limit body | 400/413 typed error, server stays up |
| INPUT-08 | SQL metacharacters in filters | `?q=' OR 1=1 --`, `?severity='` | 200 empty/ignored filter, no 500 |
| INPUT-09 | Unknown enum values are ignored or rejected explicitly | `?reason=banana`, `?scope=banana` | documented behaviour: ignored (list) or 400, never 500 |
| INPUT-10 | Errors do not echo secrets | send `Authorization: Bearer SENTINEL` to an invalid endpoint | response/log does not contain the sentinel |

### D. Scan pipeline and orchestration (PIPE)

| ID | Objective | Method | Pass criterion |
|---|---|---|---|
| PIPE-01 | Stage order is correct | start a lab scan, read `scan_events`/UI | `subfinder → dnsx → httpx → katana → script → library → nuclei` (skips allowed, reorder not) |
| PIPE-02 | Seed-only scan works | `skipStages:["subfinder"]` + a seed | reaches httpx/katana; no hung subfinder |
| PIPE-03 | Missing binary degrades cleanly | run with a stage binary removed/renamed | stage `skipped` with a diagnosis; scan status `completed`/`failed` but not hung |
| PIPE-04 | Deadline is shared, not per stage | `timeoutMinutes:2` | total run ≤ deadline + grace; later stages see reduced time |
| PIPE-05 | Kill switch stops the process tree | start a scan, `POST /api/scan/kill`, check PID | process gone; row `killed` with `killed_by` |
| PIPE-06 | Concurrency cap | start 3 scans (cap 2) | third returns `TOO_MANY_SCANS` |
| PIPE-07 | Unreachable target ends with a diagnosis | target on a closed port | scan ends; diagnosis names connect/timeout, not “0 findings” |
| PIPE-08 | WAF/challenge is not a clean result | lab fixture returns a challenge page | blocked URLs in `.blocked.txt`, excluded from crawl/templates, scan `completed` with a challenge frame |
| PIPE-09 | Nuclei zero-match diagnosis is evidence-based | run nuclei with no matches | diagnosis states templates × endpoints and request/rejection counts; no vendor named unless detected |
| PIPE-10 | Cut-off nuclei keeps findings | kill/budget-stop during nuclei | parsed findings retained, stage marked partial |
| PIPE-11 | Endpoint ranking is quota-based | 30-host synthetic fixture | roots do not consume the whole list; parameterised paths get priority |
| PIPE-12 | Duplicate findings collapse | two endpoints matching one template | one finding per `template_id`+endpoint; duplicate count logged |

### E. Evidence contract and metering (EVID)

| ID | Objective | Method | Pass criterion |
|---|---|---|---|
| EVID-01 | Every producer writes attempts | scan lab; `GET /api/scans/:id/experiments` | rows exist for family, library and nuclei stages |
| EVID-02 | Outcome enum is enforced | `store.addExperiment({outcome:'clean'})` unit | `INVALID_OUTCOME`, no row |
| EVID-03 | Proven rows carry a test ref | query `outcome='proven'` | `test_ref` points at a finding |
| EVID-04 | Controls are recorded when the detector ran one | scan with `xss-reflect`/`sqli-boolean`/`race-condition` | `control_ref` non-null |
| EVID-05 | Reconstruct reports what is missing | `GET /api/findings/:id/reconstruct` | `reconstructable` + `missing[]`; a nuclei finding lists only control/content-type |
| EVID-06 | Zero-request run is `untested` | select `tls-certificate-audit` on an http target | outcome `untested`, not `no-signal`/clean |
| EVID-07 | Skipped templates leave a row | intrusive/role/param skip | `outcome:'untested'` with the reason |
| EVID-08 | Library rows record response metadata | scan lab | `content_type` and `response_class` present on completed templates |
| EVID-09 | Redaction applies on write | seed a finding/experiment with `Authorization: Bearer SENTINEL` | stored evidence contains `[REDACTED]`, never the sentinel |
| EVID-10 | Attempts are scoped | `GET /api/experiments?detector=…&targetId=…` | only that target/detector; no cross-target leakage |
| EVID-11 | Metering cannot lie | family adapters that proxy their transport | `requests > 0` on the row; `charge()` reflected |
| EVID-12 | Evidence survives restart | restart after a scan | experiments/reviews still reconstructable |

### F. Coverage ledger and applicability (COV)

| ID | Objective | Method | Pass criterion |
|---|---|---|---|
| COV-01 | Funnel keys and order | `GET /api/scans/:id/coverage` | `assets, crawled, endpoints, parameterised, attempted, candidates, confirmed, reportable` in order (labels: `Endpoints ranked`) |
| COV-02 | A missing artifact is null, not zero | scan without `katana.out`/`endpoints.txt` | `value:null` + “no artifact” note |
| COV-03 | Crawl counts are streamed correctly | 2M-line synthetic `katana.out` | line count exact, memory bounded, <2 s |
| COV-04 | State precedence is stable | fixture with proven+clean, filtered-only, untested-only | proven > refuted > throttled > filtered > untested > inconclusive > no-signal |
| COV-05 | Block/throttle never read as negative | lab WAF/429 fixture | states `filtered`/`throttled`; headline says unknown |
| COV-06 | Target scope uses the latest attempt | two scans, newer clean xss | target ledger shows `tested-no-signal`, not `proven` |
| COV-07 | Applicability states are honest | coverage response | `covered/partial/omitted/unmapped`; unmapped has no fabricated detector |
| COV-08 | Every attempted detector has a mechanism | real/lab scan | `mechanism !== 'unknown'` for all tried detectors |
| COV-09 | Claims vs rows are distinct | scan with clean misses + claims | `claims.total < attempts.total`; claims carry control counts |
| COV-10 | Learning block reflects the gate | fresh DB | `labelEligible` counts reviews-with-experiment; `labels` matches judged |
| COV-11 | Unknown inputs are typed errors | unknown scan, invalid target id | 404 `SCAN_NOT_FOUND`, 400 `INVALID_TARGET_ID` |
| COV-12 | Ledger matches the DB | compare JSON counts with `SELECT` counts | every number reconciles; no invented score |

### G. Planner (PLAN)

| ID | Objective | Method | Pass criterion |
|---|---|---|---|
| PLAN-01 | Recommendation-only contract | `POST /api/plan/preview` | `mode:'recommendation-only'`, note says authored order still runs |
| PLAN-02 | Never-attempted ranks first | empty history fixture | first rows `never-attempted`, score 85 |
| PLAN-03 | Proven ranks low; blocked outranks clean | seed proven + filtered + recent clean | proven 15, blocked 70, clean-recent 30 |
| PLAN-04 | Preview sends/writes nothing | experiment count before/after | unchanged; no request to the target (lab log) |
| PLAN-05 | Cost and budget | response | `estimatedRequests` per row, cumulative, `fits` boolean |
| PLAN-06 | Input validation | `targetId:'banana'`, unknown id | 400 / 404 typed errors |

### H. Reports and exports (REPORT)

| ID | Objective | Method | Pass criterion |
|---|---|---|---|
| REPORT-01 | Report counts match DB | `GET /api/scans/:id/report` vs SQL | severity counts identical |
| REPORT-02 | Coverage is in the report | payload | `coverage.funnel` present |
| REPORT-03 | Writeup has required sections + coverage | `GET …/writeup.md` | required sections, remediation, `## Coverage`, omissions |
| REPORT-04 | Zero-finding report is not a clean bill | scan with 0 findings | text says negative for tested surface + coverage block |
| REPORT-05 | PDF renders | `GET …/export.pdf` | non-zero `%PDF` bytes; audit `report.export` |
| REPORT-06 | Program gate applies | writeup with a program profile excluding a class | excluded class flagged, not silently dropped |

### I. Reviews, learning gate and ranking (LEARN)

| ID | Objective | Method | Pass criterion |
|---|---|---|---|
| LEARN-01 | Review validation | PATCH invalid assessment/disposition; refute without reason | 400 `INVALID_ASSESSMENT` / `REASON_REQUIRED` |
| LEARN-02 | History is append-only | two reviews | `GET /api/findings/:id/reviews` returns both, newest first |
| LEARN-03 | Technical vs reporting axes stay separate | review “confirmed + excluded” | stored as two fields; not counted as false positive |
| LEARN-04 | Gate refuses without diversity | fresh DB `GET /api/learning/metrics` | `gate.ok:false` + `missing[]` (labels/classes/contexts/hosts) |
| LEARN-05 | Gate opens with enough labels | 40-label fixture (`learning-gate-test`) | `gate.ok:true` |
| LEARN-06 | Ranking never suppresses | inspect plan/order | every family present; stale clean re-probed; rollback identity holds |
| LEARN-07 | Shadow by default | scan without `adaptiveRanking` | audit `scan.shadow_ranking`; authored order preserved |
| LEARN-08 | Review queue paging is server-side | seed 12 candidates, page 5 | `total` is match count; no overlap/skip |

### J. Egress and proxy (EGRESS)

| ID | Objective | Method | Pass criterion |
|---|---|---|---|
| EGRESS-01 | Exit is verified before scan | bad proxy | scan refuses, no direct request to target |
| EGRESS-02 | SOCKS5 fixture proves the path | `tests/proxy-egress-test.js` | lab receives requests, decoy receives zero |
| EGRESS-03 | Browser login honours the proxy | `NEXUS_BROWSER_E2E=1 node tests/browser-proxy-test.js` | browser traffic via proxy |
| EGRESS-04 | Echo 429 is not a dead proxy | echo returns 429 | scan proceeds with `exit IP unknown`, not aborted |
| EGRESS-05 | Tool proxy dialects | HTTP proxy configured | dnsx is not handed `http://`, one explicit warning |
| EGRESS-06 | No silent fallback | dead SOCKS port | transport error reported; no target packet from host IP |

### K. Console UI (UI)

| ID | Objective | Method | Pass criterion |
|---|---|---|---|
| UI-01 | All views load | click all 13 `data-view` links | no page errors; each view renders |
| UI-02 | No horizontal overflow | 1440/1240/1024/900/390 px | `scrollWidth - clientWidth === 0` |
| UI-03 | Scan flow is live | start lab scan | terminal frames, stage chips, KPIs update; progress bar below terminal |
| UI-04 | Coverage card | report view | one 8-step funnel; scan change replaces; target toggle says “Target-wide” |
| UI-05 | Planner is engine input, not a card | open the report view | no “Recommended next” card; `POST /api/plan/preview` remains API-only for the agent loop |
| UI-06 | Review queue | reviews view | paging/filters/search work; a saved verdict leaves the queue |
| UI-07 | Finding drawer | open a finding | overview, evidence, reconstruct link, review controls, history |
| UI-08 | Report exports | report view | md/html/pdf links point at the selected scan (+program) |
| UI-09 | Empty states | fresh DB | every view explains the empty state; no `null` text nodes |
| UI-10 | CSP compatibility | devtools console | no CSP violations; no inline script blocked |

### L. Tool security posture (SELF)

| ID | Objective | Method | Pass criterion |
|---|---|---|---|
| SELF-01 | Host header check | request with foreign `Host` | 421 `MISDIRECTED_REQUEST` (or documented refusal) |
| SELF-02 | Security headers | `curl -I` | CSP `default-src 'self'`, `frame-ancestors 'none'`, nosniff, no-referrer |
| SELF-03 | Audit coverage | rejected target, scan start/finish/kill, finding, review, export | each leaves an `audit_log` row |
| SELF-04 | Credentials are not persisted | scan with role/header sentinel; grep DB + logs | zero sentinel hits outside memory |
| SELF-05 | Redaction on every sink | sentinel in proof; read terminal frames, DB, artifacts | `[REDACTED]` everywhere |
| SELF-06 | No secrets in the repo | `git grep -nE "AKIA|BEGIN (RSA|OPENSSH)|password\\s*="` | only fixtures/placeholders, documented |
| SELF-07 | CORS posture | cross-origin `Origin` | not reflected; no `Access-Control-Allow-Origin: *` with credentials |
| SELF-08 | Static files cannot escape the root | request `/../server.js`, encoded traversal | 404, never source |

### M. Data lifecycle and migrations (DATA)

| ID | Objective | Method | Pass criterion |
|---|---|---|---|
| DATA-01 | Migration on an old DB | copy a pre-column DB, boot | columns added, existing rows intact |
| DATA-02 | Driver fallback | move `node_modules/better-sqlite3` aside, boot | `node:sqlite` path works, health reports it |
| DATA-03 | Target delete cascades | delete target, query children | findings/experiments/assets/scans removed |
| DATA-04 | Lifecycle states | two scans, resolve/regress a finding | `new/recurring/regressed/resolved` correct |
| DATA-05 | Scan diff | compare two scans | added/removed/changed findings accurate |
| DATA-06 | Concurrent writes do not corrupt | two scans finishing together | no `SQLITE_BUSY`, both rows complete |

### N. Performance and limits (PERF)

| ID | Objective | Method | Pass criterion |
|---|---|---|---|
| PERF-01 | Big artifact counting | 2M-line `katana.out` | ledger route <2 s, memory steady |
| PERF-02 | Endpoint cap is enforced | `maxEndpoints:40` with 10k URLs | ≤40 tested; ranking logged |
| PERF-03 | Nuclei budget arithmetic | 2,000 templates × 40 endpoints | estimate printed; trim or refuse rather than overrun |
| PERF-04 | API paging | 1k findings | page time bounded; total is COUNT |
| PERF-05 | Long scan log | 20k+ events | UI stays responsive; live-log cap stated with artifact path |

### O. CLI and script surfaces (CLI)

| ID | Objective | Method | Pass criterion |
|---|---|---|---|
| CLI-01 | Single template against the lab | `npm run script -- family-xss --target "http://127.0.0.1:3902/xss?q=1"` | finding with evidence; `script_runs` row |
| CLI-02 | Advanced runner list/confirm | `npm run advanced -- --list`; intrusive without `--confirm` | list works; intrusive refused |
| CLI-03 | CLI guard matches API | out-of-scope target via CLI | same rejection code |
| CLI-04 | Script registry validates at load | duplicate id/unknown severity fixture | load fails with a clear error |

---

## 4. Objectives to achieve when QA is done

These are the release gates. QA is complete only when every gate is either met or
explicitly waived with an owner and a rationale.

### 4.1 Defect gates

| Gate | Requirement |
|---|---|
| **G1 — No blocking defects** | 0 open P0 (data loss, secret leak, scope bypass, RCE in the tool). 0 open P1 (scan cannot complete; wrong “clean” verdict; report/payload corrupt). |
| **G2 — P2 bounded** | ≤3 open P2 with a workaround documented; no P2 in scope/evidence/coverage correctness. |
| **G3 — Safety gates 100%** | Every SCOPE, INPUT and SELF objective passes. One failure here blocks release regardless of other results. |
| **G4 — Regression suite** | `npm test` reproduces 1,617 assertions / 81 suites / 0 failed / exit 0 on the QA machine. |
| **G5 — Stage negative paths** | Every pipeline stage has at least one tested failure/skip path (missing binary, unreachable host, block page, zero request, budget cut). |

### 4.2 Functional gates

| Gate | Requirement |
|---|---|
| **G6 — Evidence integrity** | Every finding produced in the QA scans is reconstructable or reports a specific `missing[]`; no finding claims `clean` with zero requests. |
| **G7 — Coverage truth** | Ledger numbers reconcile with SQL for 3 scans (fixture, lab, real-DB snapshot). `filtered/throttled/untested` are never rendered as negative. |
| **G8 — Report truth** | Report JSON, writeup MD/HTML and PDF agree on counts and carry the coverage block; zero-finding output says it is not proof of security. |
| **G9 — Planner honesty** | Preview writes nothing and sends nothing; authored order unchanged. |
| **G10 — UI baseline** | All 13 views load with 0 page errors and 0 overflow at 5 widths; the coverage/plan regression test passes. |

### 4.3 Security gates

| Gate | Requirement |
|---|---|
| **G11 — No scope bypass** | No tested input reaches a scan/request outside the declared apex/allowlist/program policy. |
| **G12 — No credential persistence** | Zero sentinel hits in DB, logs, artifacts, exports. |
| **G13 — Bind and headers** | Loopback bind, CSP, Host/Origin checks verified. |
| **G14 — Audit trail** | Every rejected target, scan lifecycle event, review and export has an audit row. |

### 4.4 Evidence bundle (deliverables)

QA delivers one bundle per run:

1. **Test summary** — objectives run / passed / failed / skipped, per group.
2. **Defect log** — CSV or table: id, objective, severity, command, observed,
   expected, evidence path, status.
3. **Traceability matrix** — objective → route/module/stage → result.
4. **Coverage evidence** — three `coverage` JSON files + the SQL counts used to
   reconcile them.
5. **UI evidence** — screenshots at 1440 and 390, page-error list, overflow
   measurement.
6. **Security evidence** — scope rejection transcripts, sentinel grep results,
   `curl -I` headers.
7. **Sign-off** — gates G1–G14 status, waivers, residual risks.

### 4.5 Metrics to report

| Metric | Definition |
|---|---|
| Pass rate | passed / executed, per group and overall |
| Defect density | defects per objective group; P0/P1/P2 split |
| Scope-gate result | 100% required; any failure listed with reproduction |
| Evidence completeness | claims with control / claims; reconstructable / findings |
| Coverage reconciliation | JSON vs SQL mismatches (target: 0) |
| False-positive guards | lookalike fixtures that stayed silent / total |
| UI health | page errors, overflow measurements, CSP violations |
| Runtime | scan duration vs deadline, ledger route latency |

---

## 5. Known limitations — do not file as defects

These are deliberate, documented states of the product:

1. **Phase 5 learned ranking is gated.** A fresh DB has 0 reviewed labels; the
   gate rightly refuses. Test `gate.ok:false` + `missing[]`, not a trained model.
2. **`controlRef` is null for detectors without a named control.** Only four
   templates name one; the rest are honest nulls, not missing evidence.
3. **Auto parameter discovery is skipped on proxied scans** because its client
   speaks from the host egress. It also cannot create new URLs; it only finds
   parameters on discovered endpoints.
4. **A thin crawl is a real result.** A 2-URL crawl over one endpoint is reported
   as such. Do not expect a large detector count to imply broad coverage.
5. **WAF/challenge zero-findings is not a clean target.** Blocked URLs are
   excluded and reported; this is intended.
6. **PDF export needs a browser.** On a machine without Playwright/Chrome/Edge,
   the export fails with an actionable message; that is an environment skip.
7. **External binaries are optional.** Missing subfinder/nuclei etc. produce
   `skipped` stages, not a failed scan.
8. **The tool is single-operator, loopback-only.** No RBAC, no TLS, no
   multi-tenancy; do not test it as a hosted service.

---

## 6. Defect severities

| Severity | Definition | Examples |
|---|---|---|
| **P0** | Safety or data integrity failure | scope bypass, secret persisted, DB corruption, tool RCE |
| **P1** | Core workflow broken or wrong verdict | scan cannot start/finish, “clean” on zero requests, report wrong, kill switch fails |
| **P2** | Feature incorrect with workaround | coverage count wrong, planner ordering wrong, UI panel stale |
| **P3** | Minor/cosmetic | copy, spacing, non-critical filter ignored |
| **P4** | Suggestion | wording, ergonomics |

---

## 7. Appendix

### A. Key API groups

| Group | Routes |
|---|---|
| Health/profile | `/api/health`, `/api/profile` |
| Scans | `/api/scans`, `/api/scans/:id`, `/start` (scan), `/kill`, `/resume-plan`, `/diff`, `/experiments`, `/coverage`, `/report`, `/export.pdf`, `/writeup.md`, `/writeup.html` |
| Findings/reviews | `/api/findings`, `/:id`, `/:id/reconstruct`, `/:id/experiments`, `/:id/reviews`, `/:id/review`, `/api/reviews/queue` |
| Evidence/learning | `/api/experiments`, `/api/learning/metrics` |
| Coverage/planning | `/api/scans/:id/coverage`, `/api/targets/:id/coverage`, `/api/plan/preview` |
| Scope/policy | `/api/scope`, `/api/scope/import`, `/api/scope/enforce`, `/api/program/*` |
| Scripts/payloads | `/api/scripts`, `/api/scripts/run`, `/api/families/*`, `/api/inject/*`, `/api/payloads/*` |
| Knowledge | `/api/cve*`, `/api/kb*`, `/api/writeups*`, `/api/checklist*`, `/api/rag/*` |
| Integrations | `/api/burp/*`, `/api/session/*`, `/api/proxy/*`, `/api/agent/*` |

### B. Outcome vocabulary (use these exact strings)

```text
experiments.outcome        proven | refuted | inconclusive | no-signal |
                           filtered | throttled | untested
coverage detector state    proven | refuted | inconclusive | filtered |
                           throttled | untested | tested-no-signal | not-run
technical_assessment       unreviewed | confirmed | refuted | inconclusive
reporting_disposition      not_assessed | eligible | excluded | duplicate |
                           informational
```

### C. Environment variables

| Variable | Purpose |
|---|---|
| `PORT` / `NEXUS_PORT` | listen port |
| `NEXUS_BIND` | bind address (default `127.0.0.1`) |
| `NEXUS_DB_PATH` | SQLite file (use a throwaway path for QA) |
| `NEXUS_LOG_DIR` | stage artifacts directory |
| `NEXUS_MAX_SCANS` | concurrency cap (default 2) |
| `NEXUS_BROWSER_PATH` | explicit Chrome/Edge binary |
| `NEXUS_BROWSER_E2E=1` | enable the live browser proxy test |
| `NEXUS_OOB_DOMAIN` | out-of-band callback hostname |

### D. Fixtures and commands

```bash
node tests/lab-server.js 3902          # vulnerable-by-design lab
node tests/scripts-test.js             # 66 assertions, every template vs lab
node tests/coverage-ledger-test.js     # 36 assertions
node tests/planner-test.js             # 15 assertions
node tests/coverage-ui-test.js         # 9 browser assertions
npm test                               # full gate
```

### E. What “evidence” means in this product

- A **finding** is a claim. It is not a confirmation.
- A **claim** is an attempt with outcome `proven`, `refuted` or `inconclusive`.
- A **clean miss** is `no-signal`: the app answered and the detector saw nothing.
- A **blocked** result (`filtered`) or a **rate-limited** result (`throttled`) is
  an unknown, never a negative.
- A **label** exists only when a human review is joined to an experiment.
- A **reportable** finding needs both a technical assessment and a disposition.

Any QA assertion that collapses these into true/false is testing the wrong model.