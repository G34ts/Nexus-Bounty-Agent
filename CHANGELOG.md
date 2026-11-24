# Changelog

All notable changes to NEXUS-BOUNTY. Versions follow SemVer; patch releases
carry backwards-compatible feature additions or fixes that do not change an
existing contract.

## [Unreleased]

### Added

- **A read-only MCP bridge for ARTEX.** `POST /mcp` (JSON-RPC 2.0 over Streamable HTTP) exposes five tools: `nexus_scan_list`, `nexus_findings`, `nexus_scan_coverage`, `nexus_scan_candidates` and `nexus_reconstruct`. Bearer auth (`ARTEX_BRIDGE_TOKEN`), timing-safe compare, per-initialize sessions, a 256 KB body cap, tool allowlist and audit rows. `GET /api/artex/status` and `GET /api/artex/test` feed a new **ARTEX** sidebar page with setup steps, bridge state, tool schemas, live coverage/finding previews, in-memory call history and a link to the operator manual (`public/artex.html`, source `docs/ARTEX.md`). No scan is started and no review is written by the bridge; `nexus_start_scan` and `nexus_review` are deliberately absent until discovery is fixed and ARTEX approvals can wrap writes.
- **`tests/mcp-bridge-test.js`** (28 assertions): protocol unit tests plus a booted server with a seeded DB, covering auth, session refusal, the five tools, the attempt-vs-review conflict, unknown ids, the 413 body cap and token non-disclosure. The ARTEX operator page and `docs/ARTEX.md` now include a first-task tutorial and LLM/agent-visibility checklist.

- **The post-nuclei probe pass never received the mined injectable surface.** `runProbeStage` folds `surface.points` into its target list (that is what lets a body-json, x-www-form-urlencoded, GraphQL-variable or path-id parameter be probed at all), and the script-stage call site passed `surface: scan.surface || null` while `runActiveProbeStage` - the `activeProbe` opt-in pass that runs when the script stage did *not* - omitted it. `options.surface` is never assigned anywhere, so the stage's own `surface || options.surface` fallback was dead too. On a measured artifact that is 29 body-json points mined and none of them probed, which is exactly the defect the existing comment describes. `tests/body-inject-test.js` asserted the *pattern* `/surface: scan\.surface/` rather than the call site, so it passed with the second call site missing; it now inspects each `runProbeStage({...})` block and fails when any one of them drops the surface.
- **An MCP session outlived its TTL, and the reconciliation verdict depended on row order.** Two defects, both in code that reported success:
  - `lib/mcp-bridge.js` called `prune()` only on `initialize` and `status()`, so the request path never enforced `SESSION_TTL_MS`: a client that stopped calling kept a usable session indefinitely (measured: still HTTP 200 after 60 minutes against a 30-minute TTL), and an abandoned bridge token stayed live. A session past the cutoff is now dropped and refused (HTTP 400, "session expired; initialize again") so the client re-initializes, while a session that keeps calling is never reaped underneath its client. `tests/mcp-bridge-test.js` pins both directions plus the two `notifications/*` 202 paths, which had no coverage.
  - `lib/artex-client.js` `reconcileFindings()` decided the conflict from `hits[0]`, the first Nexus row on the identity key. Two rows on one key is the normal cross-scan case (one per fingerprint per scan), so the same input reported `conflicts: 0` when a confirmed row preceded a refuted one and `conflicts: 1` when the order was reversed - ARTEX could re-file a finding Nexus had already refuted and the screen said "aligned". Every row on the key is now considered, the note names the refused row rather than the reportable one, and `nexusIds` lists them all.
### Fixed

- **The ARTEX page inherited the agent rail and its action grid.** `agent-grid` gave setup a 360px column next to a 739px bridge card, and `multi-row` stretched a lone button across the card. The page now uses `.artex-grid` (two equal peer columns, one below 980px) and `.artex-actions` (content-sized buttons); the undefined `--panel-2` surface on tool rows and code blocks is replaced with `--card-2`, and the select arrow is no longer dark navy on a dark control. `tests/artex-ui-test.js` (9 assertions) pins the two-column layout, equal card widths, content-sized buttons, no overflow and the narrow single-column fallback.
- **RAG ranked any-token matches over the sentence being searched for.** A multi-word query now requires every token first and falls back to any-token only when the strict pass is empty, so a generic file repeating one word no longer crowds out `README.md` / `server.js`. Pinned by `tests/rag-test.js`.
- **The suite count in this file was stale.** `npm test` is now **127 chained suites / 2,650 assertions**, 0 failures.

- **Discovery had no memory and no host pacing.** `lib/js-cache.js` caches routes per URL + access scope + parser version, sends `If-None-Match` / `If-Modified-Since`, reuses cached routes on 304 (re-applying the current scope) and falls back on any cache failure; entries expire and the directory is pruned. `lib/host-pacer.js` shares a bounded cooldown per host/context across JS mining and the library verifier, honouring `Retry-After` up to a cap while keeping a 403 as an authorisation answer rather than a pause. External CLI tools are not claimed to be paced by either.

- **Discovery counted requests after dispatch instead of budgeting before it.** `lib/budget.js` is a reserve-first budget over requests, bytes and the scan deadline. JS mining now charges every page, bundle and redirect hop, checks the source cap before fetching the next bundle (a 12-cap could read 13), and streams response bodies so the 6 MB per-response limit cancels the read instead of measuring it after `res.text()`. Counters are separate: pages, bundles, maps, requests, bytes, with a budget snapshot on the result. The library no longer hands 4 requests to a run with 1 left (`allocatePerRun`), and a zero remainder stops before calling the engine.
- **Discovery fetches used host checks and automatic redirects.** A same-host URL can still violate a path restriction or leave the imported scope through a 302. JS mining now applies the scan's full URL gate before every page, bundle, map and redirect hop, follows redirects manually with a 5-hop cap, refuses non-http(s) locations, and resolves extracted routes against the verified final URL. Tests cover the allowed response, an excluded same-host path, an in-scope redirect and an off-scope redirect that is never contacted.

- **There was no repeatable way to measure review quality.** `lib/review-eval.js` + `npm run reviews:eval` read the local store offline and report: the reviewed sample (with a small-sample note), reportable/withheld counts, agreement vs eligible-only agreement, verdict-to-attempt linkage, evidence-reference coverage, telemetry coverage (recorded vs legacy), refused-positive conflicts and reason-code frequency. Deterministic, no network, no writes; legacy rows without a code stay in an unclassified bucket.

- **Review reason codes existed only as a prefix inside free text.** The proof route accepted `reason_code` and wrote `status-only: …` into `reason`, so any trend summary had to parse prose an operator can reword. `lib/reason-codes.js` is now the one vocabulary; `findings.review_reason_code` and `finding_reviews.reason_code` store the code as its own column, `PATCH /api/findings/:id/review` accepts it (a code satisfies the reason requirement, `other` still needs a note), and the proof route persists code plus `evidence_refs`. `GET /api/learning/metrics` carries `reasonCodes`, `npm run labels:provenance` prints the split, and pre-code rows stay `unclassified` rather than being guessed.

- **Coverage and the exports disagreed on what "reportable" means.** The ledger counted `reporting_disposition = 'eligible'` alone, so a refuted row carrying an eligible stamp was reportable in coverage and withheld by the PDF; the proof summary also carried a triage clause the exports did not. `proofGate.isReportable()` is now the one predicate (verified + eligible + not triage-closed), used by `lib/coverage.js`, the status chip, the candidate appendix and both exports. `tests/reportability-consistency-test.js` pins the refuted-eligible reproducer, the closed-eligible case and the exported count.
- **Nuclei's closing counters existed only as a log line.** "0 matched" without the request and error counts beside it reads as a clean target: one reviewed run reached 3% of its own request estimate with 4,970 errors. The stage now persists `{requests, matches, errors, percent, exitCode, interrupted}` on `scans.nuclei_json`; pre-column runs are read from their final `nuclei finished · …` event and labelled `legacy-log`. The coverage payload, PDF and writeup render all four values next to the funnel, with unknowns kept as "unknown". Verified on both reviewed runs (55% / 836 errors and 3% / 4,970 errors).
- **The recorded attempt and the analyst verdict were only separate columns.** A reviewer reading `proven` could quote it as a confirmation; five refuted findings in one batch still carried a `proven` attempt. `lib/evidence-summary.js` now returns `observation` (outcome, response class, control/baseline/test presence, detector version) and `review` (assessment, disposition, timestamp) plus a `conflict` flag when a positive attempt was refused. It is wired into `GET /api/findings/:id/reconstruct`, the report's withheld-candidate payload, and the candidates appendix (new Attempt / Review columns). `tests/evidence-summary-test.js` replays the seven reviewed cases and four automated closures.
- **New suites:** `tests/reportability-consistency-test.js` (12), `tests/nuclei-telemetry-test.js` (25), `tests/evidence-summary-test.js` (18). `npm test` is **119 suites / 2,434 assertions**, 0 failures.

- **JS mining called `fetch(undefined)` on every scan that had a crawl list.** The candidate list was built as URL strings (`scriptCandidates.push(entry.url)`), then the page loop read `entry.url` off each string, so the stage's first request was the literal `"undefined"`; the catch recorded `ERR_INVALID_URL` and the operator read "no script fetched" for a scan that never sent one. Behind it, `absorb()` called `allowUrl()`, a closure inside `runPipeline` and therefore out of scope in the module-level `mineJsEndpoints`; the first successfully mined path would have thrown `ReferenceError`, hidden only because nothing was ever fetched. Live rows are now normalised once (string or `{url}`), the scan's scope gate is passed in explicitly and **fails closed** when absent, and `tests/js-mine-stage-test.js` pins the requested URL with a stubbed fetch (12 assertions, including third-party isolation and gate refusal).
- **A judged finding with no linked experiment was silently excluded from the training corpus.** `labels()` was right to refuse it, but nothing said so: the gate could read "15 more labels" while 12 saved reviews sat unused, all of them counted as "more reviewing to do". `learningCorpus()` now carries `reporting_disposition`, `template_id` and `scan_id`; `ranking.provenance()` reports labelled vs orphaned and separates recoverable orphans (a same-scan attempt exists; its id is offered, never auto-linked) from unrecoverable ones; `GET /api/learning/metrics` and the new `npm run labels:provenance` expose it. Gate thresholds unchanged. On this store: 37 verdicts, 25 labels, 12 orphans, 0 recoverable (all predate library experiment rows).
- **The library stage counted persistence calls, not rows.** `addFinding()` gave no signal for an in-scan dedupe, so a template with several same-fingerprint hits incremented `persisted` each time — 13 operations against 8 rows reads as data loss and is not. `addFinding()` now returns `created`, and the stage reports new rows and duplicate sightings separately in its log line, audit row and return value.
- **`precision` meant agreement, not vulnerability precision.** Confirmed informational observations counted toward it; on this store that was the whole number (0.514 agreement, 0 eligible confirmations). The historical field is unchanged for compatibility, `reviewed.informational` and `reviewed.vulnerabilityPrecision` now sit next to it, and labels carry their disposition. `proofGate.isReportable()` already kept informational confirmations out of the export and is pinned by the new provenance suite.
- **New suites:** `tests/js-mine-stage-test.js` (12 assertions: the requested URL, string/object live rows, third-party isolation, caller gate) and `tests/label-provenance-test.js` (22: label strictness, orphan recovery flags, disposition split, precision readers, automated closures, dedupe signal). `npm test` is **116 suites / 2,379 assertions**, 0 failures.

- **A documented dry run wrote 145,275 files.** `node scripts/cve-scripts.js --all` without `--write` is advertised as a dry run ("dry run: N module(s) would be written") but `emit()` called `fs.writeFileSync` unconditionally; only the index rewrite was gated. A dry run on this checkout materialised the full 145k tree (~600 MB) and then exited 1, which is also why a "dry run" from a previous session looked like it had written nothing. `emit(id, write)` now takes the flag, and the run was verified by mtime: two consecutive dry runs leave the tree untouched. `npm run cves:all` exists again (the docs and `.gitignore` referenced it, `package.json` did not).
- **The committed CVE index carried the absolute path of the machine that built it.** `index.json.familyMap` was `C:\Users\sthjo\Documents\Nexus-Bounty-Agent\...`, so a rebuild on any other checkout produced a diff for a field nobody reads. It is now repo-relative (`config/kb/cve-family-map.json`), and `generated` is the only field that changes between builds.
- **The OWASP corpus claimed two editions and held one.** `build_owasp()` fetches 2025 and 2021, but `OWASP_LINE` required `A01:2025 - Title`; the 2021 index writes `A01 Broken Access Control` with no year, parsed to zero items and was dropped without a message. The year is now optional and defaults to the edition being parsed, so `owasp.json` carries 2021 and 2025 with ten categories each. `tests/kb-test.js` fails the build if an edition goes missing again.
- **`family-jndi` had no ATT&CK or D3FEND edge at all.** CWE-917 was missing from both link tables, so the one class in the library whose real-world case is Log4Shell produced no technique and no control. Added `T1190`/`T1059` and `D3-NTA`/`D3-PSA`/`D3-EAL` - the JNDI callback is visible on the wire before the payload runs.
- **Two library templates reported a finding whenever the page echoed the payload.** `crlf-injection` accepted a body reflection as proof of response splitting, and `ssrf-internal` accepted the loopback marker in the body. Both are the same mistake: the payload travels in the URL, so any page that reflects its parameter (a search box, a 404, an error message) contains the marker without the vulnerability existing. On the lab, `ssrf-internal` fired at High on the reflected-XSS page and `crlf-injection` at Med on it too. `crlf-injection` now requires the injected header on the wire and says "reflection, not response splitting" when it only sees the body; `ssrf-internal` re-requests a dead host in the same parameter and rejects the marker when removing the echoed value removes it. Both log the reason they stayed quiet. `tests/library-select-test.js` pins the vulnerable and reflecting siblings for each.
- **The library stage pointed every injection template at the first parameter it found.** A crawl's first query string is usually a pagination cursor, so `sqli-error` tested `?page=2`, `lfi-traversal` tested `?page=2`, and `open-redirect` tested `?page=2` - three clean negatives against a parameter that could never have carried the payload's meaning. `chooseTarget()` now scores every parameterised endpoint against the family vocabulary (`PARAM_FAMILY`) with a strong/weak tier: `?id=` beats `?sort=`, and `?url=` beats `?next=` for SSRF, because `next` is a redirect parameter and ranking it strong sent the SSRF probe at a redirect handler while the real fetch parameter went untested. A family with only a weak match still tests it; a skipped class is worse than a weak test.
- **Auto-fill overwrote a template's payload value.** `nextjs-middleware-bypass` takes the CVE-2025-29927 header value in its `value` parameter, and filling it with the discovered query value (`phone`) replaced the loop header, so the check tested nothing. Payload-valued templates keep their default.
- **`runLibraryStage` threw `endpoint is not defined`** after the selector change - the run call still referenced the old local. Caught by the new test before it reached a scan.

- **The four stores the adaptive-learning plan described had no caller; now the scan path writes and reads them.** `docs/PLAN-research-adaptive-learning.md` phases 1-4 landed their data stores in a previous commit with **zero callers**: `addTrait`, `addEdge`, `pruneTraits`, `assetIdFor` and `traitsFor` were reachable only from their own tests, so nothing was ever remembered and no scan ever reused an observation. Three modules are the missing halves, and each is wired into the pipeline rather than left as an API: **`lib/traits.js`** extracts observations at scan end (WAF vendor, keyed parameter names, auth shape, mined surface, egress context) and at scan start turns the live ones into ordering hints - a WAF reorders probes but never excludes a class, and the egress context is part of the trait NAME so a proxy observation cannot silently become a direct one. **`lib/asset-graph.js`** writes the edges from the harvest and the JS mining (page to XHR, endpoint to parameter, form to submit, script to endpoint), scope-gated before persistence with `allowUrl` as a required argument. **`lib/deviation.js`** scores an endpoint by how far it sits from its SIBLING TEMPLATES - the rare parameter, the unique content type, the auth mismatch - and feeds that into `rankNucleiEndpoints()` as an addition to the name score, so a route called nothing interesting competes while nothing leaves the pool. Verified on a real scan in the suite: the audit trail carries `scan.traits` and the run log carries `asset graph - 9 edge(s) - page_calls_xhr 9`.
- **Seven false-positive classes are now conditions, not paragraphs.** `lib/writeups.js` has described 24 FP classes and their reject tests for a while and `lib/triage.js` consulted the taxonomy, but the plan's criterion - "at least 5 promoted into deterministic reject rules" - was unmet because nothing RAN a test. **`lib/fp-rules.js`** turns seven of those tests into predicates over the evidence blob the templates already emit: catch-all fabrication, status-change-without-content-change, reflection-without-execution, cache-equality-without-cache-evidence, version-match-not-proof, public-route-as-bypass, stale-CDN-variant. Each fires only on a fact the evidence actually carries - a missing field is "unstated", never "false positive", because a gate that closes on absence is the same defect in the other direction. `tests/fp-rules-test.js` pins **both** directions per rule (the vulnerable case that still fires AND the lookalike that stays silent), plus that a proven SQLi/CMDi/blind-SSRF is never closed. **`scripts/research-fp.js`** seeds the 10 sourced candidates with citation, licence and content hash, promotes the 7 that earned a fixture through the store's own gate, and leaves the 3 without a rule at `needs-fixture`.
- **The coverage ledger reports graph nodes and edges separately.** `graph: { nodes, edges, byRelation }` is its own field rather than a funnel step, so "12" under a label that says "assets" cannot hide whether anything was related - and the funnel stays the eight-stage pipeline. `tests/coverage-ledger-test.js` asserts both.
- **New suites:** `tests/fp-rules-test.js` (33 assertions: both directions per rule, the never-close-a-primitive list), `tests/deviation-test.js` (30: the hidden non-hot route, catch-all produces no deviation, coverage intact, per-group damping), `tests/traits-test.js` (35: extract/persist/apply round trip, expiry, context separation, and that `apply()` has no allow/deny output at all), `tests/asset-graph-test.js` (28: relation mapping against the closed vocabulary, scope precedes persistence, the graph survives a reopen). The npm test chain is now **112 suites / 2,197 assertions**, still 0 failures.

### Added

- **One CVE library, one filter row, one probe panel.** The feed card and the catalog card asked the operator to reconcile two vocabularies; the Scripts page now has a single explorer over the catalog: year · type · CVE id · severity · KEV · has-a-probe, a bounded row table, and a detail panel under the table that names the family, template id, verifier, payload count and request cost for the clicked CVE. `GET /api/cve/library/facets` returns the per-year/per-family counts and the 2002→current year list; `/rows` filters (including `scannable=1` for "can this repo probe it"); `/row/:id` joins the catalog row to the NVD summary, KEV date and family probe. A row with no family stays inventory, never "covered".
- **The year filter is one entry per year, generated from the data.** The scan form, the CVE card, the script runner's `years` parameter and the CVE sweep template all read the same list (2002 … 2026, `all`, `custom`). The hardcoded `2020-2025` / `2015-2019` range presets remain parseable for the API and CLI but no longer reach the dropdowns, so the 88,220 CVEs published after 2025 are visible instead of silently outside a preset.
- **A KEV preset that cannot run out of budget.** `KEV + 19 family probes` sets `cveYears: all`, `cveKevOnly`, `cveMaxFamilies: 19`, `libraryScripts` to the nineteen `family-*` ids, `libraryIntrusive` on, `libraryBudget: 2000`, `rateLimit: 10` and a 90-minute ceiling. The library stage caps each family template at 12 requests, so the plan is 19 × 12 ≈ 228 requests — 8.7× headroom under the cap — and the CVE card prints that arithmetic next to the facet counts. Switching back to another preset resets every one of those fields rather than leaving 19 probes armed.
- **Program policy intake: prose in, limits out.** `lib/program-policy.js` parses a pasted program policy into assets, upload extension list and content marker, 2FA surface, prohibitions, excluded classes, required report sections and video requirement, then emits a scan-option patch, a library-template allowlist and a step-by-step safe plan. The **Program conditions** modal previews the match before anything changes; **Apply to scan** sets rate, endpoint, timeout and library budgets and blocks the templates the policy excludes. Conflicts resolve conservatively (ALSCO's "try brute force the code" vs "do not brute force credentials" becomes a five-attempt cap and a recorded conflict). Profiles save to `config/programs/<slug>.json` (gitignored, because it is engagement material) through `GET/POST /api/program/profiles` and `GET/DELETE /api/program/profiles/:slug`.
- **Bug-bounty writeup export with the required sections.** `GET /api/scans/:id/writeup.md` and `.html` render the same `buildScanReport()` model against the program's section list: affected target, description, impact, steps, PoC, public-knowledge answer, remediation and supporting evidence, plus a video line and a per-finding excluded-class warning. Automated matches are labelled **not triaged**; a family probe says it proves the primitive, not the CVE. The Report page gains a scan picker, program picker and the three downloads, and the report modal links the same writeups. `lib/writeup-export.js` is the renderer; the report page and the modal cannot disagree with the findings list.
- **New suites:** `tests/program-policy-test.js` (36 assertions: ALSCO extraction, conflict resolution, config caps, profile round-trip), `tests/writeup-export-test.js` (28 assertions: section completeness, evidence, untriaged label, program gate, HTML escaping), `tests/cve-explorer-api-test.js` (32 assertions: facets, rows, detail, intake API, profile CRUD, a real writeup over a persisted finding). The npm test chain is now **45 suites / 876 assertions**; `tests/cve-library-test.js` grew to 53 assertions for facets, scannable filtering, lookup and the per-year option list.

- **The 145k-CVE case is a catalog and two templates, not 145k files.** `scripts/cve-scripts.js --all --write` materialises 145,275 reference modules (~600 MB) to answer "which probe tests this band", which is 145k copies of 19 verifiers. `lib/cve-catalog.js` derives one compact row per CVE (`["CVE-2021-44228",10,"CRITICAL","jndi","CWE-502|CWE-917",1,4821]`) in a 19 MB JSONL plus a manifest, built by `npm run cve:catalog` in 7.5 s over the 404,827-row index. The build reproduces the known split exactly - 145,275 testable / 259,552 unclassified / 1,779 KEV - and `npm run cve:catalog:verify` fails if the bands do not sum to the manifest total. Selection filters by year band (`2020-2025`, `2015-2019`, `2010-2014`, `2002-2009`, the current year, `all`, or `>=2018` / `2021,2023`), family, severity, KEV and free text, and reports the true total, not the page size. `representatives()` collapses a band to one probe per family (KEV first, then CVSS), so 181k CVEs in 2020-2025 become 18 probes. The bands cover the years the presets do not: hardcoding 2020-2025 hid the 88,220 CVEs published in 2026 (22% of the corpus) - a filter that looked complete and was not.
- **`cve-inventory` and `cve-sweep`: the CVE library is in the Scripts picker.** `cve-inventory` maps a band to the probes this repo owns and sends zero requests, so it is safe to run while planning; `cve-sweep` runs the representative family probes and tags each finding with `cveCandidates` (the band members that selected the family) plus an explicit note that the probe proves the primitive, not a named CVE. Both read `lib/cve-catalog.js`; neither writes a file. The scan form and the Scripts page share a band/family/KEV filter, and `cveYears` / `cveFamily` / `cveKevOnly` / `cveMaxFamilies` are validated scan options that add the selected `family-*` probes to the library stage. Those probes still need `libraryIntrusive` - selecting a band chooses the probe set, it does not bypass the payload gate. New routes: `GET /api/cve/library`, `/select`, `/representatives`, `POST /api/cve/library/build`. `tests/cve-library-test.js` (44 assertions) pins the build arithmetic, every year shape, the KEV/CVSS ranking, the zero-request inventory, and one real `cve-sweep` finding on the lab with its CVE provenance.

- **ATT&CK on every finding, D3FEND in every recommendation.** The corpora were queryable through `/api/kb` and nothing used them: `grep -ri d3fend lib/ server.js` found zero consumers outside `lib/kb-index.js`. `lib/threat-map.js` is the join - family / primitive / CWE in, verified MITRE ids out - and three surfaces now read it. The live scan log appends the technique to the hit line (`hit sqli · http://… · T1190 Exploit Public-Facing Application (+1)`), `store.getFinding()`/`listFindings()`/`findingsForTarget()` attach a `threat` object to every row, and the HTML report prints an `ATT&CK · …` line per finding plus a D3FEND control sentence in the recommendation (`Defensive controls (D3FEND): D3-DQSA Database Query String Analysis; …`). Ids are looked up in `config/kb/attack.json` / `d3fend.json` before they are emitted: a link-table id the ontology no longer publishes is dropped and reported in `dropped`, deprecated and revoked techniques are excluded, and a class with no CWE edge returns `mapped: false` with a reason instead of a plausible-looking technique. All 18 runnable families map; `tests/threat-map-test.js` (11 assertions, 300+ id checks) pins the headline technique per family, the ontology membership of every emitted id, the refusal path, and both report hooks.
- **`tools/count-classifiable.js`** - a one-pass classifier over `config/.cache/cve-index.jsonl`. `scripts/cve-scripts.js --all` holds 404k row objects in memory to answer "how many modules would this write"; this streams the same classification in 15 s and prints the per-family and per-primitive split, so the 145,275 / 259,552 split is reproducible without generating 600 MB of files.
- **`tests/library-select-test.js`** (26 assertions): target selection per class, the strong/weak tier in both directions, auto-fill not clobbering payload values, and four end-to-end reflection-versus-vulnerable controls on the lab. The npm test chain is 39 suites / 753 assertions.
- **A parameterless crawl is no longer "not applicable".** The last real scan had 47 endpoints and two query strings, so SSRF, XXE, nosqli, JWT, GraphQL, proto, cloud_meta, bypass_403, deser and others reported `not-applicable` while XSS/SQLi had two targets each. `runProbe` now synthesises a family-shaped parameter (`?q=`, `?url=`, `?file=`, `?next=`, …) on parameterless GET paths, ranked by the same selector, and the finding endpoint carries the exact payload URL so it is reproducible. Root paths and static assets are not seeded. `tests/inject-seed-test.js` proves XSS and SSRF on a parameterless endpoint and rejects `/_next/static/...`.
- **Family selectors tokenize the parameter name.** `imageUrl`, `image_url` and `redirectTo` now match SSRF/redirect; `redirectTo` no longer scores as LFI because `dir` appeared inside `redirect`. `paramMatches()` compares whole tokens against a vocabulary instead of running an unanchored regex over the token.
- **CORS, host-header, JNDI, SSRF and CMDI verifiers fire on real signals.** CORS reports a reflected origin with or without credentials (Low without ACAC, Med with), wildcard+credentials, and `null` origin; host-header tests four vectors and the `Location` header; JNDI also tests `User-Agent`/`X-Api-Version` and recognises naming exceptions; SSRF uses the forge payloads plus a loopback/IMDS marker and a baseline-differential connection error; CMDI accepts a five-second `sleep` delay over a sub-second baseline. Selector ranking prefers API/data endpoints for CORS and reset/login endpoints for host-header, so a breadth-limited run tests the surfaces that matter.
- **Script Library stage: the safe templates run during a scan.** `options.libraryStage` runs the reviewed, non-intrusive library subset after the family scripts and before nuclei: `exposed-files`, `source-map-exposure`, `secret-in-js`, `api-key-leak`, `security-headers`, `clickjacking`, `cors-misconfig`, `host-header-injection`, `graphql-*`, and the SQLi/SSRF/LFI/XSS/SSTI/CRLF/XXE/deser/proto/smuggling ladders. Path and parameter are filled from the discovered endpoint; findings persist as `script:<id>` with the scan id. Intrusive templates (cmd-injection, sqli-time, default-creds, race, cache-poisoning, reset-poisoning, CSRF, upload-XSS, mass-assignment, price-manipulation) stay behind `libraryIntrusive`; templates needing two identities are skipped with a reason. `tests/library-stage-test.js` proves the stage against a lab with an exposed `.env`, a source map, a browser secret and a reflected XSS; `libraryStage`, `libraryScripts`, `libraryIntrusive` and `libraryBudget` (20-5000) are validated scan options and exposed in the Advanced panel.
- **`library` is a visible pipeline stage.** The console shows `[library] preflight · N template(s) · budget` before the pipeline starts and a `library` chip next to `script`; a held stage says so in one line instead of disappearing.

- **SOCKS5 now covers the family probes, not just the CLI tools.** `runProbe` threw `SOCKS5 proxy is not supported by the Node probe`, so a SOCKS5 scan ran subfinder/httpx/katana/nuclei through the exit and quietly cut the script stage off. `lib/socks5.js` is a minimal RFC 1928 CONNECT dialer (no-auth and username/password) exposed as an undici `connect` function, so the probe fetch uses the same exit as the tools; `socks4://` is rejected instead of being mistaken for socks5, and the pre-scan egress check now runs over SOCKS5 instead of skipping. Connector failures keep their `cause` (`fetch failed: connect ECONNREFUSED ...` instead of a bare `fetch failed`). `tests/socks5-probe-test.js` (15 assertions) proves the wire path against a SOCKS5 server written in the test: CONNECT reaches the lab, auth works, a wrong password fails closed, a dead port reports the real cause.

- **The script budget can now pay for a million-endpoint crawl.** The stage was capped at 2000 requests and six endpoints per family, so a 2.16M-URL scan at `scriptBudget 900` bought 3-5 targets per family and every request above ~2000 was refused before it ran. The cap is 20000, the breadth ceiling is 20 endpoints per family (the planner still shrinks it when the budget is small), the probe rate follows the scan rate up to 150/s instead of 50, and the baseline pool reads up to 150 endpoints rather than 40. Measured on a 150-endpoint lab: 900 -> 5 targets/family, 3000 -> 19, 6000 -> 20. New `Large crawl (1M+ URLs)` preset (150 endpoints, scriptBudget 6000, 90 min).

- **A BOLA hit was reported as "GraphQL introspection exposed" (Low).** The cross-account probe runs inside the graphql family, and `finding()` took its title and severity straight from that family META, so the strongest access-control result shipped with the weakest label. `finding()` now accepts overrides; the detector reports `BOLA: attacker reads victim object <id>` at High with both role names in the evidence. `tests/scan-roles-test.js` (11 assertions) covers the scan-level path, which had no test at all: open handler proves, no-roles and 403 and catch-all stay silent.

- **The script budget buys breadth, not a queue position.** A 600-request run with 19 families reported `jwt`, `graphql`, `proto`, `bypass_403` and `deser` as `skipped · request budget exhausted` while `cors` and `host_header` finished with requests to spare. The split allocated the budget by *weight* (how valuable a family is) instead of *cost* (what a family needs): jwt received 21 requests for six targets at roughly five requests each. Every family now declares `cost` = payloads per parameter in `lib/scripts/family-scripts.js`; `runProbe` ranks targets once, estimates `cost x points x targets` with the same `pointsFor()` the probes use, and shrinks targets-per-family until the plan fits inside 90% of the budget. Quotas are `need + 2`, a budget below one target per family falls back to equal shares, and the stage logs the plan (`budget plan · 600 request(s) · 36 baseline · 3/6 target(s) per family · ~405 request(s) planned`) and the exact `scriptBudget` needed for full breadth. `tests/budget-plan-test.js` (14 assertions) pins 600/120/60-request plans: no family is skipped for the budget, and the run never exceeds the cap.
- **Katana's 20,000-line message no longer reads like lost data.** The cap applies to the live log and the events table only: katana writes every URL to `<scan>.katana.out` and the endpoint funnel reads that file, so a 2.16M-URL crawl was complete while the console said "truncating". The notice now says the artifact is complete and names `NEXUS_MAX_LINES` as the knob.
- **Two identities per run, and the first template that needs them.** `--roles-file` (CLI) / `roles` (API) accepts up to eight named identities as a JSON array, a name->credential map or bare credential strings. `ctx.http`, `ctx.raw` and `ctx.burst` take `{ as: 'attacker' }`, and `{ as: 'anon' }` strips credentials. A role replaces `Cookie`/`Authorization` instead of merging, rejects framing headers (Host, Content-Length, Transfer-Encoding, Connection) and throws on an unknown name rather than falling back to the base session. `idor-cross-account` is the first consumer: it reads one object as its owner and then as a second account, and only reports when the attacker response carries values that exist in the victim object and not in the attacker own object - with a catch-all control (a non-existent id must not return the same body) and a 401/403/404 "ownership enforced" negative. `tests/roles-test.js` (28 assertions) proves the vulnerable, secure and catch-all handlers, the single-identity refusal, and that no credential appears in a run result.

- **Endpoint funnel: 2.15M crawl URLs to 150 real attack surfaces.** Katana on a real apex produced 2,159,770 in-scope URLs and the selector spent 72 of 150 slots on homepages. Crawled URLs are now normalised (fragment, default port, sorted query), deduplicated by path template (`/order/1001` = `/order/1002`), stripped of assets, analytics and image-sizing parameters (`_gl`, `w`, `ia_markup`), and selected in three quotas: 60% parameterised paths, 25% other paths, 15% one root per host. On the saved wolt.com artifact this changed 29 query / 72 root to 91 query / 22 root / 128 path across 44 hosts. Katana also gets `-fsu -fst 8 -mdp <pages> -mrs 2MB` and `-fr` for assets, so the source stops producing most of the noise. `tests/nuclei-endpoints-test.js` covers template collapse, distinct parameter names and root quotas.
- **Script stage budgets by family, not by declaration order.** `runProbe` is now family-outer with cached baselines: each family ranks fitting endpoints, spends a weighted quota (XSS/SQLi 3×, CORS/Host header 0.5×), and a family that runs out is recorded as `family budget spent` while the rest continue. Default `scriptBudget` is 600 (max 2000), `perFamily` 4, six fitting endpoints per family. On the same wolt.com shape this replaces 8 families skipped with `request budget exhausted` with all 19 attempted; `tests/inject-test.js` and `tests/family-scripts-test.js` prove all 19 classes.
- **Egress proxy / VPN exit for every stage.** `options.proxy` (UI: *Egress proxy / VPN exit*) or `NEXUS_PROXY` accepts `http(s)://` and `socks5://host:port`; all five tools receive `-proxy`, and the Node probe uses an undici `ProxyAgent` for HTTP(S). A pre-scan egress-IP check through the same proxy refuses to start the scan if the exit is dead, so a proxy misconfiguration cannot fall back to the host IP. SOCKS5 covers the CLI tools; the Node probe is skipped rather than run direct. `normaliseProxy`/`proxyLabel` keep credentials out of logs; `tests/script-stage-test.js` covers scheme rejection and SOCKS acceptance.
- **Report stage timeline is no longer truncated at 8,000 event rows.** `buildScanReport` read `getEvents(scanId, 8000)`, which is the *earliest* 8,000 rows; katana alone emitted 20,001 on the real scan, so the report stopped at katana and hid script/nuclei. Stage aggregation, diagnosis lookup and the log tail now come from dedicated SQL (`stageSummary`, `diagnosesForScan`, `tailEvents`), independent of event volume. `tests/report-stage-test.js` inserts 8,500 katana lines and asserts the nuclei row survives.
- **Advanced bug-bounty set: ten templates, one raw-socket primitive.** The library could prove a class on the lab but not the classes that pay on a modern target, so this pass adds `oauth-redirect` (redirect_uri chain), `cache-deception`, `mass-assignment`, `jwt-kid` (path traversal to an empty HMAC key), `graphql-bola` (aliases), `upload-stored-xss` (SVG served as `image/svg+xml`), `reset-poisoning` (host header in the reset link), `nextjs-middleware-bypass` (CVE-2025-29927), `price-manipulation` (negative quantity) and `request-smuggling` (CL.TE/TE.CL timing). New `ctx.raw()` writes a hand-built HTTP/1.1 request on `node:net`/`node:tls`, so conflicting `Content-Length`/`Transfer-Encoding` headers reach the wire instead of being normalised by `node:http`; `util.signHs256()` signs the forged tokens. `npm run advanced` runs the set with one scope check and `--confirm` gating for intrusive templates. Research matrix and severity ladder: `docs/advanced-research.md`. Tests: nine lab fixtures in `tests/scripts-test.js`, `tests/smuggling-test.js` (raw wire + desync + fast-400 negative), `tests/scan-probe-test.js`.
- **Family probes as first-class scripts + a pre-scan script stage.** Each of the 19 payload families now has a registry template (`family-xss`, `family-open-redirect`, …) adapted from `lib/scripts/family-scripts.js`, with `method/body/contentType/perFamily/maxRequests` params, an intrusive gate on state-changing families, and a description naming the writeup it was calibrated against. `npm run script -- family-xss --target …` runs one family; `npm run advanced` remains the ten-template set. Scans gain `options.scriptStage`: a `script` stage between katana and nuclei that runs all 19 verifiers on the ranked endpoint artifact inside `scriptBudget` (20–600), persists `templateId: family:<id>`, announces `[script] preflight` and `[script] armed · …` in the terminal before subfinder, and skips the post-nuclei active probe when it ran. New `tests/family-templates-test.js` (10 assertions) and `tests/script-stage-test.js` (12 assertions, frame order + budget validation).
- **`tests/scan-probe-test.js` — the test the BSOD lost.** The scan stage now lives in `lib/probe-stage.js` with its store/broadcaster/log-dir injected, so it can be tested without booting the HTTP surface. The test writes an endpoint artifact, runs the family scripts, and asserts `templateId: family:xss` persistence; a WAF block must yield `blocked` with zero findings and must not fail the stage; a missing artifact is a skip, not a throw.

- **Family scripts: 19 payload families, one declared script each.** `lib/scripts/family-scripts.js` declares `id, name, severity, cwe, verify, selector, ladder, payloads` per family; `lib/inject.js` attaches the verifier at load and `runProbe` drives the declarations, so the scan, API, UI and CLI all report the same 19 rows and the payload list and the script are the same object. Every run returns `{ id, status, findings, requests, targets, bypass, note, endpoints }` per family. Statuses are `proven | blocked | no-signal | not-applicable | skipped | error`; a WAF block is `blocked`, never a negative, and a plain-payload block triggers one double-url retry whose result is recorded in `bypass` (an encoded pass that does not verify still leaves the family `blocked`). New: `docs/family-scripts.md`, `GET /api/families/scripts`, `POST /api/families/run`, `tests/family-scripts-test.js`.
- **`ctx.burst()` — last-byte-sync concurrent send for the script engine.** `Promise.all(ctx.http(), …)` staggers on connect: measured 71 ms of arrival spread on loopback, wider than the TOCTOU window it was meant to race, so the race family looked clean while testing nothing. `burst()` opens a socket per request on raw `node:net`/`node:tls`, writes the whole request minus its final byte, then writes that byte on every socket in one synchronous pass (the Turbo-Intruder shape). Measured 1.74 ms of server-side spread over 20 peers; `ClientRequest` staggers at 46 ms. `opts.lastByteSync === false` falls back to a gated flush for peers that need a well-formed request.
- **`targetsPerFamily` control in the probe UI.** The API already capped it server-side; the Payloads → Active probe card now exposes it (1–20) for cheaper runs on a long endpoint list.
- **Probe note tooltip.** The status cell stays one line with an ellipsis, and the row carries a `title` with the full note, request/finding counts, CWE and severity.

### Fixed

- **Report timeline hid every stage after katana on a large crawl.** It sliced the first 8,000 events instead of aggregating by stage; `tests/report-stage-test.js` locks the SQL aggregate, and the real `scan_mwa8gp6b_839ad3` report now renders all seven stages including script and nuclei.
- **`includeTags` rejected the full 80-tag vocabulary with a misleading error.** The validator capped the string at 200 characters but reported "letters, digits, commas and dashes only", so the 655-char union looked like a syntax error. The cap is now 8000 characters (the charset still rejects whitespace/markup, and the message distinguishes charset from length), `lib/hunt.js` merges pack tags under the same ceiling, and `tests/script-stage-test.js` asserts the 655-char union is accepted while `xss,<script>` is not.
- **`race-condition` template never fired.** The old shape fired 20 `ctx.http()` calls through `Promise.all`; the lab's check-then-act window is 40 ms but the requests arrived across 71 ms, so exactly one succeeded and the family reported a clean negative on a vulnerable endpoint. Rewritten on `ctx.burst()` plus a control request (a fresh value must succeed once), so a stub that answers 200 to everything is distinguished from a real race.


### Added

- **Suites: `dvwa` and `evolve`.** Two multi-check runners on top of the script
  engine (`lib/scripts/suites/`), each with one login, one cookie jar, one
  request budget and one report. `dvwa` (21 checks) walks a Damn Vulnerable Web
  Application box module by module: upload→RCE proven by executing the uploaded
  marker, CSRF proven by changing the password and logging in with the new one
  (restored afterwards), auth bypass, exposed files, weak session IDs, open
  redirect, CSP allowlist bypass, brute force, default credentials. `evolve`
  (21 checks) is target-agnostic: fingerprint → crawl + parameter discovery
  (including JSON route maps and REST `:id` templates) → one combined canary per
  point → class selection from reflection/SQL-error/template signals → proof
  with a differential or echo check. Both report `blocked` (edge filter ate the
  payload) separately from `not-vulnerable` (app answered, primitive did not
  land), and both walk per-class payload ladders that rotate to the encoding
  that survived the edge. New: `lib/scripts/session.js` (cookie jar, manual
  redirects, real multipart, `node:http` instead of `fetch`), `lib/scripts/waf.js`
  (12 products, 7 ladders), `npm run dvwa`, `npm run evolve`, `--json`,
  `--only/--skip`, `--confirm`, JSON+Markdown reports in `security-reports/`.
  `tests/suites-test.js` covers the primitives and the evolve suite end-to-end
  against the lab (45 assertions).
- **Pre-scan payload-family readiness.** `GET /api/families/preflight` checks
  every family before a scan starts: the library must hold payloads, the
  encoder must derive at least one variant, and (unless `library=1`) a selected
  template tag must map onto the family. The console paints the family strip
  from the answer — ember pulse while checking, blue when the payload set is
  loaded and ready, dim red with the reason when held — and the terminal keeps
  one line per family. A family that is not going to run is now named before
  the first request instead of disappearing into a zero-finding run. Covered by
  `tests/families-test.js` (6 assertions) and `smoke-test.js` (3 assertions).
- **Active probe / payload injector.** `lib/inject.js` takes a scan's endpoint
  list (or explicit URLs) and injects the forge payloads one family at a time,
  grading each response with a family-specific detector: reflection (XSS, SSTI,
  LFI, CMDi), error/differential (SQLi, NoSQLi), protocol (open redirect, CRLF,
  CORS, host header, 403 bypass), body (GraphQL, prototype pollution, deser,
  XXE), token (JWT alg:none) and network (SSRF, IMDS, JNDI). GET/POST only, hard
  request budget, rate limit, and a WAF block page stops that family instead of
  producing a finding. Exposed as `POST /api/inject/run`, `npm run inject`, and
  the **Payloads → Active probe** card. `tests/inject-test.js` proves all 19
  families against the lab plus benign and WAF negative controls (26 assertions).
  A scan can run it automatically with the `activeProbe` option: after nuclei it
  reuses the endpoint artifact and session headers, logs a `probe` stage, and
  persists findings into the same lifecycle/diff path.
- **Script library.** 30 runnable templates under `lib/scripts/templates`, a
  validating registry, a scope-aware engine with a raw HTTP client (Origin/Host/
  Cookie headers work), per-run budget and timeout, and a `script_runs` history.
  Covers injection (XSS, SQLi error/boolean/time, LFI, CMDi, SSTI, CRLF, SSRF,
  XXE, NoSQL, deserialization, prototype pollution), browser/protocol (CORS,
  open redirect, host header, cache poisoning, clickjacking), API (GraphQL,
  JWT alg:none), access control (IDOR, 403 bypass, default creds) and logic
  (race condition). New sidebar **Scripts** page, `POST /api/scripts/run`,
  `npm run script`, five API smoke assertions and 43 template tests (30/30
  against the lab). Research trail in `docs/scripts-research.md`, architecture
  in `docs/scripts.md`.

### Fixed

- **Orphaned scans are closed on boot.** A crash or restart mid-pipeline left
  the scan row `running` forever: the scans view counted it as active and drew
  a RUNNING row that no process backed, while `/api/scans` reported an empty
  `active` list. Boot now reaps `running`/`queued` scans the same way it already
  reaped orphaned agent runs, marking them `failed` with `killed_by: 'restart'`
  and a `finished_at` stamp. Covered by `tests/reap-test.js` (7 assertions).
- **A malformed `?limit=` no longer 500s.** `/api/scans`, `/api/findings` and
  `/api/audit` passed `Number('abc')` (NaN) straight into SQLite, which throws
  `datatype mismatch`; the client got a 500 for a bad query string. Limits now
  parse through one helper that falls back and clamps, and a non-numeric
  `targetId` is a JSON 400 (`INVALID_TARGET_ID`). Covered in `smoke-test.js`.
- **Report log tail no longer reads `[object Object]`.** `logTail` stringified
  the `{ text, hits }` object returned by `redact()` instead of its `.text`
  field, so every appendix line lost its content. The tail now carries the
  redacted text. Covered in `lifecycle-api-test.js`.

## [0.7.2] — WAF-honest scanning and Burp hand-off

A scan against a Cloudflare-fronted host reported "0 findings, clean run" while
27% of its requests were being answered 403. The report was not wrong about the
data it had; it was wrong about what the data meant — the scanner had announced
itself in its User-Agent and been refused at the edge. This release fixes the
announcement, fixes the progress indicator that vanished mid-run, and connects a
finding to Burp so a candidate is one click from a human.

### Added

- **`lib/burp-mirror.js`** — per-scan hand-off of findings into Burp as Repeater
  tabs through the existing MCP bridge. Off unless `NEXUS_BURP_AUTOPUSH=1`.
  Fail-open by construction: a dead, slow or unconfigured Burp produces one
  status line, never a failed scan. Capped at `NEXUS_BURP_AUTOPUSH_MAX` (25)
  tabs so one template matching 400 vhosts cannot take Burp down.
- **`tests/burp-mirror-test.js`** (9 assertions) — raw-request construction, port
  and scheme derivation, CRLF header-injection refusal, the disabled path, the
  capped path, and a real connection failure against a closed port.
- **`NEXUS_USER_AGENT`** and **`NEXUS_BURP_AUTOPUSH*`** documented in the README.
- `npm test` now runs **360 assertions across 18 suites** (was 349 / 17).

### Fixed

- **Every stage now sends a browser User-Agent.** nuclei's default UA
  (`Nuclei - Open-source project …`) is blocked outright by Cloudflare bot
  management. Measured on a real scan of a Cloudflare-fronted apex: 8,278 of
  30,603 requests rejected (27%), 0 findings. The same URLs with a browser UA
  answered 200. After the fix, a repeat scan of the same host: **249 of 24,558
  rejected (1%)**, 0 challenge pages, and the diagnosis reads "clean run" for the
  first time. An operator-supplied `User-Agent:` header still wins.
- **The top progress bar no longer disappears mid-scan.** `setScanState()` used
  to hide `#scan-progress` on any label other than `running`, so a single
  `done` stage-state blanked the only progress indicator the operator had, and
  `setStageProgress()` wrote its percentage into a card-head label instead of the
  bar. Both now target the bar, which is the one indicator per surface.
- **Dead CSS removed.** `.stage-bar`, `.stage-bar-dot` and `@keyframes barpulse`
  were left behind when the duplicate bottom bar was deleted in 0.7.1.

### Compatibility

- No route removed, no response shape changed. The Burp hand-off adds one `log`
  frame with `stage: 'burp'` and one `scan.burp_handoff` audit row, both only
  when the feature is enabled and something happened.
- The User-Agent default changes the argv of every stage; `smoke` asserts it is
  present exactly once per stage and that header redaction still masks the value.

## [0.7.1] — Finding lifecycle

A scan could tell you what was broken during that run. It could not tell you
whether a finding was the same bug you reported last week, and it could not tell
you whether a fix landed. This release adds finding identity across scans and a
retest diff built on it.

### Added

- **`lib/lifecycle.js`** — endpoint normalisation, stable fingerprints and the
  retest diff. Pure functions, no I/O, no network.
- **Finding fingerprint** — 16-hex SHA-256 over template id + matcher name +
  normalised endpoint. Scheme, default port, host case, trailing slash, query
  parameter order and volatile parameters (`_t`, `cb`, `csrf`, `token`, …) are
  normalised away; non-default ports and identity-bearing parameters (`id=`,
  `page=`) are preserved so distinct objects stay distinct.
- **Cross-scan de-duplication** — a rescan of an unchanged target now records a
  re-sighting instead of inserting a duplicate row. In-scan duplicates collapse
  to one row as well.
- **Lifecycle states** — `new`, `recurring`, `resolved`, `regressed`, derived
  from successive sightings. Only the reconcile pass may write `resolved`, and
  only for `completed` / `killed` scans.
- **Reconcile on scan end** — anything still open whose fingerprint did not
  reappear is resolved. Emitted as a `lifecycle` stage line, audited as
  `scan.lifecycle`, and wrapped so a failure can never fail the scan.
- **`GET /api/scans/:id/diff`** — added / persistent / regressed / resolved
  against the previous run, or against any baseline with `?against=<scanId>`.
- **`GET /api/lifecycle/summary`** — distinct (once per fingerprint) and
  sightings (once per row) counts side by side.
- **`GET /api/lifecycle/findings?state=`** — list findings in one state.
- **`GET /api/findings/:id/history`** — every sighting of one fingerprint.
- **`POST /api/findings/:id/resolve`** — operator override for a finding the
  scanner will not stop reporting.
- **Report payload** — `GET /api/scans/:id/report` now carries `lifecycle` and
  `diff`, so an export can state "2 new, 1 regressed, 4 resolved" without a
  second request.
- **`tests/lifecycle-test.js`** (27 assertions) and
  **`tests/lifecycle-api-test.js`** (37 assertions), both wired into `npm test`.

### Changed

- Findings gain `fingerprint`, `lifecycle`, `first_seen_scan`, `last_seen_scan`,
  `seen_count` and `resolved_at` columns, added in place on boot.
- Existing rows are backfilled with a fingerprint computed from stored data, so
  the first rescan after upgrading does not label all history as new.
- The nuclei parser passes `matcher-name` through to `addFinding`, so one
  template with several matchers reports each matcher separately.

### Compatibility

- No route removed, no response shape broken. `GET /api/findings`,
  `GET /api/findings/:id`, `GET /api/scans` and `GET /api/health` keep their
  existing shapes; the lifecycle fields are additive.
- The migration is idempotent — booting an already-migrated database is a no-op.
- `npm test` now runs 349 assertions across 17 suites (was 285 / 15).

## [0.7.0]

- Payload proof harness: 232 payloads graded against a loopback vulnerability
  lab, XSS executed in real Chromium.
- Scan reference (`lib/checklist.js`): what to test, in what order, and when a
  match is a finding.
- Burp-shaped Proxy settings dialog.

## [0.6.0]

- Initial public structure: subfinder → dnsx → httpx → katana → nuclei
  orchestrator, scope guard, SQLite persistence, payload forge, WAF coverage
  model, pixel office console.