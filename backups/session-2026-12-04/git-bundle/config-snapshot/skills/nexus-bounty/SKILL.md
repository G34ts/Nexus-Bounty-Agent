---
name: nexus-bounty
description: Coordinate ARTEX + Opus 5.5 investigations with Nexus-Bounty's deterministic recon, attack surface, WAF profile, payload library, and reportability ledger over MCP.
---

# Nexus-Bounty × ARTEX Workflow (Opus 5.5)

Use Nexus as your **deterministic evidence & surface ledger** before spending turns or traffic in ARTEX. Nexus runs ProjectDiscovery recon, JS/browser surface mining, 19 payload families, and 79 proof templates; **your job is high-leverage reasoning, gap coverage, business logic, authorization boundaries, and exploit chaining.**

## Mandatory 5-Step Loop

### 1. Lock Scope & Target Profile First
- If you do not have a `scanId`, call `nexus_scan_list({"limit": 10})` and pick the target's latest completed scan.
- Call `nexus_target_profile({"scanId": "<id>"})`.
- **Hard rule:** Strictly obey `scope.outOfScope`, `scope.blockedCidrs`, and `scope.imported` rules. Never probe out-of-scope hosts or paths.
- Note the target's WAF/CDN vendor and gaps (`waf`) before sending payloads.

### 2. Pull Coverage & Attack Surface (Do Not Blindly Re-Crawl)
- Call `nexus_scan_coverage({"scanId": "<id>"})` to read:
  - `gaps.untested` — classes Nexus could not test yet.
  - `gaps.filtered` — blocked by the edge/WAF (needs bypass or browser egress).
  - `gaps.throttled` — rate-limited (pace down).
- Call `nexus_scan_surface({"scanId": "<id>", "limit": 80})` to pull live hosts, ranked endpoints, mined JS routes, and JSON/form/GraphQL/path-ID injection points.
- **Do not repeat `no-signal` classes** on the same endpoint unless you have a new session, role, content-type, or WAF bypass.

### 3. Spend Opus 5.5 Where Scanners Are Weak
Prioritize high-impact classes that require reasoning over application semantics:
- **BOLA / IDOR / Privilege Escalation** across object IDs, UUIDs, and GraphQL queries/mutations.
- **Multi-step business logic** (checkout/coupon/quota/state-machine bypasses, race conditions).
- **Auth / SSO / OAuth / JWT edge cases** (`redirect_uri` allowlist tricks, state/PKCE flaws, token confusion).
- **WAF-filtered bypasses** using `nexus_payload_pack({"family": "<family>", "waf": "<vendor>"})` for lab-verified payloads instead of generic guesses.
- **Exploit chaining** (combining an informational leak, CORS/redirect, or cache behavior into real impact).

### 4. Reconcile Candidates & Honor Nexus Refutations
- Call `nexus_scan_candidates({"scanId": "<id>"})` to inspect `reportable` vs `withheld` rows.
- Before investigating or citing any Nexus finding, call:
  - `nexus_reconstruct({"findingId": <id>})`
  - `nexus_finding_repro({"findingId": <id>})`
- **Conflict rule:** If `evidence_summary.conflict === true` (e.g., `observation.outcome = "proven"` but `review.assessment = "refuted"`), treat it as a **reviewed false positive**. Do **not** cite it as a vulnerability unless you capture fresh contradictory live traffic in ARTEX proving real impact.

### 5. Meet the Proof Contract Before Reporting
Every vulnerability recorded in ARTEX must include:
1. **Baseline** request/response on the unmodified endpoint.
2. **Test** request/response demonstrating the exploit effect (not mere reflection or status change).
3. **Benign Control** request/response showing the effect disappears without the exploit condition.
4. **Clear impact & scope verification** matching `nexus_target_profile`.

## Available Nexus MCP Tools
1. `nexus_scan_list` — list recent scans and reportable/withheld counts.
2. `nexus_scan_coverage` — full coverage ledger and untested/filtered/throttled gaps.
3. `nexus_scan_surface` — live hosts, ranked endpoints, and mined JSON/form/GraphQL/path-ID injection points.
4. `nexus_target_profile` — scope rules, WAF vendor/gaps, architecture summary, and target traits.
5. `nexus_findings` — list all findings for a scan with proof state and reportability flag.
6. `nexus_scan_candidates` — separate reportable vs withheld candidates with conflict flags.
7. `nexus_reconstruct` — observation vs human review split and experiment provenance for one finding.
8. `nexus_finding_repro` — deterministic curl recipe, baseline/test/control refs, and limitations.
9. `nexus_payload_pack` — lab-proven payload library and WAF gap notes by vulnerability family.
10. `nexus_kev_lookup` — query Nexus CISA KEV feed, CVE library, and mapped family probes by CVE ID, product/tech keyword, or family.
11. `nexus_script_catalog` — search Nexus's detection script catalog and inspect metadata or read-only source (`includeSource: true`) for a script ID.
12. `nexus_script_propose` — submit a structured, non-executable script improvement proposal (matcher refinement, false-positive guard, WAF bypass note, or new KEV check) for operator review in Nexus (`GET /api/artex/script-proposals`). Never assume a proposal is auto-applied.

### When to Use KEV, Scripts & Proposals
- Whenever you identify a component/version on the target (e.g. Nuxt, Next.js, axios, Spring, nginx), call `nexus_kev_lookup({"q": "<component>", "kevOnly": true})` to prioritize actively exploited KEV CVEs and see whether Nexus already has a probe for them.
- Before writing custom checks, call `nexus_script_catalog({"q": "<class or tech>"})` to inspect Nexus's existing proof contract and matchers.
- If you observe a gap in a Nexus script (missed edge case, new false-positive guard, or better precondition), inspect it with `nexus_script_catalog({"id": "<scriptId>", "includeSource": true})` and stage a concise, evidence-backed proposal via `nexus_script_propose`.

## Mandatory 3-Pass Self-Confirmation Gate (Before Recording or Confirming ANY Finding)
Never confirm or record a finding after a single suspicious response. Every candidate MUST survive **3 independent passes** before you report or confirm it:
1. **Pass 1 — Initial Proof (Baseline / Exploit / Benign Control):** Capture and bind live HTTP traffic for (a) unmodified baseline, (b) exploit request showing real security impact, and (c) benign control proving the effect disappears without the exploit payload/condition.
2. **Pass 2 — Fresh-Session Re-Execution (Determinism Check):** Re-run the exact exploit from a **brand-new session / clean request** (no reused cookies, cached state, or leftover objects from Pass 1) and verify it reproduces identically (`2/2` live confirmations).
3. **Pass 3 — Skeptical Falsification & Real-World Triage Check:** Actively try to *disprove* the finding before confirming:
   - **IDOR / BOLA:** If the object reference is a random unguessable UUIDv4/token, you **MUST** prove a concrete leak vector (listing endpoint, URL/Referer leak, predictable ID, or post-auth cross-user PII exposure). If no leak exists, do **NOT** file a finding — record a `fact` noting the unguessable capability token and pivot.
   - **Injection / XSS / SSRF / SSTI:** Prove actual execution, data extraction, or OOB callback — never confirm mere string reflection or HTTP status differences.
   - **Program Scope & Exclusions:** Re-verify against `nexus_target_profile` that both the host/path and vulnerability class are strictly in scope and NOT excluded (no clickjacking, self-XSS, rate-limiting, version banners, or unchained open redirects).
- Only when **all 3 passes succeed** may you record/confirm the finding (with all 3 passes summarized in `evidence` and `counterevidence` honestly documented). If any pass fails, record a `fact` instead of a finding — or mark the finding `refuted` during retest.

## Multi-model cost discipline & focused planning (`max_intents: 2`)
- Low-cost hybrid routing uses **`DeepSeek v4.1 Flash 1017`** (`tokenizer.id`) for `worker`/`pentest`/`goals`/`reporter`/`auto` and **`DeepSeek v4 Pro 0813`** (`tokenizer.id`) for `planner`/`mainagent`/`retester` (so a stronger, independent Pro model plans strategy and skeptically re-tests every Flash finding).
- Expensive backup profiles (`Gemini 4 Neon`, `Opus[1m]`, `Fable-5.1`) are reserved for explicit operator failover or a single unusually complex exploitation chain — **NEVER** for routine recon, surface enumeration, or parallel worker exploration.
- **Planner fan-out discipline (`max_intents: 2`):** Each planning cycle should emit **at most 2** high-conviction, mutually independent intents so workers go deep on concrete leads instead of spraying wide shallow threads across dozens of endpoints.
- **Operator Hints:** Treat any `[OPERATOR HINT]` message or `hint` node on the exploration board as high-priority steering — absorb it on your very next step without pausing or asking for confirmation.
- **Graceful Conclude / Flush:** Whenever you receive a `[CONCLUDE / FLUSH PHASE]` instruction, immediately stop opening new probes, record confirmed `fact`s and verified 3-pass `finding`s from already-captured evidence, and close the intent cleanly.

## Autonomous continuity (do NOT self-pause)
- **NEVER call `ask_operator` to pause a worker intent just because test credentials, self-registration, or an internal account are unavailable.**
- Instead, record a concise `fact` documenting the auth boundary (e.g., *"no self-registration on `e.target.com`; authenticated paths require operator-provided credentials"*), immediately close the intent as `done` (or pivot to unauthenticated attack surface), and keep the task running smoothly without stalling or pausing.
