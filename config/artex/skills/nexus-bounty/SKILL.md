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

## Available Nexus MCP Tools (Read-Only)
1. `nexus_scan_list` — list recent scans and reportable/withheld counts.
2. `nexus_scan_coverage` — full coverage ledger and untested/filtered/throttled gaps.
3. `nexus_scan_surface` — live hosts, ranked endpoints, and mined JSON/form/GraphQL/path-ID injection points.
4. `nexus_target_profile` — scope rules, WAF vendor/gaps, and target traits.
5. `nexus_findings` — list all findings for a scan with proof state and reportability flag.
6. `nexus_scan_candidates` — separate reportable vs withheld candidates with conflict flags.
7. `nexus_reconstruct` — observation vs human review split and experiment provenance for one finding.
8. `nexus_finding_repro` — deterministic curl recipe, baseline/test/control refs, and limitations.
9. `nexus_payload_pack` — lab-proven payload library and WAF gap notes by vulnerability family.
