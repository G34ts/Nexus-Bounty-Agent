## 2026-11-10 — second pass (after the 16:22 scan)

A real 60-minute scan on the proxied target produced three complaints: katana
"truncating" at 20,000 lines, five families `skipped · request budget
exhausted`, and nuclei 0 matches over 2,022 templates × 36 endpoints. Two of
the three were real defects; the third was a coverage number, not a broken
scanner.

### Fixed — script budget is now cost-based

`jwt`, `graphql`, `proto`, `bypass_403`, `deser` starved while `cors` and
`host_header` finished with requests to spare. Cause: the split used a relative
*weight* (value of a family) instead of a *cost* (requests a family needs), so
jwt got 21 requests for six targets at ~5 each. Now:

- every family declares `cost` = payloads per parameter
  (`lib/scripts/family-scripts.js` COST);
- `runProbe` ranks targets once, estimates `cost × points × targets` using the
  same `pointsFor()` the probes use, and shrinks targets-per-family until the
  plan fits inside 90% of the budget;
- quota = `need + 2`; a budget below one target per family falls back to equal
  shares; nothing is ever "skipped for the budget";
- the stage logs `budget plan · 600 request(s) · 36 baseline · 3/6 target(s) per
  family · ~405 request(s) planned` and, when breadth is cut, the exact
  `scriptBudget` needed for full breadth.

`tests/budget-plan-test.js` — 14 assertions across 600/120/60-request plans.

### Fixed — the katana 20,000-line notice

The cap is on the live log and the events table; `<scan>.katana.out` keeps every
URL and the funnel reads that file, so the 2.16M-URL crawl was never truncated.
The message now says the artifact is complete and names `NEXUS_MAX_LINES`.

### Answered — nuclei 0 matches

161,594 requests / 2,022 templates / 36 endpoints ≈ 2.2 requests per pair, no
rejections, no challenge page: the templates really did run. With a 60-minute
budget the fitter can only reach ~36 endpoints at that template count, so
"0 findings" is a statement about 36 URLs, not about the target. Widening
severity or tags makes the endpoint count smaller, not the coverage larger.

Recommended split (documented in the answer, not in code):

- nuclei: `severity=critical,high`, tags `cve,exposure,misconfig,default-login,
  takeover,panel,api,graphql,jwt,oauth` (drop `xss,sqli,lfi,...` — those are the
  script stage's job and nuclei needs `-dast` + a parameter to fuzz them);
- `maxEndpoints=150`, `timeoutMinutes=90`, `rateLimit=150` for the mapping run;
- `scriptBudget=900` (the planner prints the number it needs).

### Still open (next pass)

1. **New templates from writeups.** Five shipped this pass
   (`jwt-alg-confusion`, `oauth-state-missing`, `graphql-suggestions`,
   `secret-in-js`, `email-html-injection`, `csrf-token-absent`) and the
   writeup KB grew to 40 cases / 24 FP classes. Still candidates, each needing a
   lab fixture before it ships (the rule stays "no template without a verifier
   that fails on a safe app"):
   `subdomain-takeover` (needs DNS resolution + provider fingerprint, so it is a
   recon stage, not a request probe), `websocket-hijack` (needs a WS client in
   `ctx`), `session-fixation` (needs a pre-auth session mint, which the engine
   has no primitive for yet), `dependency-confusion` (registry resolution, no
   HTTP target).
2. **~~Scan-level roles~~ - DONE and tested.** `probe-stage` passes
   `options.roles`, the scan options validate `roles`, `runProbe` builds
   `ctx.roles`/`ctx.roleHeaders`, and `probeCrossAccount` proves BOLA on
   numeric-id URLs. `tests/scan-roles-test.js` (11 assertions) pins the
   vulnerable / secure / catch-all handlers. Still API-only: the Advanced panel
   has no roles field.
3. Multi-round `burst()` for rate-limited targets.
4. Probe note cell click-to-expand (`public/app.js: renderProbeScripts`).

# Where we stopped — 2026-11-10

The BSOD note was written on 2026-11-09. This is the recovery state on the
Josua endpoint after pulling `bdc28b9` and finishing the item that was lost.

## Repo state (measured, not remembered)

- Pulled `753134d..bdc28b9` (`--ff-only`): the resume note, the burst fix and
  the family-scripts docs were already on `origin/main`.
- `tests/scan-probe-test.js` is **rewritten** and in the suite (see below). The
  NUL corpse on the `sthjo` endpoint was never recoverable; that rewrite is a
  new file, not a restore.
- `npm test` — **28 suites, 580 assertions, 0 failed, exit 0**.
- No all-NUL file anywhere in the working tree (`find` + byte check); the only
  zero-byte files are runtime artifacts under `logs/` and the SQLite WAL.

## Item 1 — DONE: scan active-probe test

`options.activeProbe` was wired but untested. The stage now lives in
`lib/probe-stage.js` with `store`, `broadcast`, `logDir` and `runProbe` injected,
and `server.js` calls it through a thin wrapper. `tests/scan-probe-test.js`
proves:

- the endpoint artifact is parsed, junk is rejected and duplicate parameter sets
  are collapsed;
- a proven family persists a finding with `templateId: family:<id>` and the
  scan id attached;
- a WAF block yields `status: blocked`, zero findings and does **not** throw or
  fail the stage;
- a missing artifact is a skip (`reason: no-endpoints`), not a crash.

This is stronger than driving the whole HTTP scan: it tests the integration
boundary without a 40-second pipeline and without needing a mock that lies about
an out-of-apex lab host.

## Item 2 — DONE: the advanced set

Ten second-generation templates, all lab-verified, all in
`tests/scripts-test.js` (39/39 templates fired):

| Template | Severity | Proof |
|---|---|---|
| `oauth-redirect` | High | 3xx to attacker host carrying `code` |
| `cache-deception` | High | private marker without a cookie + HIT |
| `mass-assignment` | High | role persisted and read back |
| `jwt-kid` | Critical | admin endpoint accepts an empty-key HMAC |
| `graphql-bola` | High | aliases return other users' objects |
| `upload-stored-xss` | High | fetched upload is `image/svg+xml` with the marker |
| `reset-poisoning` | High | reset link built from `X-Forwarded-Host` |
| `nextjs-middleware-bypass` | Critical | 403 → 200 with the loop header |
| `price-manipulation` | High | negative quantity → total −500 |
| `request-smuggling` | Critical (likely) | probe hangs past a fast baseline |

New engine primitive: `ctx.raw()` on `node:net`/`node:tls`, so conflicting
`Content-Length`/`Transfer-Encoding` headers reach the wire. New runner:
`npm run advanced`. Research trail: `docs/advanced-research.md`.

## Item 3 — DONE: one script per family + pre-scan stage

- `lib/scripts/family-templates.js` adapts all 19 declarations into registry
  templates (`family-xss`, `family-open-redirect`, …), with method/body params
  and the writeup named in the description. `npm run script -- family-xss
  --target "...?q=1"` runs one family; intrusive families need `--confirm`.
- Scans gain `options.scriptStage`: a `script` stage between katana and nuclei,
  all 19 verifiers on the ranked `endpoints.txt`, budget 20–600 (default 200),
  hits persisted as `family:<id>`. The console shows a sixth `script` chip.
- The terminal announces the set before subfinder:
  `[script] preflight · 19 family scripts · 232 payload(s) · 200 request budget`
  and `[script] armed · xss, sqli, …`. Frame order is pinned by
  `tests/script-stage-test.js`.
- When the stage runs, the post-nuclei active probe is skipped (same verifiers,
  no double spend).

Tests added: `tests/family-templates-test.js` (10 assertions) and
`tests/script-stage-test.js` (12 assertions).

Tests added: `tests/smuggling-test.js` (7 assertions, raw wire + desync +
fast-400 negative), `tests/scan-probe-test.js` (12 assertions).

## Item 4 — DONE: two-account session roles

`lib/scripts/roles.js` + `as` on `ctx.http` / `ctx.raw` / `ctx.burst`.

- Up to eight named identities from `--roles-file` (JSON array, name → entry
  map, or bare credential strings). A role replaces `Cookie` and
  `Authorization`, never merges; `anon` strips both; an unknown name throws
  with the list instead of falling back to the base session.
- Framing headers (Host, Content-Length, Transfer-Encoding, Connection) are
  rejected in a role file: identity is not a request shape.
- `idor-cross-account` reads one object as its owner, then as a second account.
  It reports only when the attacker response contains values that are in the
  victim object and absent from the attacker's own object, with a catch-all
  control (a ghost id must not return the same body) and a 401/403/404
  negative.
- `tests/roles-test.js`: 28 assertions across vulnerable / secure / catch-all
  handlers, single-identity refusal, wire semantics for `as` and `anon`, and a
  scan of the whole run result for credential sentinels.

Not wired yet: the scan script stage still runs the family probes with one
identity. A scan option `roles` would let `family-graphql` run cross-account
too; the engine already accepts it, only `lib/probe-stage.js` needs to pass it
through.

## Still optional (not blockers)

1. Probe note cell: click-to-expand instead of the `title` tooltip
   (`public/app.js: renderProbeScripts`).
2. Multi-round `burst()` (n × concurrency, same value) for targets that
   rate-limit a single wide burst.
3. Smuggling confirmation: a follow-up request that returns the smuggled prefix.
   Deliberately manual — it can poison other users on a shared front-end.
4. ~~A two-account session vault~~ - done in this pass, see Item 4 above.

## Next session first command

```
cd "C:\Users\Josua\Desktop\NexusBountyAgent" && git log --oneline -3 && npm test | tail -5
```

## Note for the other endpoint

`sthjo`'s `docs/TODO-tomorrow.md` says "rewrite scan-probe-test.js". That is now
done on this endpoint and pushed; pull `origin/main` before writing it again.