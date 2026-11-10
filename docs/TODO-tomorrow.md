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