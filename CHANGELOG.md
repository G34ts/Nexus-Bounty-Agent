# Changelog

All notable changes to NEXUS-BOUNTY. Versions follow SemVer; patch releases
carry backwards-compatible feature additions or fixes that do not change an
existing contract.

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