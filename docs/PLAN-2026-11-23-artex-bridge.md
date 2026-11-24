# ARTEX bridge — integration plan

**Status:** Phase 2 read-only MVP shipped · **Date:** 2026-11-23
**Code changes:** `lib/mcp-bridge.js`, `server.js`, `public/index.html`, `public/app.js`, `public/app.css`, `tests/mcp-bridge-test.js`
**ARTEX reference:** `https://github.com/BaaRai/ARTEX` (AGPL-3.0), routes inspected from
`server/server.go` on `main` at plan time. Pin a commit/tag before implementation.

## Status — 2026-11-23

Shipped the read-only MVP described in §8 Phase 2:

- `POST /mcp`, JSON-RPC 2.0, Bearer `ARTEX_BRIDGE_TOKEN`, sessions, 256 KB cap,
  timing-safe auth and audit rows.
- Three tools only: `nexus_scan_coverage`, `nexus_scan_candidates`,
  `nexus_reconstruct`.
- `GET /api/artex/status`, `GET /api/artex/test` and the **ARTEX** sidebar page
  (setup steps, bridge state, tool schemas, coverage/finding previews, recent
  calls, copy-MCP-URL) plus `public/artex.html` / `docs/ARTEX.md`.
- `tests/mcp-bridge-test.js` covers protocol, route auth, all three tools, the
  attempt-vs-review conflict, unknown ids and the body cap. Full suite:
  126 chained suites / 2,639 assertions.

Deferred exactly as §7 says: `nexus_start_scan`, `nexus_review`, ARTEX REST
task creation and finding import. No ARTEX container was required for this
slice; the route was exercised against a seeded Nexus DB.

---

## 1. What this integrates

ARTEX is an LLM-driven planner/worker platform with two graphs (assets, exploration), a
recording proxy, approvals and PostgreSQL. Nexus is a deterministic scanner with
experiments, coverage, a reportability gate and a review corpus.

The bridge has **two directions**, and they are deliberately not symmetric:

```
ARTEX worker ── MCP tool call ──► Nexus  (primary: deterministic scan + evidence)
ARTEX REST API ◄── read/status ── Nexus  (secondary: task/finding visibility)
```

The primary path is **ARTEX → Nexus over MCP**. ARTEX already supports remote MCP
(Streamable HTTP or SSE, `Authorization: Bearer`). Nexus exposes a small, token-gated MCP
server; ARTEX workers get tools such as `nexus_start_scan` and `nexus_scan_coverage`.
That direction needs no ARTEX schema changes and keeps the reportability authority in
Nexus.

The secondary path is **Nexus → ARTEX REST** for the sidebar page: test the connection,
create a task from a Nexus scan, list ARTEX tasks/findings, and display ARTEX coverage.
It is read-mostly because ARTEX has no public "create finding" HTTP route: findings are
written by its agent tools (`addFinding`), not by `POST /api/exploration/findings`.

The sidebar page is the operator surface for both directions: one place to configure the
endpoint, see status, hand off a scan, and read what ARTEX found.

---

## 2. Sidebar and page

### Placement

New item in the existing `.sidenav`, after **Agent** and before **Burp**:

```html
<a href="#artex" data-view="artex" title="ARTEX bridge">
  <svg viewBox="0 0 24 24" ...><!-- two linked nodes --></svg>
  <span class="nav-label">ARTEX</span>
  <span class="navdot" id="artex-dot" hidden aria-label="ARTEX connected"></span>
</a>
```

Files: `public/index.html` (nav + new `<section class="view" id="view-artex" hidden>`),
`public/app.js` (`PAGES.artex`, `setPage('artex')` loader, event wiring), existing CSS
classes only; no new design system.

### Page wireframe

```
┌ ARTEX bridge ────────────────────────────────────────────────────────────┐
│ [● connected]  http://artex.local:8787      token: configured   [Test]   │
│ ARTEX build: v0.7.x        Nexus MCP: /mcp  [copy URL] [rotate token]    │
├───────────────────────────────┬──────────────────────────────────────────┤
│ SEND TO ARTEX                 │ READ FROM ARTEX                          │
│ Scan:  [scan_mwsq08yf ▼]      │ Task: [my-task ▼]  [refresh]             │
│ Target: example.com           │ Findings: 12 · verified 3 · reportable 1 │
│ [Create ARTEX task]           │ Coverage: 41 assets · 9 untested         │
│ [Push assets]  [Handoff .md]  │ [Open in ARTEX]                          │
├───────────────────────────────┴──────────────────────────────────────────┤
│ MCP TOOLS FOR ARTEX WORKERS                                              │
│ initialize · tools/list · tools/call                                     │
│ nexus_start_scan  nexus_scan_status  nexus_scan_coverage                 │
│ nexus_scan_candidates  nexus_reconstruct  nexus_export                   │
│ [copy ARTEX System → MCP snippet]                                        │
├──────────────────────────────────────────────────────────────────────────┤
│ RECENT SYNC                                                              │
│ 14:02  task created   scan_mwsq08yf → ARTEX task #42   ok                │
│ 14:01  connection     GET /api/health                  ok (212 ms)       │
└──────────────────────────────────────────────────────────────────────────┘
```

Empty state: "No ARTEX endpoint configured" with the exact env var names.
Every failure shows the HTTP status and the ARTEX error body, never a generic "failed".

---

## 3. ARTEX API surface used

Inspected routes (all under ARTEX's own auth):

| Purpose | Route | Notes |
|---|---|---|
| Health | `GET /api/health`, `GET /api/ready` | connection test |
| Auth | `POST /api/auth/login` | returns JWT; see auth limitation |
| Tasks | `GET /api/tasks`, `POST /api/tasks`, `GET /api/tasks/{id}` | create task payload includes `name`, `description`, `goal`, `timeout_seconds` |
| Task assets | `POST /api/tasks/{id}/assets` | push Nexus assets; payload to confirm |
| Task coverage | `GET /api/tasks/{id}/coverage` | asset coverage panel |
| Findings | `GET /api/exploration/findings?task=…`, `GET /api/exploration/findings/{id}` | read-only list/detail |
| Finding update | `PATCH /api/exploration/findings/{id}` | `{status, report_state, severity}` only |
| Export | `GET /api/exploration/findings/export` | report/CSV/JSON |
| MCP registry | `GET/POST /api/mcp`, `GET /api/mcp/{id}/tools` | ARTEX as MCP **client** |
| Traffic | `GET /api/traffic`, `POST /api/traffic/ingest` | evidence, not copied into Nexus |

Contract rules:
- **Pin the ARTEX version.** Persist the observed build/version and refuse the
  "create task" action on an unknown major.
- Treat every route as unstable. A missing route disables that card, not the whole page.
- No undocumented route becomes a dependency without a fixture in `tests/`.

### Auth limitation

ARTEX exposes JWT login, not a documented long-lived service token. Three options:

1. **v1 (recommended):** `ARTEX_TOKEN` env holds an operator-supplied JWT; Nexus keeps it
   in memory only and shows "configured/expired", never the value.
2. Optional login helper: `ARTEX_USER`/`ARTEX_PASSWORD` mint a JWT on boot and refresh
   before expiry. This stores a credential, so it is opt-in and never written to SQLite.
3. If neither is set, only the MCP direction and the static handoff bundle work.

Token values never enter `/api/artex/status`, logs, audit rows or the DOM. `redact()`
covers error text before it is stored.

---

## 4. Nexus MCP bridge

### Transport

`POST /mcp` — JSON-RPC 2.0 over HTTP (Streamable HTTP), plus optional `GET /mcp` for SSE
only if ARTEX's `http` transport requires it. Start with request/response JSON:

- `initialize` → protocol version, server info, capabilities `{tools:{}}`
- `notifications/initialized` → 202
- `tools/list` → six tools with JSON Schemas
- `tools/call` → `{content:[{type:'text',text:JSON}], isError?}`
- `ping` → `{}`

Session header `Mcp-Session-Id` is generated per initialize and required for subsequent
calls. Body cap 256 KB; timeout 30 s; one in-flight scan per session by default.

### Tools

| Tool | Input | Output | Writes |
|---|---|---|---|
| `nexus_start_scan` | `target`, optional `options` | `{scanId}` | starts a scan |
| `nexus_scan_status` | `scanId` | status/stage/counts | no |
| `nexus_scan_coverage` | `scanId` | funnel, telemetry, discovery, gaps | no |
| `nexus_scan_candidates` | `scanId` | withheld rows + attempt/review split | no |
| `nexus_reconstruct` | `findingId` | observation, review, missing evidence | no |
| `nexus_export` | `scanId`, `format` | markdown text | no |
| `nexus_review` *(off by default)* | assessment/disposition/code/refs | updated finding | yes |

`nexus_review` is disabled until ARTEX's approval gate can wrap it; enabling it without a
gate is a policy change, not a config toggle.

### Security

- Bearer `ARTEX_BRIDGE_TOKEN`, timing-safe compare; 401 on mismatch.
- Disabled unless `ARTEX_BRIDGE_TOKEN` is set; never starts on a non-loopback bind
  without a token.
- Tool allowlist; no shell, no arbitrary URL fetch, no SQL passthrough.
- Scan targets still pass Nexus's existing scope/private-host guard.
- Rate limit per token; audit `mcp.tool` with tool name and scan id, never arguments
  that may contain credentials.
- CORS not enabled; ARTEX calls server-to-server.

---

## 5. Data mapping

| Nexus | ARTEX | Direction | Rule |
|---|---|---|---|
| target / assets | company / asset graph | Nexus → ARTEX | push domain, subdomains, hosts, endpoints; dedupe by origin+path |
| scan | task | Nexus → ARTEX | task description carries scan id + coverage headline; goal from operator |
| experiment | evidence / traffic | ARTEX → Nexus (read only) | never copy raw traffic into SQLite |
| finding | finding node | ARTEX → Nexus display | read-only panel; no import into Nexus findings |
| review / reason code | finding status / note | both | map `reportable → report-ready`, `informational → informational`, `refuted → false-positive`; never merge candidates into a report |
| coverage funnel | asset coverage | Nexus → ARTEX | summary text + asset list, not a new graph |

Identity key: `origin + pathname + fingerprint`. Titles are not keys; both tools already
normalise endpoints differently.

---

## 6. Benefits

1. **Deterministic evidence inside an LLM loop.** ARTEX workers can ask what was actually
   reached and attempted instead of re-deriving it from logs.
2. **Fewer hallucinated findings.** `nexus_scan_candidates` and `nexus_reconstruct` return
   the observation/review split and missing evidence, which the worker can quote.
3. **Coverage-aware planning.** ARTEX's planner gets untested classes/hosts from Nexus and
   can spend intents on gaps, not on re-scanning the same surface.
4. **Better reports.** Nexus's reportability gate stays authoritative; ARTEX's report can
   consume the same decision instead of inventing a second one.
5. **Traffic + retest where they belong.** ARTEX keeps the intercepted request/response and
   retest workflow; Nexus keeps the redacted experiment and reason code.
6. **One operator surface.** Sidebar page removes copy-pasting URLs/tokens/task ids between
   two dashboards.
7. **No schema fork.** Both directions use HTTP/MCP; no ARTEX migration and no Nexus schema
   change for the bridge itself.

---

## 7. Limitations and risks

| Limitation | Impact | Mitigation |
|---|---|---|
| ARTEX has no public create-finding route | Nexus findings cannot be pushed as ARTEX findings over REST | use MCP/agent path; sidebar offers a handoff bundle, not a fake sync |
| JWT auth, no documented service token | token expiry; storing credentials is sensitive | env token, memory only; optional login helper is opt-in |
| ARTEX routes are not a stable public API | upgrades can break cards | version gate, per-card degradation, contract fixtures |
| Two scanners on one target | double traffic, rate-limit/ban risk | Nexus budget cap when ARTEX is active; one deterministic pass; host pacing |
| Different evidence models | copying traffic into Nexus breaks redaction assumptions | read-only display; no raw traffic in SQLite |
| Asset graphs are separate | duplicate assets, inconsistent coverage | shared identity key; push-only in v1; no auto-merge |
| MCP bridge is new attack surface | token leak / tool abuse | loopback + Bearer + allowlist + audit + rate limit |
| AGPL-3.0 | combined distribution obligations | keep separate processes; no ARTEX code copied into Nexus |
| Docker networking | container cannot reach `127.0.0.1:3000` | `host.docker.internal` (Desktop) or bridge gateway; token required |
| No real-time sync | stale task/finding panel | manual refresh + ETag/last-seen; SSE later |
| UI state complexity | sidebar page becomes another dashboard | read-only by default; actions are explicit buttons with confirm |

Explicit non-goals for v1:
- no bidirectional finding merge;
- no automatic ARTEX task creation on every Nexus scan;
- no raw traffic import;
- no `nexus_review` write tool;
- no change to Nexus reportability or learning gate.

---

## 8. Implementation phases

### Phase 0 — contract + fixture (no UI)
- Pin ARTEX tag/commit; record build/version.
- Implement `lib/artex-client.js` (fetch, timeout, JWT, error mapping, redaction).
- Fake ARTEX server in `tests/fixtures/artex-server.js` with health/login/tasks/findings.
- **Accept:** client tests pass against the fake; a real disposable ARTEX container answers
  `/api/health` and `GET /api/tasks`; no route is assumed without a fixture.

### Phase 1 — sidebar shell
- Add nav item, `PAGES.artex`, `#view-artex`, status card, test button, recent-sync list.
- Backend: `GET /api/artex/status`, `POST /api/artex/test`, config read from env.
- **Accept:** item appears after Agent; page loads with no endpoint; token never rendered;
  401/500/timeout each show a distinct message; existing sidebar collapse still works.

### Phase 2 — MCP bridge
- `lib/mcp-bridge.js`, `POST /mcp`, Bearer token, tools `list`/`call`.
- Six read tools + `nexus_start_scan`.
- **Accept:** `initialize`/`tools/list`/`tools/call` fixture tests; ARTEX `System → MCP`
  lists the tools; a worker can call `nexus_scan_coverage`; wrong token 401; tool errors
  are `isError` with a message, not a crash.

### Phase 3 — task handoff and read-back
- `POST /api/artex/tasks` from `scanId`/`targetId`; push assets; store task id mapping.
- `GET /api/artex/tasks/:id/findings`, `/coverage`; sidebar table.
- **Accept:** creating a task from a scan shows the task in ARTEX; coverage/finding counts
  match ARTEX's own UI; a failed asset push leaves the task created and says so; mapping
  is idempotent on retry.

### Phase 4 — evidence handoff
- `GET /api/scans/:id/artex-bundle` (JSON/MD): coverage, candidates, experiment/review
  split, no raw traffic. Optional ARTEX skill/playbook text.
- **Accept:** bundle validates against a schema; contains no token, no raw response body,
  no unredacted URL credentials; ARTEX worker/skill can consume it.

### Phase 5 — hardening and docs
- Rate limits, audit rows, `ARTEX_ENABLED=0` kill switch, README/docs, UI browser test.
- **Accept:** full Nexus suite green; security tests cover token compare, body cap,
  allowlist, SSRF URL validation; page works with ARTEX down; rollback is one env var.

---

## 9. Test plan

| Layer | Test | Asserts |
|---|---|---|
| unit | `tests/artex-client-test.js` | URL validation, JWT header, timeout, 401/404/500 mapping, redaction |
| unit | `tests/artex-mapping-test.js` | identity key, disposition map, asset dedupe, idempotent task mapping |
| unit | `tests/mcp-bridge-test.js` | initialize, tools/list, tools/call, unknown tool, bad token, body cap |
| integration | `tests/artex-bridge-test.js` | fake ARTEX: status, task create, findings read, failure per card |
| browser | `tests/artex-page-test.js` | nav item, empty state, connected state, token never in DOM |
| security | in the above | timing-safe compare, no secret in logs/audit, allowlist only |
| regression | `npm test` | existing 125 suites stay green |

---

## 10. Rollout and rollback

- Feature flag: `ARTEX_ENABLED` (default `0`). With `0`, nav item is hidden and routes 404.
- Env: `ARTEX_URL`, `ARTEX_TOKEN` (or `ARTEX_USER`/`ARTEX_PASSWORD` for the opt-in helper),
  `ARTEX_BRIDGE_TOKEN`.
- Rollback: unset `ARTEX_ENABLED`; no schema migration to reverse. Task-id mapping lives in
  a small local table or `config/artex-links.json`; deleting it does not affect scans.
- Never auto-start MCP on a public bind. If `NEXUS_BIND` is not loopback, require
  `ARTEX_BRIDGE_TOKEN` or refuse to mount `/mcp`.

---

## 11. Open questions

1. Does the operator want Nexus to create ARTEX tasks automatically on scan completion, or
   only on an explicit button?
2. Which ARTEX company/scope should a Nexus target map to when multiple companies match?
3. Is the JWT acceptable, or should ARTEX add a service token before this ships?
4. Should ARTEX findings ever be imported into Nexus review rows? Current plan says no.
5. Is `nexus_review` ever enabled, and behind which ARTEX approval rule?

---

## 12. License note

ARTEX is AGPL-3.0. This plan keeps it a separate service reached over HTTP/MCP; no ARTEX
source is copied into Nexus. If Nexus is later distributed together with a modified ARTEX,
the AGPL obligations for that combined distribution must be reviewed separately.