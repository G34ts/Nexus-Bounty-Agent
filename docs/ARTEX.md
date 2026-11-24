# ARTEX × Nexus — setup, operation and every case

**Status:** 9-tool read-only MCP bridge + Nexus→ARTEX REST handoff/reconciliation + Opus 5.5 skill + `npm run artex:wire` shipped; live ARTEX calls verified.
**Audience:** the operator running both tools on one machine or on a Docker host.
**Related:** `docs/PLAN-2026-11-23-artex-bridge.md` (design), `docs/QA-REVIEW-2026-11-23.md`
(the defects that keep `start_scan` disabled).

**Verified:** `tests/mcp-bridge-test.js` 26/26, `tests/artex-ui-test.js` 9/9; full suite 127
chained commands / 2,650 assertions, 0 failures. The ARTEX container itself is not part of that run.

---

## 1. The mental model

Two different jobs:

| System | Job | Owns |
|---|---|---|
| **Nexus** | deterministic scan + evidence ledger | attempts, coverage, findings, human reviews, reportability |
| **ARTEX** | LLM planner/worker with its own tools | task graph, exploration graph, intercepted traffic, its own findings |

MCP is the phone line between them, not a sync daemon. ARTEX does not receive
Nexus data automatically. An ARTEX worker must decide to call a Nexus tool. The
bridge gives that worker five read-only questions:

1. **Which scans exist, and what is their state?**
2. **What rows does one scan hold, and which are reportable?**
3. **What did Nexus actually cover on this scan, and what is still unknown?**
4. **Which rows are reportable, which are withheld, and where is the conflict?**
5. **What exactly happened on this one finding?**

Nexus never starts a scan for ARTEX, never writes an ARTEX review, and never
imports ARTEX traffic. That boundary is deliberate: two systems writing the same
finding is how evidence diverges.

```
Operator
  ├─ Nexus :3000  ── POST /mcp (Bearer) ◄── ARTEX worker
  │      │                                   │
  │      └─ SQLite evidence ledger           └─ PostgreSQL + traffic proxy
  └─ ARTEX :8787 (Docker)
```

---

## 2. Prerequisites

- Node.js 20+ and the repo dependencies (`npm install`).
- A Nexus database with at least one completed scan.
- ARTEX running (Docker Compose) if you want a live client test.
- Network path from the ARTEX container to the Nexus listener.
- A dedicated random token. Do not reuse `NEXUS_API_TOKEN`.

---

## 3. Nexus setup

### 3.1 Generate a token

```bash
# Linux/macOS
export ARTEX_BRIDGE_TOKEN="$(openssl rand -hex 24)"

# PowerShell
$env:ARTEX_BRIDGE_TOKEN = -join ((1..48) | ForEach-Object { '{0:x}' -f (Get-Random -Max 16) })
```

### 3.2 Start Nexus

Loopback only — correct when ARTEX runs on the same host and can reach the
host loopback (or when a reverse proxy does the hop):

```bash
ARTEX_BRIDGE_TOKEN="$ARTEX_BRIDGE_TOKEN" npm start
```

Docker Desktop / Podman, where the container reaches the host through
`host.docker.internal`:

```bash
NEXUS_BIND=0.0.0.0 \
NEXUS_API_TOKEN="<separate-api-token>" \
ARTEX_BRIDGE_TOKEN="$ARTEX_BRIDGE_TOKEN" \
npm start
```

`NEXUS_BIND=0.0.0.0` exposes the console and the read-only API on every
interface. Restrict port 3000 with the host firewall, or bind a specific Docker
bridge address instead. The MCP route still requires its Bearer token; the
mutating API routes require `NEXUS_API_TOKEN`.

The Host guard accepts `127.0.0.1:<port>`, `localhost:<port>`,
`host.docker.internal:<port>`, `gateway.docker.internal:<port>` and
`host.containers.internal:<port>`. For anything else (a reverse proxy, a custom
bridge IP), add it explicitly:

```bash
NEXUS_ALLOWED_HOSTS="nexus.internal:3000,172.17.0.1:3000"
```

### 3.3 Verify before touching ARTEX

```bash
curl -s http://127.0.0.1:3000/api/health
curl -s http://127.0.0.1:3000/api/artex/status
```

`status.enabled` must be `true`, `tools` must have five entries, and the token
must not appear anywhere in the response.

Run the protocol self-test:

```bash
curl -s http://127.0.0.1:3000/api/artex/test
# {"ok":true,"protocol":"2024-11-05","tools":["nexus_scan_coverage", ...]}
```

This is **Nexus testing its own bridge**, not ARTEX calling it.

---

## 4. ARTEX setup

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env
# set POSTGRES_PASSWORD (and an LLM provider if you want planning)
docker compose up -d --build
```

Open `http://localhost:8787`. On first visit `/setup` asks for the one-time token:

```bash
docker compose logs artex | grep "Setup token"
```

Then:

1. Open **System → MCP**.
2. Add a remote server.
3. URL: `http://host.docker.internal:3000/mcp` (Docker Desktop) or the
   Docker bridge gateway / host IP on Linux.
4. Header: `Authorization: Bearer <ARTEX_BRIDGE_TOKEN>`.
5. Transport: **Streamable HTTP** (plain JSON responses). This bridge does not
   serve a `GET /mcp` SSE stream; do not select SSE-only.
6. Save and refresh the tool list. Expect exactly:
   `nexus_scan_list`, `nexus_findings`, `nexus_scan_coverage`, `nexus_scan_candidates`, `nexus_reconstruct`.

A passing Nexus self-test does not prove ARTEX can reach the URL. The proof is
ARTEX listing the tools and then calling one.

### 4.1 Native Windows fallback (no Docker, no WSL)

This was tested on 2026-11-24 with **ARTEX 0.7.0 windows/amd64** and **PostgreSQL
17.0 portable**. It works when Docker and WSL are absent. Use a stable directory
for a permanent install; the commands below use `C:/artex-local` as the example.

```bash
# 1. ARTEX release + PostgreSQL binaries
curl -L -o artex.zip https://github.com/BaaRai/ARTEX/releases/download/v0.7.0/artex-0.7.0-windows-amd64.zip
unzip artex.zip -d C:/artex-local/artex
curl -L -o pgsql.zip https://get.enterprisedb.com/postgresql/postgresql-17.0-1-windows-x64-binaries.zip
unzip pgsql.zip -d C:/artex-local/pgsql

# 2. Throwaway PostgreSQL cluster on 5433
C:/artex-local/pgsql/pgsql/bin/initdb.exe -D C:/artex-local/pgdata -U artex -A trust --encoding=UTF8
C:/artex-local/pgsql/pgsql/bin/pg_ctl.exe -D C:/artex-local/pgdata   -o "-p 5433 -h 127.0.0.1" -l C:/artex-local/pg.log start
C:/artex-local/pgsql/pgsql/bin/createdb.exe -h 127.0.0.1 -p 5433 -U artex artex
```

`config.json` next to `artex.exe`:

```json
{
  "database": {
    "host": "127.0.0.1",
    "port": 5433,
    "user": "artex",
    "password": "",
    "dbname": "artex",
    "sslmode": "disable"
  },
  "skill_dir": "C:/artex-local/artex/skills"
}
```

Start it (the Windows binary has no Unix privilege drop, so pass `-1`):

```bash
ARTEX_CONFIG=C:/artex-local/artex/config.json C:/artex-local/artex/artex.exe   -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788   -exec-uid -1 -exec-gid -1   -data C:/artex-local/artex/data
```

The setup token is printed once on stderr, for example:

```text
[auth] no admin password is set. Setup token for the /setup page: <token>
```

Open `http://127.0.0.1:8787`, finish `/setup`, then add Nexus under
**System → MCP**. Health checks:

```bash
curl -s http://127.0.0.1:8787/api/health   # {"ok":true}
curl -s http://127.0.0.1:8787/api/ready    # {"ready":true}
```

**Tested result:** the MCP page showed `nexus · HTTP · ok`, five tools
(`nexus_scan_list`, `nexus_findings`, `nexus_scan_coverage`, `nexus_scan_candidates`,
`nexus_reconstruct`), and a
real `nexus_scan_coverage` call through ARTEX's own `mcphttp` client returned the
live Nexus ledger (241 ms). That is a platform-client call, not just a route
fixture.

Use `start.bat` instead of `artex.exe` when you want the restart supervisor. It
does not add `-exec-uid -1`; keep that flag in the command you use on Windows.

---

## 5. MCP contract

`POST /mcp`, JSON-RPC 2.0, `Content-Type: application/json`.

### 5.1 Handshake

```json
{"jsonrpc":"2.0","id":1,"method":"initialize",
 "params":{"protocolVersion":"2024-11-05","capabilities":{},
           "clientInfo":{"name":"artex","version":"x"}}}
```

Response header: `Mcp-Session-Id: <id>`. Every later request must send that
header. `notifications/initialized` returns `202` with no body.

### 5.2 List tools

```json
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
```

### 5.3 Call a tool

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call",
 "params":{"name":"nexus_scan_coverage","arguments":{"scanId":"scan_mwswj9iz_2b453f"}}}
```

Result shape:

```json
{"jsonrpc":"2.0","id":3,"result":{
  "content":[{"type":"text","text":"{...tool JSON...}"}],
  "isError":false}}
```

A tool-level failure stays HTTP 200 with `isError: true` and
`{error, detail}`. Auth and protocol failures use HTTP 401/400/404/413.

### 5.4 Curl proof

```bash
TOKEN="$ARTEX_BRIDGE_TOKEN"
BASE="http://127.0.0.1:3000"

SID=$(curl -s -D - -o /dev/null -X POST "$BASE/mcp" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}' \
  | tr -d '\r' | awk -F': ' 'tolower($1)=="mcp-session-id"{print $2}')

curl -s -X POST "$BASE/mcp" -H "Authorization: Bearer $TOKEN" \
  -H "mcp-session-id: $SID" -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
```

---

## 6. Tool reference

All five are read-only. No request reaches a target.

### 6.1 `nexus_scan_coverage`

Input:

```json
{"scanId":"scan_mwswj9iz_2b453f"}
```

Returns the same ledger the console renders: `scan`, `headline`, `funnel`,
`crawl`, `attempts`, `outcomes`, `states`, `findings`, `learning`, `evidence`,
`tooling`, `discovery`, `gaps`, `applicability`, `generated_at`.

Use it to decide where ARTEX should spend an intent:

- `gaps.untested` — detectors with no attempt row.
- `gaps.filtered` — blocked by the edge, not clean.
- `gaps.throttled` — rate-limited.
- `gaps.proven` — positive attempts, not necessarily human-confirmed.
- `findings.reportable` — the only rows a report may cite.

Real example (Bumble scan, 2026-11-23):

```json
{
  "scan":{"id":"scan_mwswj9iz_2b453f","target":"www.bumble.com","status":"completed"},
  "headline":"104 detector(s) · 119 attempt(s) · 2 proven · 93 no-signal · 11 inconclusive · 13 untested",
  "findings":{"total":2,"reportable":0},
  "discovery":{"extracted":230}
}
```

### 6.2 `nexus_scan_candidates`

Input:

```json
{"scanId":"scan_mwswj9iz_2b453f","limit":50}
```

Returns:

- `counts.total`, `counts.reportable`, `counts.withheld`
- `reportable[]` — id, severity, title, endpoint, state
- `withheld[]` — id, severity, title, endpoint, state, `attempt`, `review`,
  `conflict`, `note`
- `truncated`, `note`

`limit` is 1–200, default 50. Withheld rows are not findings; never submit one
without a human verdict.

### 6.3 `nexus_reconstruct`

Input:

```json
{"findingId":190}
```

Returns the finding, `evidence_summary` (`observation`, `review`, `conflict`,
`reportable`, `note`), `reconstructable`, `missing[]`, and compact experiment
rows with references. No raw response body, no proxy credentials.

The conflict shape:

```json
{"evidence_summary":{
  "observation":{"outcome":"proven"},
  "review":{"assessment":"refuted","disposition":"excluded"},
  "conflict":true,
  "reportable":false}}
```

### 6.4 `nexus_scan_list`

Input:

```json
{"limit":10}
```

Returns `count` and recent scans with `id`, `status`, `stage`, `target`,
`started_at`, `finished_at`, and `findings` (`total`, `reportable`,
`withheld`). Use it when the planner needs a real scan id before asking for a
ledger.

### 6.5 `nexus_findings`

Input:

```json
{"scanId":"scan_mwswj9iz_2b453f","limit":50}
```

Returns the scan summary, `counts` (`total`, `reportable`, `withheld`), and
per-finding `id`, `severity`, `title`, `endpoint`, `lifecycle`, `triage`,
`state`, and `reportable`. `limit` is 1–200. A row with `reportable:false` is
not a report claim; Nexus owns that decision.

---

## 7. End-to-end cases

### Case A — coverage-first planning

1. Nexus has a completed scan for the target.
2. ARTEX task starts.
3. Worker calls `nexus_scan_coverage(scanId)`.
4. Worker reads `gaps.untested` and chooses those classes instead of re-running
   the whole surface.
5. Worker runs its own tools; Nexus receives no traffic.

Prompt that makes this deterministic:

> Before scanning, call `nexus_scan_coverage` for scan `<id>`. Focus on
> `gaps.untested` and `gaps.filtered`. Do not repeat classes already marked
> `no-signal` unless you have new input.

### Case B — a refuted finding that looks proven

1. ARTEX sees a candidate in `nexus_scan_candidates`.
2. It calls `nexus_reconstruct(findingId)`.
3. Nexus returns `observation.outcome = proven`, `review.assessment = refuted`,
   `conflict = true`, `reportable = false`.
4. ARTEX must report it as **reviewed false positive**, not as a vulnerability.
5. If ARTEX disagrees, it can retest with its own traffic evidence and record a
   new finding in ARTEX. It must not rewrite the Nexus review.

This is the exact false-positive pattern from the 2026-11-23 batch: five
findings had a positive attempt and a human refutation.

### Case C — candidate vs reportable

`nexus_scan_candidates` separates them. A row is reportable only when Nexus's
single predicate says verified + eligible + not triage-closed. An ARTEX finding
count is not a reportable count; the two numbers answer different questions.

### Case D — Docker container cannot reach Nexus

Symptom: ARTEX says connection refused, timeout, or HTTP 421.

Fixes, in order:

1. Nexus bound `127.0.0.1` but ARTEX is in a container → start with
   `NEXUS_BIND=0.0.0.0` (and a firewall rule) or a bridge-IP bind.
2. Host header rejected with 421 → use `host.docker.internal` (now accepted) or
   add the exact `host:port` to `NEXUS_ALLOWED_HOSTS`.
3. Wrong URL → from inside the ARTEX container:
   `docker compose exec artex wget -qO- http://host.docker.internal:3000/api/health`
4. Linux without `host.docker.internal` → use the bridge gateway
   (`ip route | grep default`) or `--add-host=host.docker.internal:host-gateway`.

### Case E — ARTEX is not running yet

The Nexus page shows `ready`, five tools, zero sessions, zero calls. That is
correct. Nothing is integrated until an ARTEX worker performs `tools/list` and
`tools/call`; the page is a configuration and status surface, not proof of a
live client.

### Case F — wrong or missing token

- No `ARTEX_BRIDGE_TOKEN`: every `/mcp` request returns **404** and
  `status.enabled` is false. The bridge fails closed.
- Wrong Bearer: **401**, JSON-RPC error `-32001`.
- Token pasted with quotes/spaces: trim it; `Authorization: Bearer <token>`.
- Token rotated: restart Nexus and update ARTEX's MCP header. Sessions are
  in-memory and do not survive restart.

### Case G — missing session

`initialize` first, then send the returned `Mcp-Session-Id`. A direct
`tools/list` without it returns **400** and `initialize first`. A hand-written
curl that skips the handshake is not a valid client test.

### Case H — oversized request

The MCP route has its own **256 KB** cap. Larger bodies return **413** with a
JSON-RPC error. Do not raise it; tool arguments are ids and small limits.

### Case I — ARTEX findings are not imported

ARTEX has no public create-finding REST route. Nexus cannot push a Nexus finding
into ARTEX as a finding, and Nexus does not import ARTEX findings into its own
reportability model. The two stores remain authoritative for their own records.
A future write path needs ARTEX's approval gate and a stable API.

### Case J — task automation is not wired

Nexus does not create ARTEX tasks, push assets, or start tasks. The sidebar has
no "Create task" button. That is the next phase, not a broken button: the plan
requires discovery/telemetry fixes first (see QA review).

### Case K — version drift

ARTEX routes and MCP behavior can change between releases. Pin the ARTEX image
tag and re-run the five tool calls after an upgrade. A missing/changed route
disables one capability, not the Nexus page.

### Case L — Windows + WSL

WSL is useful only as the runtime for ARTEX's Linux/Docker stack. It does not
change Nexus or the bridge code. Check what is actually installed before
planning around it:

```bash
wsl --status
wsl -l -v
docker --version
```

On the machine this was written for (2026-11-24): `wsl --version` reports
3.0.5, firmware virtualization is on (`VirtualizationFirmwareEnabled=True`,
`HypervisorPresent=True`), but `wsl -l -v` says **no installed distributions**
and `wsl --status` says WSL2 cannot start because virtualization is not enabled
for WSL. Docker is not installed. In that state WSL adds nothing to ARTEX.

Enable it from an **administrator** PowerShell, then reboot:

```powershell
wsl --install --no-distribution
wsl --install -d Ubuntu
```

If the optional features are missing:

```powershell
dism.exe /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux /all /norestart
dism.exe /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart
```

Then install Docker Desktop with the WSL2 backend, or Docker Engine inside the
Ubuntu distro. Network paths:

| Nexus runs on | ARTEX runs in | URL from ARTEX |
|---|---|---|
| Windows | Docker Desktop (WSL2) | `http://host.docker.internal:3000/mcp` |
| Windows | Docker Engine inside WSL | `http://<windows-host-ip>:3000/mcp` (default gateway from `ip route`) |
| Inside the same WSL distro | Docker inside that distro | `http://127.0.0.1:3000/mcp` |

For the first two, start Nexus with `NEXUS_BIND=0.0.0.0` and a firewall rule.
For a Windows host IP, add `NEXUS_ALLOWED_HOSTS=<windows-host-ip>:3000`. The
Bearer token and the 256 KB cap are unchanged.

---

## 8. Data mapping

| Nexus | ARTEX | Direction | Rule |
|---|---|---|---|
| target / assets | asset graph | not wired | future asset push, identity key origin+path+fingerprint |
| scan | task | not wired | future task creation |
| experiment | evidence/traffic | read-only summary | no raw traffic copied |
| finding | finding | not imported | separate stores |
| review / reason code | finding status/note | not synced | Nexus remains reportability authority |
| coverage funnel | task coverage | read-only | `nexus_scan_coverage` |

---

## 9. Security model

- Dedicated Bearer token, timing-safe compare, never returned by any route.
- Disabled unless the env var is set; `/mcp` returns 404 when disabled.
- Sessions are in-memory, 30-minute TTL, bounded to 100. No session id in SQLite.
- 256 KB body cap, tool allowlist, no shell, no arbitrary URL fetch.
- Scan tools read the local store only; they cannot start traffic.
- Tool audit rows record tool name, scan id, success and duration; not full
  arguments.
- Host/DNS-rebinding guard stays in front of `/mcp`.
- `NEXUS_BIND=0.0.0.0` is an explicit operator decision; restrict the port.
- AGPL-3.0: keep ARTEX as a separate process. Do not copy its source into a
  separately distributed Nexus.

---

## 10. Limitations / non-goals

- No `nexus_start_scan`; no scan traffic from the bridge.
- No `nexus_review`; no write to findings or reviews.
- No ARTEX REST client, task creation, asset push, finding import or retest sync.
- No SSE endpoint; Streamable HTTP JSON only.
- No background sync or webhook. Calls happen only when an ARTEX worker makes
  them.
- No automatic conflict resolution. The tool reports the conflict; the planner
  must honor it.
- No live-platform test yet. Bridge route + protocol + UI are verified; ARTEX
  client is not.
- Read-only tool responses are summaries, not raw evidence; ARTEX keeps its own
  request/response capture.

---

## 11. Runbook

### Start

```bash
# terminal 1
ARTEX_BRIDGE_TOKEN="<token>" npm start

# terminal 2 (ARTEX)
cd ARTEX && docker compose up -d
```

### Verify

```bash
curl -s http://127.0.0.1:3000/api/artex/status
curl -s http://127.0.0.1:3000/api/artex/test
```

In ARTEX: System → MCP → refresh tools → expect five names.
In Nexus: ARTEX page → Recent calls → call `nexus_scan_coverage` from a worker.

### Rotate token

1. Stop Nexus.
2. Set a new `ARTEX_BRIDGE_TOKEN`.
3. Start Nexus.
4. Update the Bearer in ARTEX's MCP server settings.
5. Old sessions are gone; new `initialize` is required.

### Stop / rollback

Unset `ARTEX_BRIDGE_TOKEN` and restart. `/mcp` returns 404, the page shows
disabled, and no schema or data change is left behind. No migration to reverse.

---

## 12. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `status.enabled = false` | token unset | set `ARTEX_BRIDGE_TOKEN`, restart |
| 401 JSON-RPC `-32001` | wrong/whitespace token | paste exact token, `Bearer` prefix |
| 404 on `/mcp` | bridge disabled | set token; do not call `/mcp` without it |
| 400 `initialize first` | missing `Mcp-Session-Id` | run initialize, keep session header |
| 413 | body over 256 KB | send ids, not payload blobs |
| 421 MISDIRECTED_REQUEST | Host header not allowlisted | use `host.docker.internal`, bind a known IP, or `NEXUS_ALLOWED_HOSTS` |
| connection refused from container | Nexus bound loopback | `NEXUS_BIND=0.0.0.0` + firewall, or host network |
| tools list empty in ARTEX | transport/URL wrong | choose Streamable HTTP, URL ends `/mcp`, verify `/api/health` |
| page ready, zero calls | ARTEX worker never called | add the worker instruction; check Recent calls |
| ARTEX reports a finding Nexus refuted | two sources of truth | call `nexus_reconstruct`; show conflict; do not auto-merge |
| scan not found | wrong id / deleted scan | list scans, use the exact `scan_...` id |
| finding not found | wrong id / deleted finding | reconstruct an existing id |

---

## 13. What to build next

1. Finish QA Phase 1 (D1/D2 evaluator truth, D3 WAF 200, D9–D12 telemetry).
2. Fix discovery (D5–D8) before exposing `start_scan`.
3. Add an ARTEX-side skill/playbook that calls `nexus_scan_coverage` first.
4. Add task creation + asset push behind ARTEX approvals.
5. Add a finding-import contract only after the evidence models are reconciled.

Until then, the bridge is complete for its scope: **ARTEX can ask Nexus what it
knows; it cannot make Nexus act.**

---

## 14. File map

| File | Role |
|---|---|
| `lib/mcp-bridge.js` | JSON-RPC, auth, sessions, body cap, tool registry |
| `server.js` | `/mcp`, `/api/artex/status`, `/api/artex/test`, tool handlers |
| `public/index.html` | ARTEX sidebar page |
| `public/app.js` | status, tools, previews, recent calls |
| `public/artex.html` | operator-facing documentation page |
| `tests/mcp-bridge-test.js` | protocol + route + UI registration |
| `tests/artex-ui-test.js` | desktop/narrow layout, button sizing, overflow |
| `docs/PLAN-2026-11-23-artex-bridge.md` | architecture plan and phases |

---

## 15. LLM and agent visibility checklist

Registering the MCP server is only half of the wiring. ARTEX also needs an LLM
profile and an agent-visible MCP row; otherwise a worker will report
"tool not available" even though `GET /api/mcp` shows the server as healthy.

1. **Save and activate an LLM profile.** Use an OpenAI-compatible endpoint or
   Ollama. The profile needs `format`, `base_url`, `model`, and (for hosted
   endpoints) `api_key`.
2. **Register the Nexus MCP server.** `POST /api/mcp` with
   `transport: "http"`, `url: "http://127.0.0.1:3000/mcp"`, and the Bearer
   token in `env.Authorization` (or run `npm run artex:wire` to automate steps 2–3 and install `config/artex/skills/nexus-bounty/SKILL.md`).
3. **Grant agent visibility.** The server is not automatically visible to the
   agents that run a task. Get its id from `GET /api/mcp`, then for each agent
   that must use it:

   ```http
   PUT /api/agents/worker/visibility
   {"mcp": [3], "skill": []}
   ```

   Repeat for `planner`, `mainagent`, and `goals` when the planner must see the
   same tools. `GET /api/agents/{key}/visibility` returns `{"mcp":null}` until
   this is done.
4. **Start the task.** A task created while the engine is already running may
   wait for a restart before its seed intent is claimed in this build; restart
   ARTEX after creating the task, or use the normal plan-then-execute flow.

### Free-tier caveat

The local `9router` exposes `*-free` models, but they share a small free-usage
budget. A successful `POST /api/llm/test` only proves that one request works;
a task needs several LLM calls (planner, worker, goal decomposition). When the
budget is exhausted the router returns HTTP 429
`FreeUsageLimitError`, and ARTEX trips the profile circuit breaker. Use a
model with capacity for real task execution, or wait for the free quota to
reset. The MCP transport itself is independent of this limit.

---

## 16. Tutorial — first task

1. Start Nexus with `ARTEX_BRIDGE_TOKEN` and ARTEX on `127.0.0.1:8787`; confirm
   `/api/health` and `/api/ready`.
2. Add an LLM profile in ARTEX with an OpenAI-compatible base URL, a model that
   passes `POST /api/llm/test`, and the API key. Free models share a small
   quota; `FreeUsageLimitError` means switch models or wait for the reset.
3. Register `http://127.0.0.1:3000/mcp` as a remote MCP server with
   `Authorization: Bearer <ARTEX_BRIDGE_TOKEN>` and Streamable HTTP (or run `npm run artex:wire`).
4. Grant visibility: read the MCP id from `GET /api/mcp`, then
   `PUT /api/agents/worker/visibility` with `{"mcp":[3],"skill":[]}`. Repeat
   for `planner`, `mainagent`, and `goals`.
5. Create a task with a tight goal, for example:
   `[targetless] Call nexus_scan_list with {"limit":5}; report the newest scan id and status only.`
6. Open task chat and ask: "Use nexus_scan_list and show me the newest scan."
7. Prove it in Nexus → ARTEX → Recent calls: the call must show `ok:true` and a
   latency. A tool list is not an integration test.
