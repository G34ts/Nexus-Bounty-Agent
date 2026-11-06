# NEXUS-BOUNTY — scope-guarded bug bounty orchestration backend

Local control plane that drives `subfinder` → `dnsx` → `httpx` → `katana` →
`nuclei` against an **authorised** apex domain, streams a quiet counter view plus
raw tool output to the browser, persists findings in SQLite, and refuses to run
anything outside the declared scope.

```
NexusBountyAgent/
├─ server.js              express + ws + child_process orchestrator
├─ package.json
├─ database/
│  ├─ db.js               schema + prepared statements (better-sqlite3, node:sqlite fallback)
│  └─ nexus.db            created on first boot (WAL)
├─ lib/
│  ├─ hunt.js             payload forge (17 families) + rule packs (11 intents)
│  ├─ waf.js              F5/Imperva coverage model: 16 evidence-backed gaps
│  └─ endpoints.js        scanner endpoint -> hostname (network templates)
├─ tools/
│  └─ build-waf-profile.py   exports -> config/waf-profile.json
├─ public/
│  ├─ index.html          operator console (semantic HTML, no inline script/style)
│  ├─ app.css             design tokens + layout + motion
│  ├─ app.js              console logic (vanilla, CSP 'self')
│  ├─ docs.html           pipeline documentation (what each tool touches)
│  └─ docs.css            documentation layout
├─ config/
│  ├─ scope.json          out-of-scope list + blocked CIDRs  ← edit before each engagement
│  └─ tools.json          absolute paths to the five binaries (optional)
├─ logs/                  per-stage stdout/stderr captures (${scanId}.${stage}.log)
├─ security-reports/      threat model, attack surface, secrets, checklist
└─ tests/
   ├─ smoke-test.js       end-to-end suite (HTTP + WS + kill switch + redaction)
   ├─ dnsx-parse-test.js  regression fixtures for the dnsx output parser
   ├─ diagnosis-test.js   operator-facing error explanations
   ├─ nuclei-endpoints-test.js  endpoint selection + -stats-json parsing
   ├─ target-parse-test.js      host / host:port / URL grammar
   ├─ hunt-test.js        payload forge + rule pack bounds (15 assertions)
   └─ mocks/              dev-only fake CLIs for every pipeline stage
```

## Quick start

```bash
npm install
npm start            # http://localhost:3000  ·  docs at /docs.html
npm run smoke        # 71 assertions against a throwaway DB
npm run parse        # 6 fixture cases for the dnsx parser
npm test             # endpoints + parser + diagnosis + target grammar + hunt + smoke
```

### Recon binaries

The pipeline needs ProjectDiscovery's `subfinder`, `dnsx`, `httpx`, `katana` and
`nuclei`. Either put them on `PATH`, or pin them in `config/tools.json`:

```json
{
  "subfinder": "C:/Users/you/AppData/Local/NexusBounty/bin/subfinder.exe",
  "dnsx":      "C:/Users/you/AppData/Local/NexusBounty/bin/dnsx.exe",
  "httpx":     "C:/Users/you/AppData/Local/NexusBounty/bin/httpx.exe",
  "katana":    "C:/Users/you/AppData/Local/NexusBounty/bin/katana.exe",
  "nuclei":    "C:/Users/you/AppData/Local/NexusBounty/bin/nuclei.exe"
}
```

`NEXUS_BIN_*` env vars override the file. Every binary is probed with
`-version` before use, so a same-named impostor (the Python `httpx`) is refused
rather than silently mis-invoked. Nuclei needs templates:
`nuclei -update-templates` (or a shallow clone of `nuclei-templates`).

Optional environment:

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3000` | HTTP/WS port |
| `NEXUS_BIND` | `127.0.0.1` | keep on loopback; never expose this to a network |
| `NEXUS_API_TOKEN` | unset | if set, mutating routes require `X-Nexus-Token` |
| `NEXUS_OUT_OF_SCOPE` | from `config/scope.json` | comma-separated override |
| `NEXUS_MAX_SCANS` | `2` | concurrent pipelines |
| `NEXUS_SCAN_TIMEOUT_MS` | `900000` | per-stage watchdog |
| `NEXUS_MAX_LINES` | `20000` | per-stage output cap |
| `NEXUS_LOG_DIR` | `./logs` | where per-stage artifacts land (tests point this at a temp dir) |
| `NEXUS_BIN_SUBFINDER` / `_DNSX` / `_HTTPX` / `_KATANA` / `_NUCLEI` | `config/tools.json`, then PATH | explicit binary paths |
| `NEXUS_NUCLEI_EXCLUDE_TAGS` | `intrusive,dos` | comma-separated nuclei tags to skip; empty string disables |
| `NEXUS_NUCLEI_INTERACTSH` | unset | `1` re-enables OAST callbacks (leaks target names to a third party) |
| `NEXUS_NUCLEI_CONCURRENCY` | `50` | nuclei `-c`; the upstream default of 25 tops out near 76 req/s on a 300 ms target |
| `NEXUS_TICK_MS` | `8000` | how often a running stage reports elapsed time + result count |
| `NEXUS_SKIP_TOOL_IDENTITY` | unset | `1` disables the `-version` probe (not recommended) |

## Scan options (all optional)

A target is required; it can be a bare host, `host:port` or an `http(s)` URL.
`POST /api/scan/start` also accepts an `options` object; the console exposes the
same fields behind "Advanced options".

```text
client.example                     scope: client.example   httpx 80/443
client.example:8443                scope: client.example   port stored, httpx -ports 8443
https://client.example:8443/admin  scope: client.example   exact seed URL, path crawled
```

The scope unit is always the hostname — that is what subfinder enumerates and
what the allow-list vets. The port is stored on the target (`default_ports`) and
merged into every scan of it; the path becomes a seed URL. Other schemes,
credentials in a URL, wildcards, spaces, `..` and ports outside 1-65535 are
rejected with a reason.

| Field | Default | Effect |
|---|---|---|
| `seedUrls[]` | none | extra in-scope URLs probed alongside subfinder |
| `ports` | 80/443 | `httpx -ports` |
| `headers[]` | none | auth headers/cookies for the tools; memory only, always masked |
| `severity` | `critical,high` | `nuclei -severity` |
| `includeTags` / `excludeTags` | none / `intrusive,dos` | `nuclei -tags` / `-etags` |
| `rateLimit` | `150` | requests/second for katana + nuclei |
| `katanaDepth` | `2` | crawl depth, 1-3 |
| `maxEndpoints` | `40` | URLs handed to nuclei |
| `skipStages[]` | none | `subfinder`, `dnsx`, `katana`, `nuclei` (httpx is required) |
| `timeoutMinutes` | `20` | wall-clock budget; partial results are kept when it expires |

Presets in the UI (`quick` / `standard` / `deep`) only pre-fill those fields.

Every stage reports `[nexus] <stage> working · Ns elapsed · N result(s) so far`
while it runs. Nuclei is the exception that matters: it runs with `-stats-json`,
so Activity shows one self-updating line — `nuclei · 61% · 676 request(s) ·
158/s · 3 matched · 0 error(s)` — and the progress bar under the header becomes a
real percentage instead of an indeterminate sweep. When it exits, a persisted
summary records how far it got:

```
[nexus] nuclei finished · 69,333 request(s) · 0 matched · 9,285 error(s) · 80% of its request estimate
```

A stage that ends with nothing, or fails, emits a `diagnosis` frame (missing
templates, unreachable target, TLS error, budget exhaustion, OS/AV block, a
WAF rejecting the scanner, or a plain "zero matches is not necessarily an
error"). Diagnoses are also written to the scan history, so they survive a
reload or a server restart.

`timeoutMinutes` is a wall-clock budget for the **whole** scan: every stage
shares it, so a slow crawl cannot leave nuclei thinking it has a fresh 20
minutes. When it expires the running stage is stopped and its partial artifact
is still parsed.

Before nuclei starts, the orchestrator counts the templates that match the
current severity/tag filter (`nuclei -tl`, cached per process, run in parallel
with recon) and trims the endpoint list so the *request* estimate fits the
budget. Nuclei's own `total` is requests, not templates: this profile averages
~2.4 requests per template per host, and the planner uses 2.5 plus 60% of the
configured rate. The plan is printed either way:

```
[nexus] nuclei plan · 3,392 template(s) × 11 endpoint(s) ≈ 93,280 request(s) ≈ 17m at ~90/s · 18m budget remaining
```

Without the trim, 3,392 templates × 40 endpoints is ~339k requests — over an
hour at the ~90 req/s a WAF-fronted target actually delivers, which is why the
scan used to die at the 20-minute wall. If the count itself fails, the scan says
so and runs the full list rather than failing silently.

The nuclei target list is balanced, not first-come: each host contributes its
root plus up to two crawled paths, leftover budget is filled round-robin with
deeper paths, duplicates collapse, and WAF challenge URLs (`_Incapsula_Resource`,
`/cdn-cgi/`) are dropped. With many live hosts and a small `maxEndpoints`,
breadth wins; raise the cap to go deeper.

## Safety model

1. **Grammar gate** — targets must match `^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$` plus
   RFC1035 label rules. Schemes, ports, paths, wildcards, spaces, and every shell
   metacharacter are rejected before the string reaches any other layer.
2. **Policy gate** — `config/scope.json` (`*.gov`, programme exclusions, custom
   denylist). `*` as a whole entry fails closed.
3. **Resolution gate** — the apex is resolved at submission *and* at scan start.
   Any answer inside RFC1918 / loopback / link-local / CGNAT / multicast /
   IPv6-local, or inside the target's own `blacklist_cidrs`, aborts the scan.
4. **No shell, ever** — `spawn(cmd, argv, { shell: false })`. Discovered hosts
   are re-validated against a hostname grammar *and* the apex before being
   written into the next stage's input file.
5. **Binary identity probe** — every `NEXUS_BIN_*` / PATH hit must answer
   `-version` with a ProjectDiscovery banner. This stops the agent from running
   scans through an unrelated `httpx` (the popular Python HTTP client) that
   shares the name but none of the flags.
6. **Redaction before persistence** — 14 regex families (Authorization, Cookie,
   Bearer/Basic, JWT, AWS, GitHub/Slack tokens, `token=`/`sig=`/presigned-URL
   params, URL userinfo, PEM private keys, PANs) run over every stdout/stderr
   line, every log file write, every WebSocket frame, every `raw_proof` insert,
   and every `audit_log` row. Raw tool artifacts (`-o` files) are scrubbed in
   place once parsed.
7. **Kill switch** — `POST /api/scan/kill` terminates the whole process tree
   (`process.kill(-pid)` on POSIX detached groups, `taskkill /T /F` on Windows).
8. **Control-plane pinning** — every request must carry a `Host` of
   `localhost:<port>` / `127.0.0.1:<port>` (HTTP 421 otherwise, which kills DNS
   rebinding), CORS accepts only that exact origin, and WebSocket upgrades must
   present the same origin (HTTP 403 otherwise) and subscribe explicitly.
9. **Strict CSP** — `script-src 'self'; style-src 'self'`; the console ships
   `app.js` / `app.css`, no inline script, no inline styles, no `innerHTML`.
10. **Fail closed on exposure** — the process refuses to start on a non-loopback
    `NEXUS_BIND` unless `NEXUS_API_TOKEN` is set.
11. **Gentle default templates** — nuclei runs with `-etags intrusive,dos` and
    `-ni`, so a default scan neither fires damaging templates nor hands the target
    list to a third-party OAST service. Katana is capped at depth 2, 100 req/s and
    3 minutes; endpoints sent to nuclei are capped at 500.

## HTTP surface

| Method | Route | Notes |
|---|---|---|
| GET | `/api/health` | tools, DB driver, guardrail config |
| GET/POST | `/api/targets` | create + list; 400 `INVALID_TARGET` / `OUT_OF_SCOPE` / `BLOCKED_ADDRESS` |
| POST | `/api/scan/start` | `{ targetId }` or `{ target }`, 202 + scanId |
| GET | `/api/scans`, `/api/scans/:id` | status + persisted terminal history |
| POST | `/api/scan/kill` | `{ scanId }` or `{ all: true }` |
| GET/POST | `/api/findings`, `PATCH /api/findings/:id` | ingest is redacted; verified is manual |
| GET | `/api/findings/:id` | finding + parsed proof + remediation (summary, steps, references) |
| GET | `/api/audit` | who did what, when |
| GET | `/api/hunt` | payload/rule counts, families, packs |
| GET | `/api/payloads` | `?family=&context=&q=&tag=&limit=` — payload reference |
| POST | `/api/payloads/synthesize` | `{ family, payload?, context?, encodings?, limit? }` → encoded variants |
| GET | `/api/rules`, `/api/rules/:id` | rule packs + the manual checklist for each |
| POST | `/api/rules/:id/apply` | pack → `POST /api/scan/start` options (never starts a scan) |
| GET/PATCH | `/api/profile` | operator banner (`config/operator.json`) + guardrail snapshot |
| POST | `/api/rules/merge` | `{ ids: [] }` → one conservative merged option set |
| GET | `/api/waf`, `/api/waf/gaps/:id` | inventory + gap model built from the WAF exports |
| GET | `/api/waf/payloads` | `?gap=&waf=&severity=` — validation payloads per gap |

The hunt routes are data only: they return strings and option objects. Nothing
under `/api/payloads` or `/api/rules` issues traffic — the scope firewall still
owns every scan the orchestrator runs.

WS `ws://localhost:3000/ws/terminal`: frames are
`{ type: 'log' | 'stage' | 'warn' | 'asset' | 'progress' | 'stage-progress' | 'stage-state' | 'stage-count' | 'finding' | 'scan-end', scanId, stage, data }`.
`stage-progress` frames carry nuclei's own counters
`{ percent, requests, rps, matched, errors, hosts, templates, duration, text }`
and drive the determinate progress bar. `stage-state` carries
`{ stage, state: 'running' | 'done' | 'skipped' | 'failed', count?, durationMs?, reason? }`
for every binary, and `stage-count` carries `{ count, elapsed, unit }` when a
stage artifact grows — together they drive the five-segment strip in the console
and the Agent page's stage rows.
Log frames carry `raw: true` when they are tool output (routed to the Raw tab)
and omit it for operator messages (Activity tab). `asset` frames carry
`{ kind: 'subdomain' | 'host' | 'url' | 'endpoint', value, ip?, status? }`, and
`progress` frames carry the running counters `{ subdomains, hosts, urls,
endpoints, findings }`.
The socket starts with **no** subscriptions — send
`{ "type": "subscribe", "scanId": "*" }` (firehose) or a specific `scanId`.
Browser upgrades must originate from the console's exact origin; with
`NEXUS_API_TOKEN` set, append `?token=...`.

### Console views

The sidebar has five workspace pages plus the documentation: **Console** (intake,
terminal, findings), **Scans** (the full run log with status filters and one-click
history replay), **Payloads** (the payload forge), **Agent** (toolchain +
per-stage telemetry) and **Report** (severity mix; the report builder is the next
milestone). The operator card at the bottom of the rail opens **Profile**, which
holds the engagement banner, the guardrail snapshot, binary readiness, storage
paths and the audit tail. The rail collapses to icons (the choice is remembered),
and the whole console is one flat row: scope/targets, terminal and findings share
the same height with internal scrolling.

### Attack families (live coverage)

Two panels answer "what is this scan actually doing", and both are fed by data,
never by a guess:

* **Console strip** — one chip per payload family under the toolchain chips. Each
  chip carries the library size, turns ember when the family is *armed* (the
  nuclei template tags the run was started with map onto it) and green with a hit
  count when a finding lands in that family. `lib/families.js` holds the
  tag -> family map, so the strip and the agent page cannot disagree.
* **Process bar** — the line under the strip. It shows the stage, the exact argv
  the runner spawned and the live nuclei counter (percent, requests, matched,
  errors), then the last family that produced a finding.

The **Agent** page carries the same information as a full-width *Attack families*
card: one row per family with its CWE, library size, armed/hit state and a
coverage bar. Because the armed set comes from the tag filter, a default
`cve,exposure,misconfig` sweep shows every injection family as idle — which is
the honest answer, and the reason a DVWA-style target can come back with two
exposure findings and no XSS.

### Pixel office (agent page)

Two modes, switched in the card header and remembered in `localStorage`:

* **Live office** (default) — a top-down room: plank floor, **one long bench with
  five workstations**, a lounge corner (sofa, rug, coffee table, floor lamp), two
  arcade cabinets, plants, and a submission board on the wall.
* **Strip** — the flat portrait row, used on narrow windows and as the fallback
  when a sprite fails to load.

| stage state | behaviour |
|---|---|
| pending | walks to a lounge / arcade / floor spot and idles (a `z` drifts up on the sofa) |
| running | walks to its workstation, sits, types — the CRT lights up, label shows live percent |
| done | walks to the submission board, submits (a paper turns green), then idles again |
| failed | walks to the board and stays |
| skipped | idles slowly, dimmed |

Movement is steering rather than pathfinding: the bench, arcade and sofa are
rectangles an agent is pushed out of on the axis of least penetration, so it
slides along an edge instead of walking through furniture. Idle spots are claimed
exclusively, so five agents never stack on the same seat.

Sprites use Pixel Agents' sheet layout — **7 frames × 3 rows** (walk 0-2,
typing 3-4, reading 5-6; row 0 down, row 1 up, row 2 side). Frame size is read
from the sheet and each character is scaled by its **measured body box**, because
the 16×32 sheets carry transparent margins and matching frame heights still left
one agent twice the size of the rest.

Two rules keep the art from turning to mush. Characters are drawn at an **integer
scale** (the 57×82 sheet at 1×, the 16×32 sheets at 2×): a fractional factor with
`imageSmoothingEnabled = false` makes the browser drop and merge source rows, which
reads as a half-rendered sprite. And the canvas backing store is kept equal to its
CSS box with a `ResizeObserver`, so a card that boots inside a hidden view is not
later stretched by the browser.

| character | tool | sheet |
|---|---|---|
| Furina | subfinder | 61×86 cells (57×82 art + 2px pad), baked from a bead-pattern chart |
| Zhu Yuan | dnsx | 16×32 frames |
| Iuno | httpx | 16×32 frames |
| Kitasan Black | katana | 16×32 frames |
| Firefly | nuclei | 16×32 frames |

Furina's sheet is generated by `scripts/make-furina-sprite.py`, which carries the
recovered palette grid (the chart's cell colours sampled at the cell edges, where
the printed code does not sit) and derives the back view by painting over the face
inside the head box. The chart is cropped to the artwork's bounding box, so every
cell is padded by 2 transparent pixels: without the pad the walk cycle's ±1px sway
cut a whole column off the hair and the sprite read as chopped.

`tests/office-assets-test.js` asserts every sheet is an exact 7×3 grid with content
in the frames the renderer indexes, that the Furina cell border is empty on all
four sides, and that the boot/fallback guards in `app.js` are still in place.

### Burp bridge — Proxy, Repeater, Intruder

Burp's desktop build has no plain REST API; the supported automation surface is
the official **MCP Server** extension (BApp Store), which speaks JSON-RPC over
SSE. `lib/burp.js` is an MCP client, and the sidebar **Burp** page wraps the three
tools that matter:

```
config/burp.json  ->  { "url": "http://127.0.0.1:9876/sse", "features": { ... } }
# or:  BURP_MCP_URL=http://127.0.0.1:9876/sse npm start
```

**Proxy**

* `GET  /api/burp/proxy/history?count=50&offset=0&regex=login` — history, paged,
  with server-side regex filtering (`get_proxy_http_history` /
  `get_proxy_http_history_regex`). Clicking a row loads it into the raw-request
  editor and fills in host, port and TLS.
* `POST /api/burp/proxy/intercept` — `{ "intercepting": true|false }`
  (`set_proxy_intercept_state`).

**Repeater**

* `POST /api/burp/repeater` — `{ content, targetHostname, targetPort, usesHttps,
  tabName, http2 }` → `create_repeater_tab` / `create_repeater_tab_http2`. The raw
  request is passed through byte for byte.

**Intruder**

* `POST /api/burp/intruder` — same body shape → `send_to_intruder`. The panel has
  its own request editor and a **Mark position** button that wraps the selection
  (or the value after `=`) in `§…§` markers; a request with no marker is refused
  client-side before it reaches Burp.

`GET /api/burp/config` returns the shipped feature → tool contract, so the Tools
card shows the real tool names even when Burp is not answering. Capabilities are
derived from what Burp advertises — a missing tool reads `false` instead of failing
at call time.

`tests/burp-test.js` (14 checks) runs the bridge and all three wrappers against a
mock MCP server using the real tool names; `tests/burp-config-test.js` asserts
`config/burp.json` never drifts from the constants in `lib/burp.js`.

### Burp bridge — Proxy, Repeater, Intruder

Burp's desktop build has no plain REST API; the supported automation surface is
the official **MCP Server** extension (BApp Store), which speaks JSON-RPC over
SSE. `lib/burp.js` is an MCP client, and the sidebar **Burp** page wraps the three
tools that matter:

```
config/burp.json  ->  { "url": "http://127.0.0.1:9876/sse" }
# or:  BURP_MCP_URL=http://127.0.0.1:9876/sse npm start
```

**Proxy**

* `GET  /api/burp/proxy/history?count=50&offset=0&regex=login` — history, paged,
  with server-side regex filtering (`get_proxy_http_history` /
  `get_proxy_http_history_regex`). Clicking a row loads it into the raw-request
  editor and fills in host, port and TLS.
* `POST /api/burp/proxy/intercept` — `{ "intercepting": true|false }`
  (`set_proxy_intercept_state`).

**Repeater**

* `POST /api/burp/repeater` — `{ content, targetHostname, targetPort, usesHttps,
  tabName, http2 }` → `create_repeater_tab` / `create_repeater_tab_http2`. The raw
  request is passed through byte for byte; the route never rewrites it.

**Intruder**

* `POST /api/burp/intruder` — same body shape → `send_to_intruder`, so a request
  with `§payload§` markers lands in Burp ready to run.

Capabilities are reported, not assumed: `/api/burp/tools` returns a
`capabilities` block derived from the tool names Burp actually advertises, so a
missing tool reads as `false` instead of failing at call time. Tool names are the
snake_case of the extension's Kotlin classes (verified against
PortSwigger/mcp-server), which is why they are stable.

`tests/burp-test.js` runs the bridge and all three wrappers against a mock MCP
server with the real tool names and wire format — 14 checks, no Burp required.

### Recall (local RAG)

`lib/rag.js` builds an SQLite FTS5 index over the source tree plus the findings and
scan rows already in `nexus.db`, and answers two questions:

* **where is this handled?** — ranked chunks with `path:lines` and a snippet
* **what should this commit say?** — a deterministic conventional-commit draft from the
  staged diff (type, scope, file list), no model call, same input → same message

```
npm run rag:index          # build database/rag.db
npm run rag:query "scope"  # ranked hits
npm run rag:commit         # draft from git diff --cached
npm run rag:export         # .nexus/rag-index.jsonl — copy to another machine
npm run rag:import         # load that snapshot there
```

The Agent page carries a **Recall** card with the same search and the commit draft
button. The index is derived data and gitignored; the JSONL snapshot is the portable
half, which is how the recall travels between devices without a database file.

### Payload forge and rule packs

`lib/hunt.js` holds the two data sets the console renders:

* **Payloads** — 170+ detection payloads across 17 families (XSS, SQLi, SSRF,
  SSTI, LFI, open redirect, XXE, command injection, CRLF, NoSQLi, JWT, GraphQL,
  prototype pollution, cloud metadata, 403 bypass, CORS, host header). Each row
  carries the context it belongs in and how to confirm it, because the string is
  not the finding.
* **Synthesis** — deterministic encoders (url, double-url, url-all, html-entity,
  html-hex, unicode, js-hex, case swap) plus parser-differential mutators
  (comment split, null byte, whitespace, self-closing). Same input, same matrix,
  so a WAF test saved today re-reads the same tomorrow.
* **Rule packs** — 11 intents (quick, standard, deep, takeover, secrets,
  misconfig, CVE sweep, API, cloud, XSS, SSRF). Each maps onto the scan options
  the validator accepts and adds the manual checklist no scanner can do. The
  test suite asserts every pack stays inside the option bounds.
  The Agent page renders them as a checklist: every pack is checked on load and
  the merged profile is pre-applied to the scan form. Merge rules are
  conservative — severity/tags union, budget max, rate min, and a stage is only
  skipped when every selected pack skips it.

### WAF coverage (F5 + Imperva)

`tools/build-waf-profile.py` turns the exported BIG-IP ASM policy/signature CSVs
and the Imperva rule-description workbook into `config/waf-profile.json`
(policies, signature staging state, disabled protocol/evasion checks, per-rule
status). `lib/waf.js` maps that inventory onto 16 gaps, each citing the rule or
counter that proves it, with validation payloads shaped to the missing control.

```bash
python tools/build-waf-profile.py   --f5  f5-rules-<date>.csv   --sigs f5-rules-<date>-signatures.csv   --imperva Imperva_Rule_Descriptions.xlsx   --out config/waf-profile.json
```

Nothing in that module sends traffic; it is data plus a reading of it.
**Documentation → WAF coverage** renders the policy tables, the severity filter
and every gap with copy-to-clipboard payloads.

### Lab targets (private IPs)

A private address is blocked by the SSRF guard unless the operator names its
range in `config/scope.json`:

```json
{
  "privateAllowlist": ["192.168.3.0/24"]
}
```

With that entry, `192.168.3.2`, `192.168.3.2:8080` and
`http://192.168.3.2/dvwa/login.php` are valid scan targets; every other private
range still returns `PRIVATE_IP_NOT_ALLOWED`. The allowlist is empty by default,
so the guard is closed unless you open it deliberately.

### Browser session (JS challenges)

A managed challenge cannot be answered by an HTTP client: the response requires
running JavaScript and returning the cookie. `lib/browser-session.js` drives
headless Chromium through Playwright, waits for the challenge to clear, and hands
the cookie jar + User-Agent to httpx, katana and nuclei.

* Toggle **Browser session** under Advanced options before starting a scan, or
  call `POST /api/session/harvest {"url": "https://host/"}`.
* Sessions are cached for 30 minutes in `config/sessions.json`.
* `GET /api/session` reports whether Playwright + Chromium are installed;
  `DELETE /api/session/:host` drops a cached jar.
* The harvest goes through the same SSRF guard as a scan — internal addresses
  are refused.

Requirements: `npm install playwright && npx playwright install chromium`.

### Scan report and agent loop

* `GET /api/scans/:id/report` — counts, findings with template ids, stage
  timeline, diagnostics and the challenge banner. The Scans page opens it in a
  modal instead of redirecting to the console.
* `POST /api/agent/loop` — bounded decision loop (`fast` / `balanced` / `deep`)
  that broadens when nothing lands, escalates when something does, and stops when
  the target is challenge-protected. Steps persist in `agent_runs` / `agent_steps`.

| Terminal tab | Contents |
|---|---|
| **Activity** | stage transitions, per-stage counters, warnings, findings — never raw tool output |
| **Assets** | deduplicated subdomains, resolved hosts (with IP), live URLs and crawled endpoints; click to copy |
| **Raw** | the full stdout/stderr stream, including httpx JSON and nuclei JSONL |

A scan header shows live counters (`N subs · N live · N paths · N findings`), so
a noisy scanner cannot bury the summary.

## Threat model / non-goals

* Binds to `127.0.0.1` by default and **refuses to start** on a non-loopback
  address unless `NEXUS_API_TOKEN` is set. There is still no multi-user auth, no
  TLS and no RBAC — put it behind a reverse proxy with auth if you ever move it.
* DNS is checked at scan start, not pinned per request — a hostile resolver can
  still rebind mid-scan. Do not run this from a network you do not own.
* Nuclei findings land as `verified = 0` on purpose. Triage before reporting.
* Scans are active testing. Only point this at domains inside a programme's
  published scope with permission to test.