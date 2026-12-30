# NEXUS-BOUNTY — scope-guarded bug bounty orchestration backend

Local control plane (**v0.7.3**) that drives `subfinder` → `dnsx` → `httpx` → `katana` →
`nuclei` (plus optional `gau`, `jsluice`, `trufflehog`, `interactsh-client`, `ffuf`, and `arjun`)
against an **authorised** apex domain, streams a quiet counter view plus raw tool output to the
browser, persists findings and evidence in SQLite, refuses to run anything outside the declared
scope, and orchestrates live autonomous pentesting with **ARTEX 0.7.0** over a **14-tool MCP
bridge + REST/SSE console**.

```
NexusBountyAgent/
├─ server.js              express + ws + child_process orchestrator
├─ package.json
├─ database/
│  ├─ db.js               schema + prepared statements (better-sqlite3, node:sqlite fallback)
│  └─ nexus.db            created on first boot (WAL)
├─ routes/
│  ├─ artex-{chat,stream,proxy,promote}.js  ARTEX 0.7.0 SSE terminal, handoff & Proof Lab promotion
│  ├─ auth-matrix.js      Role Access Matrix (BOLA/BFLA) with OPSEC & SSRF guards
│  ├─ bounty-radar.js     Bounty Target Radar feeds & scope change tracking
│  ├─ egress-profiles.js  private egress profiles & authenticated-traffic OPSEC guard
│  ├─ oob-inbox.js        correlated Interactsh / webhook OOB callback inbox
│  └─ scope.js / burp-rag.js / cve-kb.js / profile.js / scripts-catalog.js
├─ lib/
│  ├─ scope-firewall.js / toolchain.js / endpoint-funnel.js  extracted core pipeline modules
│  ├─ mcp-bridge.js       14-tool Streamable HTTP MCP bridge for ARTEX (/mcp)
│  ├─ artex-{client,promote,watchdog}.js  REST/SSE client, Proof Lab promotion & burn/stall watchdog
│  ├─ intake/             multi-platform (20+) + LLM-assisted bug bounty program intake
│  ├─ gau-stage.js / jsluice-enricher.js / trufflehog-stage.js / interactsh-poller.js
│  ├─ surface-diff.js / schema-mine.js / auth-matrix.js / oob-inbox.js / report-presets.js / cvss.js
│  ├─ hunt.js             payload forge (19 families) + rule packs (12 intents)
│  ├─ waf.js              F5/Imperva coverage model: 16 evidence-backed gaps
│  ├─ lifecycle.js        finding fingerprint, dedupe and retest diff
│  └─ probe-stage.js      scan active-probe stage (store/broadcaster injected)
├─ tools/
│  ├─ build-waf-profile.py   exports -> config/waf-profile.json
│  ├─ sync-knowledge.js      knowledge base & template sync (`npm run kb:enrich`)
│  └─ install-optional-tools.ps1  optional gau/jsluice/trufflehog/interactsh installer
├─ public/
│  ├─ index.html          operator console (semantic HTML, no inline script/style)
│  ├─ app.css / app.js    design tokens, layout & console logic (vanilla, CSP 'self')
│  ├─ artex-{chat,graph,results}.js  ARTEX split-pane live SSE terminal, graph & results UI
│  ├─ oob-ui.js           Interactsh / Correlated OOB Callback Inbox UI
│  ├─ radar.js            Bounty Target Radar UI
│  └─ docs.html / docs.css / artex.html  pipeline & ARTEX operator documentation
├─ config/
│  ├─ scope.json          out-of-scope list + blocked CIDRs  ← edit before each engagement
│  ├─ artex/skills/       ARTEX skills (`nexus-bounty`, `evidence-and-workflow-discipline`)
│  └─ tools.json          absolute paths to the recon binaries (optional)
├─ logs/                  per-stage stdout/stderr captures (${scanId}.${stage}.log)
├─ security-reports/      threat model, attack surface, secrets, checklist
└─ tests/                 143 automated suites (smoke, proof lab, MCP, ARTEX, intake, OOB, BOLA)
```

## Quick start

```bash
npm install
npm start            # http://localhost:3000  ·  docs at /docs.html
npm run smoke        # smoke, integration, browser, findings panel, real-FP & WAF block suites
npm run parse        # 6 fixture cases for the dnsx parser
npm test             # 143 chained suites (parsers, proof gate, lab sinks, MCP, ARTEX, intake, auth-matrix, OOB, report presets, smoke)
npm run prove        # 230/232 payloads against the vulnerability lab
npm run prove:json   # …and write tests/payload-proof.json
npm run artex:wire   # one-command NEXUS <-> ARTEX 0.7.0 MCP auto-wiring & agent visibility setup
npm run kb:enrich    # sync knowledge base / CVE / ATT&CK / D3FEND enrichment data
npm run advanced -- --list   # the ten second-generation templates
```

### First run on a new machine

Three artifacts are derived and gitignored, so a fresh clone has none of them.
The CVE explorer returns **409 CATALOG_MISSING** until the last one exists, and
`cve-explorer-api-test` fails three assertions — that is the build step being
absent, not a code defect.

```bash
python tools/build-kb.py --only cves --cve-index   # NVD feeds -> 405,469-row index (~270 MB)
npm run cve:catalog                                 # index -> catalog + manifest (~19 MB, 7 s)
npm run cve:catalog:verify                          # bands must sum to the total
```

Or all four corpora at once: `npm run kb` (see `docs/knowledge-base.md`).

### Advanced bug-bounty set

The first 30 templates prove a class against a known-vulnerable app. The second
set attacks the boundaries a real deployment adds: an OAuth `redirect_uri`
allow-list, a shared cache, a model binder, a JWT key lookup, a GraphQL resolver,
an upload response type, a reset link, next.js middleware, a cart total, and the
front-end/back-end framing pair.

```bash
npm run advanced -- --list
npm run advanced -- --target https://target.example --confirm
npm run advanced -- --target https://target.example --only jwt-kid,cache-deception
```

`ctx.raw()` (hand-built request on a raw socket) powers `request-smuggling`;
`ctx.burst()` still powers the race template. Research trail, severity ladder
and false-positive guards: `docs/advanced-research.md`.

### Family scripts, inside and outside a scan

Every one of the 19 payload families has a runnable script template
(`family-xss`, `family-open-redirect`, …) built from the same declaration the
active probe uses:

```bash
npm run script -- --list | grep family-
npm run script -- family-xss --target "https://target.example/search?q=1"
npm run script -- family-graphql --target "https://target.example/graphql" \
  --param method=POST --param body='{"query":"{__typename}"}' --confirm
```

A scan can run the same set as a first-class stage between katana and nuclei
(Advanced → *Run the 19 family scripts*). The terminal announces
`[script] preflight` and `[script] armed · …` before subfinder starts, the
`script` chip is the sixth stage, and hits persist as `family:<id>`. With the
stage on, the post-nuclei active probe is skipped so the verifiers do not run
twice. Details: `docs/family-scripts.md`.

### Script Library in a scan

The reviewed templates under `lib/scripts/templates/` used to run only when
clicked. A scan can now run the safe subset automatically (Advanced → *Run the
Script Library checks*). The stage picks a discovered endpoint, fills the
template's `path`/`param` from it, and persists hits as `script:<id>` with the
scan id. `exposed-files`, `source-map-exposure`, `secret-in-js`, `api-key-leak`,
`security-headers`, `clickjacking`, `cors-misconfig`, `host-header-injection`,
GraphQL introspection/suggestions and the SQLi/SSRF/LFI/XSS/SSTI/CRLF/XXE/
deser/proto/smuggling ladders are in the default safe set. Intrusive templates
(`cmd-injection`, `sqli-time`, `default-creds`, race, cache poisoning, reset
poisoning, CSRF, upload-XSS, mass-assignment, price manipulation) require the
*Include intrusive* opt-in; templates that need two identities are skipped with
a reason. Bound it with `libraryBudget` (default 400 requests) and pin a list
with `libraryScripts`.

### Payload proof (does the library actually work?)

`tests/lab-server.js` is a loopback-only fixture with one deliberately vulnerable
route per family; `tests/payload-prover.js` fires every payload in `lib/hunt.js`
at the sink that payload declares and grades the effect, not the string:

```
npm run prove
```

```
  family              payloads  proven  state
  xss                       25       25  full      (24/25 executed in Chromium)
  sqli                      30       30  full
  ssrf                      29       29  full
  ssti                      21       21  full
  lfi                       16       16  full
  open_redirect              9        9  full
  xxe                        6        6  full
  cmdi                      26       26  full
  crlf                       5        5  full
  nosqli                     6        6  full
  jwt                        6        6  full
  graphql                    5        5  full
  proto                      5        5  full
  cloud_meta                 6        6  full
  bypass_403                10        8  partial
  cors                       5        5  full
  host_header                4        4  full
  deser                     12       12  full
  jndi                       6        6  full

  232/232 payloads proven against http://127.0.0.1:8111
  chromium: 24/25 XSS payloads executed
```

Grading rules, because a reflected string is not a finding:

* **XSS** is executed in real Chromium — a dialog or a DOM mutation. Interaction
  the payload declares (hover for a handler attribute, click for a `javascript:`
  href) is fired by the prover. The one non-executing row is a `data:` URI that
  Chromium 60+ refuses to navigate to; it is proven structurally and labelled.
* **SQLi** is a row-set/error-class differential against a benign baseline;
  time payloads are a measured delay.
* **cmdi** runs against a modelled shell that honours `;`, `|`, `&&`, `%0a`,
  `$()`, backticks, `${IFS}`, brace/glob expansion, redirects and `timeout`, so
  `;/???/??d` and `;$(printf \x69\x64)` are graded on execution, not on echo.
* **LFI/XXE** resolve inside a staged fixture root — evasion shapes (`....//`,
  double encoding, overlong UTF-8, absolute Windows paths) are decoded the way a
  sloppy app decodes them, and no payload ever reads the host disk.
* **deser** detects the stream shape (hex vs base64) instead of re-encoding it.
* **nosqli** sends form-encoded operators as forms and `$where` strings where a
  Mongo-backed login would evaluate them.

`tests/lfi-test.js` (35 assertions) pins every one of those sinks so the fixture
cannot silently rot back into returning "no hit" for a correct payload. It runs
as part of `npm test`.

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

Optional enrichment binaries (auto-detected on `PATH` or `config/tools.json`,
installable on Windows with `tools/install-optional-tools.ps1`):

| Optional binary | Role |
|---|---|
| `gau` | Passive historical URL mining (`lib/gau-stage.js`, zero target traffic) |
| `jsluice` | Offline AST JavaScript endpoint & parameter extraction (`lib/jsluice-enricher.js`) |
| `trufflehog` | Offline + live-verified secret detection across mined bundles (`lib/trufflehog-stage.js`) |
| `interactsh-client` | Live OOB DNS/HTTP callback poller feeding the Correlated OOB Inbox (`lib/interactsh-poller.js`) |
| `ffuf` / `arjun` | Policy-gated, rate-limited route & hidden parameter discovery |

Optional environment:

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3000` | HTTP/WS port |
| `NEXUS_BIND` | `127.0.0.1` | keep on loopback; never expose this to a network |
| `NEXUS_API_TOKEN` | unset | if set, mutating routes require `X-Nexus-Token` |
| `ARTEX_BRIDGE_TOKEN` | unset | if set, enables the 14-tool `POST /mcp` bridge for ARTEX; Bearer token |
| `ARTEX_URL` | unset | ARTEX 0.7.0 base URL (e.g. `http://127.0.0.1:8787`) for live REST/SSE orchestration |
| `ARTEX_TOKEN` / `ARTEX_USER` / `ARTEX_PASSWORD` | unset | ARTEX JWT or login helper credentials for task handoff, live SSE chat, retest & MCP wiring |
| `ARTEX_LLM_PROFILE_IDS` / `ARTEX_LLM_ROTATE` | unset | Multi-LLM worker rotation profile IDs and rotation policy applied on ARTEX task handoff |
| `NEXUS_ALLOWED_HOSTS` | unset | extra comma-separated `host:port` values accepted by the Host guard (reverse proxy, Docker bridge) |
| `NEXUS_OUT_OF_SCOPE` | from `config/scope.json` | comma-separated override |
| `NEXUS_MAX_SCANS` | `2` | concurrent pipelines |
| `NEXUS_SCAN_TIMEOUT_MS` | `900000` | per-stage watchdog |
| `NEXUS_MAX_LINES` | `20000` | per-stage output cap |
| `NEXUS_LOG_DIR` | `./logs` | where per-stage artifacts land (tests point this at a temp dir) |
| `NEXUS_BIN_SUBFINDER` / `_DNSX` / `_HTTPX` / `_KATANA` / `_NUCLEI` | `config/tools.json`, then PATH | explicit binary paths |
| `NEXUS_NUCLEI_EXCLUDE_TAGS` | `intrusive,dos` | comma-separated nuclei tags to skip; empty string disables |
| `NEXUS_NUCLEI_INTERACTSH` | unset | `1` re-enables OAST callbacks (leaks target names to a third party) |
| `NEXUS_NUCLEI_CONCURRENCY` | `50` | nuclei `-c`; the upstream default of 25 tops out near 76 req/s on a 300 ms target |
| `NEXUS_USER_AGENT` | Chrome 131 UA | User-Agent sent to every stage. Overridden by an operator-supplied `User-Agent:` header |
| `NEXUS_BURP_AUTOPUSH` | *(off)* | `1` pushes each finding into Burp as a Repeater tab |
| `NEXUS_BURP_AUTOPUSH_MAX` | `25` | Cap on Repeater tabs opened per scan |
| `NEXUS_BURP_AUTOPUSH_TIMEOUT_MS` | `8000` | Per-tab timeout; a slow Burp is skipped, never waited on |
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

Two ways to narrow that further, for programs that authorise a URL and nothing
else:

- **`scopeMode: "exact"`** — subfinder never runs, and every discovered host that
  is not the submitted one is dropped. With a URL target, discovered paths must
  stay under the submitted path. The run says so up front:
  `[nexus] exact scope · www.example.com/en/stocks · subdomain enumeration disabled`.
- **Imported program scope** — the Scope page takes a HackerOne scopes CSV
  (`identifier,asset_type,…`). URL rows pin host **and** path prefix, wildcard
  rows cover subdomains, `DOMAIN` rows do not, and store listings are recorded but
  never scanned. With enforcement on, any target or discovered host outside the
  list is rejected before a tool starts: `400 NOT_IN_IMPORTED_SCOPE`.

Full matching rules, the asset-type table and the API live in
[`docs/scope.md`](docs/scope.md).

| Field | Default | Effect |
|---|---|---|
| `seedUrls[]` | none | extra in-scope URLs probed alongside subfinder |
| `ports` | 80/443 | `httpx -ports` |
| `headers[]` | none | auth headers/cookies for the tools; memory only, always masked |
| `severity` | `critical,high` | `nuclei -severity` |
| `includeTags` / `excludeTags` | none / `intrusive,dos` | `nuclei -tags` / `-etags` |
| `rateLimit` | `150` | requests/second for katana + nuclei |
| `katanaDepth` | `2` | crawl depth, 1-3 |
| `katanaMaxPages` | `3000` | `katana -mdp`: pages crawled per host; stops one host from producing millions of URLs |
| `maxEndpoints` | `40` | URLs handed to nuclei; selection reserves 60% for parameterised paths, 25% for other paths, 15% for one root per host |
| `scopeMode` | `apex` | `exact` = only the submitted host: no subfinder, every other discovered host dropped, paths kept under the submitted path |
| `skipStages[]` | none | `subfinder`, `dnsx`, `katana`, `nuclei` (httpx is required) |
| `activeProbe` | `false` | run the payload injector over the discovered endpoints after nuclei |
| `scriptStage` | `false` | run the 19 family scripts between katana and nuclei |
| `scriptBudget` | `600` | request cap for the script stage, 20-20000. The budget buys breadth: each family declares its cost per parameter, the planner shrinks targets-per-family until the plan fits (ceiling 20), and the stage logs the plan plus the budget needed for full breadth. 6000 fills the ceiling for a 19-family scan; 900 buys 3-5 targets per family |
| `libraryStage` | `false` | run the safe Script Library subset after the family scripts: exposure, source maps, secrets, headers, CORS/host-header, GraphQL and the SQLi/SSRF/LFI/XSS/SSTI/CRLF/XXE/deser/proto/smuggling ladders |
| `libraryScripts[]` | safe subset | optional template ids; an explicit list still obeys the intrusive gate |
| `libraryIntrusive` | `false` | include state-changing library templates (cmd-injection, sqli-time, default-creds, race, cache-poisoning, reset-poisoning, CSRF, upload-XSS, mass-assignment, price-manipulation) |
| `libraryBudget` | `400` | request cap for the library stage, 20-5000 |
| `proxy` | `NEXUS_PROXY` or none | `http://`, `https://` or `socks5://host:port` egress for every tool |
| `timeoutMinutes` | `20` | wall-clock budget; partial results are kept when it expires |
| `oob` | `true` | start the out-of-band listener for the probe stage; the only way a blind SSRF/XXE/CMDI/JNDI is *proven* rather than guessed |
| `oobDomain` | `NEXUS_OOB_DOMAIN` | public hostname a target can resolve to this machine. Without it callbacks arrive on an address, which proves the fetch but not the DNS resolution |
| `oobPort` | `0` | listener port; 0 picks a free one |
| `xssProof` | `false` | load each reflected-XSS hit in a real browser; a payload that does not execute is **closed, not shipped** |
| `paramMine` | `false` | discover hidden parameter names before probing (finds routes that only key on `?redirect_uri=` or `?order_id=`) |
| `jsMine` | `true` | mine JS bundles and source maps for endpoints the crawler cannot see; a blocked fetch is reported, never silent |
| `takeoverFetch` | `true` | one direct GET per provider-backed host so the takeover detector can read the body instead of grading a status code |

Presets in the UI (`quick` / `standard` / `deep`) only pre-fill those fields.

### The endpoint funnel

A 2.15M-URL crawl does not mean 2.15M attack surfaces. Katana's output is
normalised, scoped, template-collapsed and scored before nuclei sees it:
`/order/1001` and `/order/1002` become one template, analytics and image-sizing
parameters (`_gl`, `w`, `ia_markup`) no longer outrank `?id=`, and roots cannot
consume more than 15% while real paths exist. The console logs the funnel:

```
[nexus] endpoint selection · 150 selected from 2159770 crawled URL(s)
  · 128 path(s) · 91 with query · 22 root(s) · 0 asset(s) · 44 host(s)
  · 31207 template(s)
```

### Egress proxy / VPN

Put the scan behind an HTTP(S) or SOCKS5 proxy with `proxy` (UI: **Egress proxy
/ VPN exit**) or `NEXUS_PROXY`. Every request source uses it:

- **CLI tools** — subfinder/httpx/katana/nuclei get `-proxy`. dnsx gets it only
  for `socks5://`: its `-proxy` accepts SOCKS5 alone, and an `http://` value made
  it exit 1 with `unknown scheme: http` (the stage now skips it for HTTP exits
  and says DNS leaves direct).
- **Node probe** — undici dispatcher for HTTP(S), `lib/socks5.js` (RFC 1928,
  optional auth) for SOCKS5.
- **Script engine** — `lib/proxy-dial.js` dials both schemes, including a CONNECT
  tunnel for HTTP proxies, so the raw-socket and last-byte-burst paths sit on the
  same exit; a refused proxy means the target sees zero requests, not a direct
  fallback (`tests/proxy-dial-test.js`).
- **Browser session** — Chromium launches with `proxy: { server }`, so the page
  that solves a challenge does not reveal the host address. Before the first target packet the server
checks the exit IP through the proxy - for both schemes - and refuses to start if the check fails, so
a dead proxy cannot silently fall back to the host address. `socks4://` is rejected: it is a different protocol, not a spelling of SOCKS5.

```bash
NEXUS_PROXY=http://127.0.0.1:8080 npm start
# or a WireGuard/OpenVPN tunnel is already up: no option needed, but set
# NEXUS_PROXY only when you actually route through a local proxy.
```

**Private Egress Profiles & OPSEC Guard:** `lib/egress-profiles.js` and
`routes/egress-profiles.js` manage named private/residential egress profiles and
verified proxy pool rotation (`lib/proxy-pool.js`) shared between Nexus and
ARTEX. An **authenticated-traffic OPSEC guard** refuses to route credentialed
sessions (cookies, Bearer tokens, or role identities) over untrusted public
proxies so session tokens cannot leak to third-party relays.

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

### Stage time shares

Giving every stage the full remaining budget meant the sum could reach minutes
× 5 under a UI that promised minutes × 1. Enumeration stages therefore get a
nominal share of the total, and nuclei — the stage that finds things — keeps
whatever is left, which *grows* when the earlier stages finish early:

| Stage | Share of `timeoutMinutes` | At the 20m default |
|---|---|---|
| `subfinder` | 10% | 2m |
| `dnsx` | 7% | 1m 24s |
| `httpx` | 13% | 2m 36s |
| `katana` | 25% | 5m |
| `nuclei` | remainder | 9m 24s and any time the others left on the table |

Every stage also gets a 20s floor, so a nearly spent budget still lets the last
stage run instead of being handed 0 and exiting instantly.

**Spending a share is not a failure.** A stage that stops on its own share is
stopping on schedule: it is reported as `done`, the pipeline continues, and the
diagnosis says so in those words:

```
[nexus] stage subfinder exceeded 36s (its share of the scan budget - the pipeline continues) - terminating
[nexus] diagnosis · subfinder used its 36 second share of the scan budget and was stopped on schedule;
        its results were kept and the scan continued to the next stage.
```

Only a stage that is handed *less* than its share — because earlier stages ate
the wall clock — is a real overrun; that still sets the scan-wide `timedOut`
flag and fails the scan, which is the honest outcome.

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

### What nuclei is actually pointed at

Selection is by score, not by crawl order. Roots and paths compete in one pool
(a real path outscores a bare `/`), static assets are dropped outright while any
real page exists, duplicates collapse, and WAF challenge URLs
(`_Incapsula_Resource`, `/cdn-cgi/`) are filtered. The pool is then filled in
three passes: a strict per-host cap for diversity, the same pool again with the
cap relaxed for hosts with a deep real surface, then leftover roots.

Every scan prints what was chosen, in the console *and* in the scan history:

```
[nexus] endpoint selection · 40 selected from 96642 crawled URL(s) · 28 path(s) · 24 with query · 12 root(s) · 0 asset(s) · 30 host(s)
```

If the selection contains no paths at all, a warning says so — `40 endpoints`
used to read the same whether those were parameterised URLs or forty homepages:

```
the crawl found no paths on 1 host(s) - nuclei will only probe homepages, so injection templates have no input to reach
```

### Seed URLs and scheme guessing

A bare domain expands into both `https://` and `http://` seeds, so a host that
only speaks plain HTTP is still reachable. Seeds are merged into the *live* list
that selection reads, not written straight to `endpoints.txt` — that file is
rewritten later, so a seed written there survived only when katana happened to be
skipped, and when it survived it bypassed selection entirely.

When httpx has already answered the scheme question, its answer wins: a seed that
contradicts the probed scheme is dropped and the drop is logged.

```
[nexus] 1 seed URL(s) dropped: the host answered on the other scheme
```

On `scanme.nmap.org` this was worth a whole scan: the guessed `https://` seed
sits on a host that only serves `http://`, and it sent 77% of nuclei's requests
into connection failures against a single dead URL.

## Proof mechanisms

Five capabilities exist to turn claims into evidence: an out-of-band listener that
proves blind SSRF/XXE/CMDI/JNDI, a subdomain-takeover detector, JS/source-map
mining, hidden-parameter discovery, and role validation that refuses a
cross-account check when both roles resolved to the same account. Plus rendered
XSS proof and scan resume.

See **[docs/proof-contract.md](docs/proof-contract.md)** for what each detector
is allowed to claim (and the lookalike fixtures that keep it honest), and
**[docs/proof-mechanisms.md](docs/proof-mechanisms.md)** for the rule each one
follows, what it proves, what it does not, and how to configure it.

The short version: **a class is reported at the strength its evidence can reach,
and no higher.** A blind SSRF with no callback is a lead, not a Critical.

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
| GET | `/api/scope` | imported program scope: entries, counts, `enforced` flag, source file |
| POST | `/api/scope/import` | `{ csv, source, enforced }` — parse and store a HackerOne scopes CSV (2 MB) |
| POST | `/api/scope/enforce` | `{ enforced }` — make the imported list a hard gate |
| DELETE | `/api/scope` | clear the list (enforcement off) |
| POST | `/api/scan/start` | `{ targetId }` or `{ target }`, 202 + scanId |
| GET | `/api/scans`, `/api/scans/:id` | status + persisted terminal history |
| POST | `/api/scan/kill` | `{ scanId }` or `{ all: true }` |
| GET/POST | `/api/findings`, `PATCH /api/findings/:id` | ingest is redacted; verified is manual |
| GET | `/api/findings/:id` | finding + parsed proof + remediation (summary, steps, references) |
| GET | `/api/audit` | who did what, when |
| GET | `/api/hunt` | payload/rule counts, families, packs |
| GET | `/api/families/preflight` | per-family readiness before a scan (`?tags=` or `?library=1`) |
| GET | `/api/inject/families` | families the active probe can test |
| POST | `/api/inject/run` | `{ scanId \| urls \| targets, families, maxRequests, persist }` → findings |
| GET | `/api/scripts` | script templates, categories, active runs |
| GET | `/api/scripts/:id` | one template's metadata |
| POST | `/api/scripts/run` | `{ id, target, params, confirm, wait }` → run |
| GET | `/api/scripts/runs` | recent script runs |
| GET | `/api/payloads` | `?family=&context=&q=&tag=&limit=` — payload reference |
| POST | `/api/payloads/synthesize` | `{ family, payload?, context?, encodings?, limit? }` → encoded variants |
| GET | `/api/rules`, `/api/rules/:id` | rule packs + the manual checklist for each |
| POST | `/api/rules/:id/apply` | pack → `POST /api/scan/start` options (never starts a scan) |
| GET/PATCH | `/api/profile` | operator banner (`config/operator.json`) + guardrail snapshot |
| POST | `/api/rules/merge` | `{ ids: [] }` → one conservative merged option set |
| GET | `/api/waf`, `/api/waf/gaps/:id` | inventory + gap model built from the WAF exports |
| GET | `/api/waf/payloads` | `?gap=&waf=&severity=` — validation payloads per gap |
| GET | `/api/cve` | feed metadata, freshness, KEV-vs-template coverage gap |
| GET | `/api/cve/exploited` | `?q=&vendor=&since=&ransomware=1&limit=` — CISA KEV |
| GET | `/api/cve/recent` | `?q=&severity=&since=&limit=` — NVD in the build window |
| GET | `/api/cve/:id` | one CVE: exploited verdict, KEV action, `hasTemplate` |
| GET | `/api/cve/library` | catalog totals, per-year counts, bands, `stale` verdict |
| GET | `/api/cve/library/representatives` | `?years=2015-2019&family=xss` — one probe per family |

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
* **Pre-scan check** — pressing *Start scan* first calls
  `GET /api/families/preflight`: every chip pulses ember while the server
  verifies the family's payload set and encoder, then settles **blue** when it is
  loaded and ready, or dims **red** with the reason it was held back (most often
  "no selected template tag maps to this family"). The terminal keeps one line
  per family, so a family that is not going to run is named before the first
  request. The check is fail-open: if it cannot answer, the scan still starts.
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

Sprites are **7 columns x 3 rows of 44x60 cells** (40x56 art plus a 2px transparent
pad), the layout the renderer indexes: cols 0-2 walk, 3-4 typing, 5-6 idle; row 0
facing the viewer, row 1 facing away, row 2 in profile.

Two rules keep the art from turning to mush. Characters draw at an **integer
scale** (these sheets at 1x, so 56px tall): a fractional factor with
`imageSmoothingEnabled = false` makes the browser drop and merge source rows,
which reads as a half-rendered sprite. And the canvas backing store is kept equal
to its CSS box with a `ResizeObserver`, so a card that boots inside a hidden view
is never stretched by the browser afterwards.

| character | tool | sheet |
|---|---|---|
| Oguri Cap | subfinder | 308x180, 44x60 cells |
| Air Groove | dnsx | 308x180, 44x60 cells |
| Maruzensky | httpx | 308x180, 44x60 cells |
| Daiwa Scarlet | katana | 308x180, 44x60 cells |
| Agnes Tachyon | nuclei | 308x180, 44x60 cells |

All five are generated by `scripts/make-uma-sprites.py`, which draws one shared
chibi skeleton (oversized head, horse ears, uniform, 2px arms, planted feet) and
swaps palette, hair silhouette and accessories per character. The walk cycle is
three frames: legs swing horizontally so the stride never stretches a leg, the
body bobs one pixel on the passing frame, and the arms swing opposite the legs.
`tests/office-assets-test.js` asserts the grid, that no frame has ink on a cell
border, and that the walk columns actually differ.

### ARTEX 0.7.0 integration — 14-tool MCP bridge & live orchestration console

ARTEX is a separate LLM-driven autonomous pentesting engine. Nexus integrates
with **ARTEX 0.7.0** over both a **14-tool Streamable HTTP MCP bridge**
(`POST /mcp`, Bearer `ARTEX_BRIDGE_TOKEN`) and a **live REST/SSE control plane**
(`routes/artex-{chat,stream,proxy,promote}.js`, `public/artex-{chat,graph,results}.js`):

- **14 MCP tools** (13 read-only + 1 human-reviewed proposal tool):
  `nexus_scan_list`, `nexus_findings`, `nexus_scan_coverage`,
  `nexus_scan_candidates`, `nexus_reconstruct`, `nexus_scan_surface`,
  `nexus_target_profile`, `nexus_finding_repro`, `nexus_payload_pack`,
  `nexus_kev_lookup`, `nexus_script_catalog`, `nexus_script_propose`,
  `nexus_oob_status`, and `nexus_playbooks`.
- **One-command auto-wiring:** `npm run artex:wire` (`scripts/wire-artex.js`)
  registers the Nexus MCP server in ARTEX, refreshes its 14-tool cache, grants
  visibility to `worker`, `planner`, `mainagent`, and `goals`, and installs the
  `nexus-bounty` and `evidence-and-workflow-discipline` skills.
- **Live Split-Pane Terminal & Exploration Graph:** Streams live ARTEX SSE
  events, horizontal exploration graph, token telemetry, **Drop Hint** live
  steering, **Cairn conclude-flush**, **Operator Requests (`ask_operator`)**
  banner with session-aware worker chat routing, v0.7.0 approval translation
  with yellow alert banner & live timeout countdown, and linked continuation
  for timed-out/terminal tasks.
- **Guardrails, Watchdogs & Cost/Quality Controls:**
  - **Sprint & Sniper 60m timeout presets**, **Subsystem Pin**, strict
    `target_gate`, and opt-in **Roles credential handoff** to ARTEX workers.
  - **Multi-LLM worker rotation** (`PUT /api/artex/tasks/:id/llm`) and a
    **3-pass self-confirmation & skeptical falsification gate** for low-cost
    DeepSeek routing.
  - **Burn-rate, stall, anti-snowball, proxy-502 & auth-wall watchdogs**
    (`lib/artex-watchdog.js`) with task pause/resume, **T-3m auto-flush**, and
    **401 auth watchdog**.
- **Bidirectional Workflows & Proof Promotion:**
  - **HAR / OpenAPI / GraphQL importer** to seed ARTEX tasks with captured
    browser/API traffic.
  - **One-click ARTEX → Nexus Proof Lab promotion** (`lib/artex-promote.js`)
    so confirmed ARTEX findings enter Nexus's evidence ledger and report flow.
  - **Direct retests & submission drafts** (resolving standalone `findingId`
    cleanly for retests, traffic playback, and platform exports), portable
    `evidence-and-workflow-discipline` skill, decluttered sidebar navigation,
    and a shared **Target Recon Scratchpad** readable by ARTEX via MCP.

Full setup, every case and troubleshooting: **[docs/ARTEX.md](docs/ARTEX.md)**
or `/artex.html`.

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

**Proxy settings dialog**

**Proxy settings…** in the Proxy card opens a reproduction of Burp's own
`Settings → Proxy → Options` window: the same left section tree (Options,
History, Intercept, WebSockets), the same two-column options table, and the
same description pane pinned to the right. It is shaped that way on purpose —
an operator who knows Burp should not have to learn a second layout to change
a port.

The dialog is honest about what it can reach. Burp's MCP Server extension can
read proxy and WebSocket history and can set intercept state; it cannot read
or write the listener table, listen on a port, or flip every switch in that
window. So every row declares where it lives:

| chip | meaning |
|---|---|
| *(none)* | applied through the bridge — OK really does it |
| `bridge` | read from the bridge connection, not settable |
| `manual` | no API exists; change it in Burp itself |

OK applies what the bridge can apply, then says the rest out loud rather than
closing with a silent no-op:

```
Settings · applied: history limit
Settings · needs Burp: Port
```

The panel also refuses to fake a reading. The bridge endpoint is the MCP SSE
port (`9876`), which is **not** Burp's proxy listener, so `Port` keeps Burp's
documented default of `8080` instead of displaying `9876` under "Proxy
listeners".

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

* **Payloads** — 232 detection payloads across 19 families (XSS, SQLi, SSRF,
  SSTI, LFI, open redirect, XXE, command injection, CRLF, NoSQLi, JWT, GraphQL,
  prototype pollution, cloud metadata, 403 bypass, CORS, host header,
  deserialization, JNDI). Each row carries the context it belongs in and how to
  confirm it, because the string is not the finding.
Two families were added in the 2026-11 refresh because they are where critical
RCEs actually come from now, and neither was representable before:

* **deserialization** — Java (`AC ED 00 05`, Fastjson `@type`, Jackson default
  typing), PHP `O:`, Python pickle, node-serialize, .NET BinaryFormatter, Ruby
  Marshal, and the SnakeYAML class-load. A stack trace naming the deserializer
  is the signal; the chain is the remaining work.
* **JNDI / Log4Shell** — the plain `${jndi:ldap://…}` is signatured everywhere,
  so the library ships the obfuscated forms (`lower()`, `::-`, env-var defaults)
  that still reach origins. A callback is the finding, not the string.

The rest of the refresh targets the same blind spot across existing families:
SQLi that evades keyword matchers (derived tables, versioned comments, newlines
inside the statement), command injection with no separator character
(`${IFS}`, `{id,}`, glob expansion, hex-escaped names), and SSRF parser
differentials (null-byte host truncation, circled digits, IPv4-mapped IPv6 in
full form). Every addition is a shape a 2026 WAF does not reliably block.

* **Synthesis** — deterministic encoders (url, double-url, url-all, html-entity,
  html-hex, unicode, js-hex, case swap) plus parser-differential mutators
  (comment split, null byte, whitespace, self-closing). Same input, same matrix,
  so a WAF test saved today re-reads the same tomorrow.
* **Rule packs** — 12 intents (quick, standard, deep, takeover, secrets, JVM/deser,
  misconfig, CVE sweep, API, cloud, XSS, SSRF). Each maps onto the scan options
  the validator accepts and adds the manual checklist no scanner can do. The
  test suite asserts every pack stays inside the option bounds.
  The Agent page renders them as a checklist: every pack is checked on load and
  the merged profile is pre-applied to the scan form. Merge rules are
  conservative — severity/tags union, budget max, rate min, and a stage is only
  skipped when every selected pack skips it.

### Active probe (payload injector)

Nuclei answers "does a known template match". It does not put a payload into
`?q=` and read the response. `lib/inject.js` does: it takes the endpoints a scan
already discovered, injects one family at a time, and grades the response with a
detector specific to that family.

What it detects, by evidence type:

* **Reflection** — XSS (raw payload in an HTML response), SSTI (`{{1337*7}}` →
  `9359`), LFI (`root:x:0:0`, `[extensions]`), command injection (`uid=`, host
  output).
* **Error / differential** — SQLi (DB error strings, true/false body delta),
  NoSQLi (operator payload flips a 401 to a 200).
* **Protocol** — open redirect (cross-origin `Location`), CRLF (injected
  response header), CORS (origin reflected with credentials), host header
  (reflected in the page), 403 bypass (proxy header or path normalisation).
* **Body** — GraphQL introspection, prototype pollution, deserialization
  (recognised stream), XXE (external entity resolved).
* **Token / network** — JWT `alg:none`, SSRF (loopback/metadata reached), cloud
  metadata (IMDS), JNDI (resolver reached; blind OOB needs a collaborator).

CLI:

```bash
npm run inject -- --scan scan_abc123 --families all --max 800
npm run inject -- --url "https://target.example/search?q=test" --families xss,sqli
npm run inject -- --url "https://target.example/api/login" --method POST \
  --content-type application/json --body '{"user":"a","pass":"b"}' --families nosqli
```

API: `POST /api/inject/run` with `{ scanId }` or `{ urls: [] }` / `{ targets: [] }`,
plus `families`, `maxRequests`, `rateLimit`, `perFamily`, `persist`. A scan run
reuses the session cookie the scan harvested and persists findings with
`template_id: active-probe-<family>`. The console exposes the same call under
**Payloads → Active probe**.

Limits, stated so a zero is not misread: no headless browser (DOM XSS is not
executed), no blind OOB without an external collaborator, no JS-challenge
solving, and a hard request budget. A 200-status WAF block page is detected and
reported as blocked, never as a finding. Scan-discovered endpoints are GET URLs
from katana, so body families (NoSQLi, GraphQL, proto, deser, XXE) need explicit
`targets` with a method and body. It is a triage engine, not a Burp replacement.

Enable **Advanced options → Active probe** (or send `activeProbe: true` with the
scan) to run it automatically after nuclei. It reuses the scan's endpoint
artifact and session headers, logs a `probe` stage, and persists findings like
any other hit.

To arm all 19 families in a nuclei scan, use this include-tag string:

```
xss,sqli,ssrf,ssti,lfi,open-redirect,xxe,rce,crlf,nosqli,jwt,graphql,prototype-pollution,cloud,bypass,cors,host-header,deserialization,jndi
```

`tests/inject-test.js` proves every family against the lab (23 assertions),
including a benign endpoint and a 200-status WAF block page as negative controls.

### Script library (run the playbook)

The active probe injects one family into a discovered parameter. The script
library goes further: 60 reviewed templates that prove a specific class with a
reproducible request, a parameter form and a history row. They cover injection
(XSS, SQLi error/boolean/time, LFI, CMDi, SSTI, CRLF, SSRF, XXE, NoSQL,
deserialization, prototype pollution), browser/protocol bugs (CORS, open
redirect, host header, cache poisoning, clickjacking), API bugs (GraphQL
introspection, JWT `alg:none`), access control (IDOR, cross-account BOLA, 403 bypass, default
credentials) and logic (race conditions).

Open **Scripts** in the sidebar, pick a template, set the target and parameters,
and run it. Output streams into the panel; findings persist into the same
lifecycle/diff/report path as a scan hit (`template_id: script:<id>`).

```bash
npm run script -- --list
npm run script -- xss-reflect --target https://target.example/search
npm run script -- sqli-error --target https://target.example/product \
  --param id=1 --param path=/product
npm run script -- race-condition --target https://target.example/redeem --confirm
```

API: `GET /api/scripts`, `GET /api/scripts/:id`, `POST /api/scripts/run`,
`GET /api/scripts/runs`. A run returns `202 { runId }`; add `"wait": true` to
block for the result. Intrusive templates require `"confirm": true`.

Scope is enforced twice: the API uses the server's `vetTarget()`; the CLI uses
`lib/scripts/guard.js` against `config/scope.json`. A private lab must be in
`privateAllowlist` (the default file allows `192.168.3.0/24`, which covers the
DVWA lab at `192.168.3.2`).

For a DVWA run: set the target to `http://192.168.3.2/`, set the template path
to the vulnerable page (e.g. `/vulnerabilities/xss_r/?name=test`), and use a
Cookie header from a **Low** security session. A WAF block page is a 302/403 and
produces no finding; that is the correct result, not a template failure.

The full architecture, template contract, API/event reference, DVWA walkthrough
and limitations are in [`docs/scripts.md`](docs/scripts.md). The family-script
layer (19 families × one declared verifier, the `proven | blocked | no-signal |
not-applicable | skipped | error` vocabulary, and the `ctx.burst()` last-byte-sync
send that makes the race family meaningful) is in
[`docs/family-scripts.md`](docs/family-scripts.md). The writeup research
that shaped the library (173 disclosed HackerOne reports, 21 classes, severity
calibration and source links) is in
[`docs/scripts-research.md`](docs/scripts-research.md).

### Writeup knowledge base (case → proof → control → ladder → chain)

`lib/writeups.js` is the layer that answers what the scanner cannot: *is this
the real case, what proves it, what do I try when the obvious payload is
filtered, and does it clear the invalid-close bar.*

- **40 cases**, 111 bypass ladders, 48 escalation chains, Low → Critical.
  Every case carries a mandatory negative control (`reject`); an escalation
  chain is test-enforced to never demote severity.
- **24 false-positive classes** with the verdict a report would actually get
  (`invalid | informative | duplicate | out-of-scope`), the triager's reasoning,
  the evidence that flips it into payable work, and the test to run before
  filing. Built on HackerOne's Core Ineligible Findings list (2025-05-19) plus
  the closures seen in practice (SPA catch-all 200s, "403→200" with no content
  difference, IDOR on public objects, unverified scanner/AI output).

```bash
npm run writeups -- stats
npm run writeups -- search "graphql"
npm run writeups -- bypass ssti-jinja "quotes"     # narrow to what you observed
npm run writeups -- brief idor-cross-account        # paste-ready report block
npm run writeups -- fp --closes invalid             # what closes as invalid
npm run writeups -- fp check cors-permissive        # pre-filing gate
```

API: `GET /api/writeups?q=&severity=`, `GET /api/writeups/:id?observed=`,
`GET /api/writeups/fp?closes=`, `GET /api/writeups/fp/:id`. Design, the
second-generation template table and the pitfalls are in
[`docs/writeups.md`](docs/writeups.md).

### Two identities (true BOLA)

A single token cannot prove broken object-level authorization: `idor-numeric`
asks for a neighbouring id with the same session and hopes the bodies differ,
which is a heuristic no triager accepts. Roles give a run named identities, so
a template can read the same object as its owner and then as an unrelated
account.

`--roles-file` takes a JSON array, a name → credential map, or bare credential
strings:

```json
[
  { "name": "victim",   "cookie": "sid=…alice…", "authorization": "Bearer alice" },
  { "name": "attacker", "cookie": "sid=…bob…",   "authorization": "Bearer bob" }
]
```

```bash
npm run script -- idor-cross-account --target https://target.example/api/reports/1 \
  --roles-file roles.json \
  --param path=/api/reports/ --param victimId=1 --param attackerId=2
```

The API accepts the same list as `roles` on `POST /api/scripts/run`.

Semantics, enforced in `lib/scripts/engine.js`:

- `ctx.http(url, { as: 'attacker' })` **replaces** `Cookie` and
  `Authorization` with that role's values; it never merges them with the base
  session.
- `{ as: 'anon' }` strips both, so "what does an anonymous visitor see?" is one
  argument away.
- `ctx.burst()` takes `as` per request and at the call level; `ctx.raw()` swaps
  only the credential entries and leaves every other byte (duplicate
  `Content-Length`, obs-fold) alone.
- Framing headers (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`)
  are rejected in a role: an identity carries credentials, not a request shape.
- An unknown role name throws with the available names. There is no silent
  fallback to the base session.
- Values never reach a log, a finding or an error — `roles.describe()` exposes
  names and header *names* only.

`idor-cross-account` reports only after two controls: the attacker must also
read their own object (so "distinctive" is measured against something real),
and a non-existent id must not return the same body (a catch-all route is a
routing artefact, not a BOLA). A `401/403/404` to the attacker is reported as
enforced ownership and produces no finding.

Keep `roles.json` out of the repository: it holds live session cookies.

### Suites (whole-target runs)

A template proves one class on one endpoint. A suite logs in once, keeps a
cookie jar, maps the surface, selects classes from observed signals, walks a
payload ladder that adapts to the edge filter, and writes one report with an
explicit status per check.

```bash
npm run dvwa   -- --target http://192.168.3.2/ --confirm       # 21 checks, DVWA-shaped
npm run evolve -- --target https://target.example/ --max 400   # 21 checks, target-agnostic
```

`dvwa` logs in, pins the security level and walks every module: upload→RCE
(executes the uploaded marker rather than trusting the banner), CSRF (changes
the password, verifies by logging in and restores it), auth bypass, exposed
files, weak session IDs, open redirect, CSP allowlist bypass, brute force,
default credentials. `evolve` knows nothing: fingerprint → crawl/parameter
discovery → one combined canary per point → class selection → proof with a
differential or echo check.

Both separate **`blocked`** (the edge ate the payload, the app never saw it)
from **`not-vulnerable`** (the app answered and the primitive did not land).
That distinction is why the live DVWA run reports `sqli: blocked` behind its
NGFW instead of a false clean, while still proving upload→RCE and CSRF.

Reports land in `security-reports/<suite>-<host>-<stamp>.{json,md}`. Details,
check tables and limits: [`docs/suites.md`](docs/suites.md).

### CVE freshness (KEV + NVD)

`config/cve-feed.json` is generated by `tools/build-cve-feed.py` from two
authoritative feeds and committed, so the console can answer CVE questions
without a network call:

| Source | Answers | Authority |
|---|---|---|
| **CISA KEV** | is anyone actually exploiting this? | the only feed with confirmed in-the-wild exploitation |
| **NVD 2.0** | what shipped in the window, with CVSS + CWE | complete severity coverage |

```bash
npm run cve:update      # fetch both feeds, rebuild, write the freshness stamp
npm run cve:offline     # rebuild from cached responses (deterministic, no network)
npm run cve             # the feed's own test suite
```

The NVD half is filtered to `--min-severity HIGH` by default because the scanner
defaults to `critical,high`: a CVE the scanner would never select is noise in a
file that gets committed. `--days` sets the window (default 7).

**The number worth reading is the coverage gap.** A CVE sweep is only as good as
the template corpus, and on the 2026-11-13 feed the corpus can see 519 of 1,779
known-exploited CVEs — 71% blind, including 20 of the 25 most recently added:

```
coverage: 1779 KEV · 519 with a template · 1260 without · 29% covered
recent sample: 25 · 20 of them have no template at all
```

So `GET /api/cve` reports `sweep` alongside the data, and the report says what a
clean sweep could not have seen instead of returning a bare empty list. That is
the difference between "no findings" and "nothing to find with these templates".

| Route | Returns |
|---|---|
| `GET /api/cve` | feed metadata, freshness verdict, coverage gap, top exploited vendors |
| `GET /api/cve/exploited` | `?q=&vendor=&since=&ransomware=1&limit=` — KEV, newest-added first |
| `GET /api/cve/recent` | `?q=&severity=&since=&limit=` — NVD rows in the window |
| `GET /api/cve/:id` | one CVE: `exploited` verdict, KEV action, NVD row, `hasTemplate` |
| `GET /api/cve/library` | the catalog: totals, per-year counts, bands, families, staleness |
| `GET /api/cve/library/select` | `?years=2020-2025&family=sqli&severity=High&kevOnly=1&limit=` — matching CVEs |
| `GET /api/cve/library/representatives` | `?years=2015-2019&maxFamilies=8` — one probe per family |
| `POST /api/cve/library/build` | rebuild the catalog from the NVD index |

`lib/cve.js` never fetches. It reads, filters and cross-references, so it is
deterministic and works offline; a feed older than 14 days is reported as
`stale` rather than silently served. Rebuilding picks up the new file without a
restart (the module re-reads on mtime change).

#### The CVE library: 145k rows, 19 probes

`node scripts/cve-scripts.js --all --write` can generate a reference module per
CVE — 145,275 files, ~600 MB — but a generated module is the family verifier
plus a CVE's metadata, so the tree is 145k copies of 19 probes. The catalog path
keeps one compact row per CVE instead:

```bash
npm run cve:catalog         # build config/.cache/cve-catalog.jsonl + manifest (7 s)
npm run cve:catalog:stats   # per-band, per-family counts
npm run cve:catalog:verify  # fails if the bands do not sum to the total
node scripts/cve-catalog.js --probes --years 2020-2025 --family sqli
```

`lib/cve-catalog.js` filters by **one year at a time** — 2002 through the
current feed year, generated from the catalog instead of a hardcoded 2020-2025
range — plus family, severity, KEV, free text and "has a probe". Range specs
(`2020-2025`, `>=2018`, `2021,2023`) remain parseable for the API and the CLI,
but the console never asks the operator to subtract years in their head.
`representatives()` collapses the selection to one probe per family — KEV
first, then CVSS. On the 405,469-row index that is 19 probes, not 145k runs;
writing modules is still available per id (`--id CVE-2021-44228 --write`), just
not for the corpus.

The Scripts page has **one CVE explorer**, not a feed and a library side by
side: year · type · CVE id · severity · KEV · has-a-probe filters feed a bounded
row table, and clicking a row expands the probe below it — family, template id,
what the verifier proves, payload count and request cost. A row with no family
is inventory (`no probe`), not coverage. `GET /api/cve/library/facets` supplies
the per-year and per-family counts, `/rows` the filtered table and
`/row/:id` the detail.

The KEV preset (`KEV + 19 family probes`) arms all nineteen `family-*`
templates against the whole catalog with `cveKevOnly` and `cveMaxFamilies: 19`.
The arithmetic is bounded: 19 probes × the stage's 60-request ceiling = 1140
requests, while `libraryBudget` is set to 2000 (1.75× headroom) and the rate is
10 req/s because the programs that publish KEV lists also exclude DoS and
rate-limit reports. The library-stage budget, not the endpoint count, is the
only number that can run out.

**A band is families, not CVEs — and the intrusive gate is the usual reason
"nothing ran".** 2026 + KEV only is 207 KEV rows: 78 have a verifier, spread
over 12 families, and 129 have no probe at all. The default `cveMaxFamilies: 6`
takes the first six families (68 of the 78), and 8 of those 12 families are
intrusive, so with `libraryIntrusive` off only bypass-403, graphql, jwt and xss
(8 KEV) execute — every other family logs
`skipped · intrusive (enable "Include intrusive templates")`. To test every KEV
this repo can: `cveMaxFamilies: 19`, `libraryIntrusive: true`,
`libraryBudget: 2000`. Prove the plan first with `cve-inventory`, which sends
zero requests:

```bash
node scripts/run-script.js cve-inventory --target https://target.example \
  --param years=2026 --param kevOnly=true --param maxFamilies=19
# cve band 2026 · 207 CVE(s) · 78 testable · 129 unclassified · 207 KEV
# family-cmdi · 20 CVE(s) · 20 KEV · Command injection
```

The per-family config table, the log signatures that prove a family ran, and
why a clean family is not "no CVE" live in
[`docs/knowledge-base.md`](docs/knowledge-base.md#what-a-cve-band-actually-runs--and-what-all-kev-means).

The Scripts runner still exposes the two templates: `cve-inventory` (zero
requests — it only maps a year to probes) and `cve-sweep` (runs the
representative probes and tags findings with the CVE ids that selected them).
A scan takes `cveYears`, `cveFamily`, `cveKevOnly` and `cveMaxFamilies`; the
selected `family-*` probes join the library stage and still require
`libraryIntrusive`, because a year chooses which probes run, not whether they
may send payloads.

```
$ curl -s localhost:3000/api/cve/exploited?vendor=ivanti&limit=2 | jq '.rows[0]'
{ "id": "CVE-2026-111357", "vendor": "Ivanti", "dateAdded": "2026-10-30",
  "hasTemplate": false, "name": "Ivanti Connect Secure Missing Authentication…" }
```

### WAF coverage (F5 + Imperva)

`tools/build-waf-profile.py` turns the exported BIG-IP ASM policy/signature CSVs
and the Imperva rule-description workbook into `config/waf-profile.json`
(policies, signature staging state, disabled protocol/evasion checks, per-rule
status). `lib/waf.js` maps that inventory onto 29 gaps, each citing the rule or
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

### Finding lifecycle (fingerprint, dedupe, retest diff)

A scan answers "what is broken right now". It cannot answer the two questions
that actually drive an engagement: **is this the same bug I already reported?**
and **did the fix land?** Before this feature every rescan wrote a fresh set of
rows, so the finding count grew every run and a fixed bug was indistinguishable
from an open one.

Every finding now carries a **fingerprint** — a 16-hex SHA-256 over the template
id, the matcher name and a normalised endpoint. The row id identifies a sighting;
the fingerprint identifies the bug.

Normalisation is deliberately aggressive, because a fingerprint that changes when
the response changes is not a fingerprint:

| Variant | Normalised to | Why |
|---|---|---|
| `https://api.example.com/x/` · `http://API.example.com:80/x` | `api.example.com/x` | scheme, default port, host case, trailing slash are noise |
| `?b=2&a=1` vs `?a=1&b=2` | `?a=1&b=2` | parameter order is not identity |
| `?_t=1712345678`, `?_csrf=…` | dropped | cache-busters and nonces are volatile |
| `?id=1` vs `?id=2` | kept distinct | `id` selects a different object |
| `:8443` vs no port | kept distinct | non-default port is a different service |

Template id and matcher are part of the key, so two templates on one URL are two
findings and one template with several matchers reports each matcher.

Four states, derived — never hand-edited except by the explicit resolve route:

| State | Means | Written by |
|---|---|---|
| `new` | first sighting of this fingerprint for the target | insert |
| `recurring` | seen again in a later scan, still open | insert |
| `resolved` | absent from the most recent completed/killed scan | reconcile |
| `regressed` | was resolved, then came back | insert |

Only the reconcile pass may write `resolved`, and it runs once in the scan's
`finally` block for `completed` / `killed` runs. A failed run proves nothing, so
it resolves nothing. Two counts are kept because they answer different questions:
**sightings** (rows — one bug in five scans is five rows) and **distinct**
(fingerprints — one bug).

```
GET  /api/scans/:id/diff                    # vs previous run on the same target
GET  /api/scans/:id/diff?against=<scanId>   # vs a specific baseline (retest after a fix)
GET  /api/lifecycle/summary?targetId=1      # distinct vs sightings
GET  /api/lifecycle/findings?state=regressed
GET  /api/findings/:id/history              # every sighting of one fingerprint
POST /api/findings/:id/resolve              # operator override
```

`GET /api/scans/:id/report` now carries `lifecycle` counts and the `diff` block,
so an export can state "2 new, 1 regressed, 4 resolved" without a second request.
Every reconcile is written to the audit log as `scan.lifecycle`.

Existing databases are migrated in place on boot and every pre-existing row is
backfilled with a fingerprint from what is already stored — without that, the
first rescan would label all history as brand new.

Covered by `tests/lifecycle-test.js` (27 assertions: normalisation, identity,
state machine, target scoping) and `tests/lifecycle-api-test.js` (38 assertions:
two real scans over HTTP, diff routes, and a guard that
`/api/findings/:id/history` is not shadowed by `/api/findings/:id`). Both run as
part of `npm test`.

### Critical report template (submission-ready draft)

A critical is only worth what the report says about it. `scripts/report-template.js`
renders one finding into the nine sections a program's triage team asks for —
affected asset, description, impact (technical + business), steps, PoC, public
knowledge, remediation, supporting evidence, methodology and scope — filled from
the persisted finding, its scan, the CVE catalog and the KB:

```bash
node scripts/report-template.js --list --severity Critical
node scripts/report-template.js --finding 100 --out reports/critical-100.md
node scripts/report-template.js --latest --severity Critical
GET /api/findings/100/template          # JSON · ?format=md for the Markdown
```

CVE-named templates get CWE and family from the catalog, and the class maps to
MITRE D3FEND controls (SQL injection → `D3-DQSA` Database Query String Analysis).
Everything the scanner cannot know is left as an explicit `<!-- TODO -->` — the
business-impact sentences, negative controls, authorisation line — rather than
invented. The written guide, with what a triager reads first and what gets a
report closed, is [`docs/report-template-critical.md`](docs/report-template-critical.md).

### High-ROI AppSec & Bug Bounty Workbench Modules

Recent releases add a set of complementary operator modules wired into both the
console and the ARTEX MCP surface:

- **Bounty Target Radar** (`lib/bounty-radar.js`, `routes/bounty-radar.js`,
  `public/radar.js`) — tracks public bug bounty programs and newly added scope
  targets across major platforms.
- **New-Deploy JS & Route Diff Watcher** (`lib/surface-diff.js`) — diffs mined
  JS bundles and routes between scans on the same target to highlight newly
  deployed code and feed a `new-deploy` focus directly to ARTEX.
- **OpenAPI / Swagger / GraphQL Schema Extractor** (`lib/schema-mine.js`) —
  discovers and parses API schemas into structured endpoints/parameters exposed
  through `nexus_scan_surface`.
- **Role Access Matrix (BOLA / BFLA)** (`lib/auth-matrix.js`,
  `routes/auth-matrix.js`) — cross-account authorization matrix testing across
  multiple configured roles with built-in OPSEC and SSRF guards.
- **Correlated OOB Callback Inbox** (`lib/oob-inbox.js`,
  `lib/interactsh-poller.js`, `routes/oob-inbox.js`, `public/oob-ui.js`) —
  issues per-finding OOB correlation tokens, polls Interactsh/webhooks, and
  surfaces matched DNS/HTTP callbacks in a dedicated Interactsh UI and via
  `nexus_oob_status`.
- **Deterministic $0-Token Attack Playbooks** (`lib/report-playbook.js`,
  `nexus_playbooks`) — generates structured verification playbooks and surface
  focus chains from completed scans without spending LLM tokens, respecting
  active program exclusions.
- **Platform Export Presets & CVSS 3.1 / CWE Tagger** (`lib/report-presets.js`,
  `lib/cvss.js`) — one-click formatted report exports tailored to **YesWeHack**,
  **HackerOne**, **Bugcrowd**, and **Intigriti** with automated CVSS 3.1 vector
  calculation and CWE tagging.
- **Companion Purple Team SIEM Lab** ([G34ts/Purple-Team-SIEM-Lab](https://github.com/G34ts/Purple-Team-SIEM-Lab)) —
  self-contained loopback-isolated dual-target verification range (**OWASP Juice
  Shop** + **AegisCloud CyberRange**) with Wazuh Manager, Filebeat,
  Elasticsearch/Kibana Elastic Security, toggleable ModSecurity OWASP CRS WAF,
  Mini-SOAR virtual patching, container runtime monitoring, and quantitative
  Recall/FP/MTTD scoring.

### Program policy intake

Program intake supports both **local pasted policies** (`POST /api/program/intake`,
`lib/program-policy.js`) and **multi-platform URL + LLM-assisted intake**
(`lib/intake/*`, `lib/program-intake-llm.js`) covering **20+ bug bounty
platforms** — **HackerOne**, **Bugcrowd**, **Intigriti**, **YesWeHack**,
**Immunefi**, **Federacy**, **HackenProof**, **Yogosha**, **OpenBugBounty**,
**Cantina**, **Huntr**, **BugRap**, **BugBase**, **Code4rena**, **Sherlock**,
**Patchstack**, **Synack**, **Cobalt**, **Inspectiv**, **StandOff365**, RFC
9116 `security.txt`, and custom HTTPS policy URLs — with clean paste fallback
for private/invite-only programs.

The parser extracts in-scope assets, upload extension lists and content markers,
2FA surfaces, prohibitions, excluded classes, required report sections and video
requirements, then returns a scan-option patch, a library-template allowlist and
a step-by-step safe plan. Conflicts resolve conservatively: the ALSCO scope says
"try brute force the code" while Program Rules say "do not brute force
credentials", so the matcher caps the test at five attempts, 2 s apart, and
records the conflict instead of automating it.

**Program conditions** on the Scope intake card opens the modal: paste the
policy, press **Match configuration**, review the limits, then **Apply to
scan**. A saved profile lives in `config/programs/<slug>.json` (gitignored —
it carries a live engagement's scope) and is attachable to a report with
`?program=<slug>`. Routes: `GET/POST /api/program/profiles`,
`GET/DELETE /api/program/profiles/:slug`.

### Bug-bounty writeup export

* `GET /api/scans/:id/writeup.md` and `/writeup.html` — the report model,
  rendered against the program's required sections: affected target,
  description, impact, steps to reproduce, PoC, public-knowledge answer, plus
  remediation and supporting evidence. A program profile supplies its own
  section list, the video line and an excluded-class warning per finding. A
  tool match is labelled **not triaged**; a family probe proves the primitive,
  never a named CVE. The **Report** page has a scan picker, a program picker and
  the three downloads; the report modal links the same writeup.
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