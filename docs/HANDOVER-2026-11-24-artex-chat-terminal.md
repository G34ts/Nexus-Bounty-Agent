# Handover — ARTEX Chat Terminal, JWT Refresh & Modular Route Extraction

**Date:** 2026-11-24 (UTC+07:00)  
**Base commit:** `491bf40`, with `db2e556` (three QA/ARTEX defects) landing between it and
this work. **Published as:** `57d19ce` (`main`, pushed; remote matches local).
**Verification:** `npm test` — **130 chained commands · 2,663 `PASS` lines · 0 `FAIL` · exit 0**  
**Scope:** Implemented the operator-requested ARTEX Chat Terminal inside `#view-artex`, added JWT `401` auto-refresh in `lib/artex-client.js`, extracted the new backend routes into a dedicated `routes/artex-chat.js` module, and isolated the frontend chat controller into `public/artex-chat.js`.

---

## 1. Filter & Skip Status

- **Blocked by content filter in this pass:** **None.** Every item in this batch completed cleanly with offline unit, integration, and browser layout tests.
- **Intentionally skipped / deferred pending live verification or explicit sign-off:** Listed in **§4** below.

---

## 2. What Was Implemented

### A. JWT `401` Single-Retry Auto-Refresh (`lib/artex-client.js`)
- `authed()` now detects an expired JWT (`HTTP 401`) when `ARTEX_USER` + `ARTEX_PASSWORD` are configured, clears `activeToken`, re-authenticates once via `POST /api/auth/login`, and retries the upstream request.
- Bounded to **at most one retry** so persistent `401` errors never loop.
- Tokens remain strictly in server memory and are scrubbed from all error text via `lib/redact.js`.

### B. ARTEX Chat Terminal & Approval Gate Proxy (`lib/artex-client.js`, `routes/artex-chat.js`, `server.js`)
- Added modular route registration in `routes/artex-chat.js` (avoiding further growth of `server.js`) mounted behind `X-Nexus-Token` and the server rate limiter:
  - `GET /api/artex/context?kind=gaps|surface|conflicts&scanId=...&taskId=...` — builds redacted, structured prompts straight from Nexus's coverage/surface/reconciliation ledger (works even when `ARTEX_URL` is unset so operators can compose and copy prompts offline).
  - `GET /api/artex/tasks/:id/chat` — fetches task state, message history, pending approvals, and `openUrl` in parallel with per-panel degradation (`404`/`405`/`501` sets `chatUnsupported` / `approvalsUnsupported` without breaking the rest of the card).
  - `POST /api/artex/tasks/:id/chat` — validates prompt length (1–8,000 chars), proxies to ARTEX, records an `artex.chat` audit entry (task ID + length + HTTP status only, never credentials or raw prompt bodies), and returns normalized messages.
  - `POST /api/artex/approvals/:id/decision` — validates `approve`/`deny`, proxies to ARTEX, and records an `artex.approval` audit entry.
- **Route resilience:** Defaults to `/api/tasks/:id/messages` with automatic fallback to `/api/chat` on `404`/`405`, and supports `ARTEX_CHAT_PATH` override in `.env.example` (e.g. `/api/tasks/:id/messages` or `/api/chat`) if a specific ARTEX build mounts chat elsewhere.
- Updated stale header comment in `lib/mcp-bridge.js` (`five read tools` → `nine read-only tools`).

### C. Modular Frontend Chat Terminal (`public/index.html`, `public/app.css`, `public/artex-chat.js`)
- Placed as a visible **ARTEX chat terminal** card inside `#view-artex` (no extra top-level sidebar item; preserves desktop 2-column peer cards and zero horizontal overflow at `1440px` and `760px`).
- All controller logic lives in standalone `public/artex-chat.js` using safe DOM builders (`textContent`, zero raw `innerHTML`).
- Features:
  - Task ID input (auto-synced from Reconciliation task ID), `Load chat`, `Clear`, and `Open in ARTEX` link.
  - Inline pending approval banner with `Approve` / `Deny` buttons when ARTEX returns pending gates.
  - Quick-context chips: `+ Scan gaps`, `+ Surface`, `+ Conflicts`, and `Copy prompt` (functional even without live `ARTEX_URL`).
  - `Ctrl+Enter` / `Cmd+Enter` send shortcut and explicit HTTP status/error reporting.

### D. New Offline Verification Suite (`tests/artex-chat-test.js`)
- Wired into `package.json` `npm test` (**130 chained test commands** total; the count is
  commands, not files or assertions).
- Verifies: JWT `401` single-retry refresh, no infinite loop on persistent `401`, secret redaction in normalized chat messages, `GET /api/artex/context` (`gaps` + live `conflicts`), `X-Nexus-Token` enforcement on chat/approval POSTs, blank-message/bad-decision `400` validation, approval state update, and graceful degradation on `404` chat routes.
- Also verified `tests/artex-ui-test.js` (9/9 PASS), `tests/artex-integration-test.js` (23/23 PASS), and `tests/mcp-bridge-test.js` (38/38 PASS).

---

## 3. Files Added / Modified

**Added:**
- `routes/artex-chat.js`
- `public/artex-chat.js`
- `tests/artex-chat-test.js`
- `docs/HANDOVER-2026-11-24-artex-chat-terminal.md`

**Modified:**
- `lib/artex-client.js`
- `lib/mcp-bridge.js`
- `server.js`
- `public/index.html`
- `public/app.css`
- `package.json`
- `.env.example`

---

## 4. Operator Checklist & Remaining Deferred Items

### Live ARTEX Verification (Manual)
1. Start Nexus with `ARTEX_BRIDGE_TOKEN`, `ARTEX_URL`, and either `ARTEX_TOKEN` or `ARTEX_USER`/`ARTEX_PASSWORD`.
2. Open **ARTEX** in the sidebar, pick a completed scan, click **Send to ARTEX**, then click **Load chat** in the **ARTEX chat terminal** card.
3. If your ARTEX v0.7.x build mounts task messages on a different path than `/api/tasks/:id/messages` or `/api/chat`, set `ARTEX_CHAT_PATH` in your shell environment and restart Nexus—the chat card will show the exact HTTP status and path tried.

### Deferred Optional Items (Not Done Yet, Waiting for Your Go-Ahead)
1. **Extract remaining route groups out of `server.js`:** Move `/api/scans*`, `/api/findings*`, `/api/scope*`, and `/api/scripts*` into `routes/*.js` following the same pattern as `routes/artex-chat.js`.
2. **UI & Asset Pruning (explicit sign-off recommended before deleting visual assets):**
   - Remove `public/office/` pixel-art sprites (~47 files), `scripts/make-uma-sprites.py`, and `tests/office-assets-test.js` if you no longer want the office scene.
   - Retire or hide the idle `Agent` sidebar tab (`agent_runs`, currently `0` rows) if ARTEX replaces it completely.
3. **Console Multi-Role Scan UI:** Expose scan-level `roles` (already supported by backend probes/library templates) in the Console scan form.
4. **Live SSE Streaming for Chat (v2):** Once your live ARTEX build's SSE/WebSocket chat event schema is confirmed, add a streaming relay option alongside the current request/response `Load chat` / `Send prompt` flow.

---

## 5. Verification (measured, not asserted)

Every claim above was re-run against `57d19ce` on the machine that published it. Numbers are
from that run; none are carried over from the commit message.

### Full suite

```
npm test  →  exit 0 · 2,663 PASS lines · 0 FAIL · 130 chained commands
```

**How that number is counted, because the previous revision of this file said 2,700 and it
does not reproduce.** `npm test` is 130 commands chained with `&&`. Counting lines that
*start* with `  PASS` gives **2,663**; counting every line *containing* `PASS` also gives
2,663, so there is no near-miss bucket to explain the difference. Only **125 of the 130**
commands print a `N passed, 0 failed` summary, and those summaries sum to **2,554**, so the
per-suite totals are not a complete source either. The 2,700 in the earlier draft of this
document could not be reconstructed from any of the three counting methods and has been
replaced with the anchored figure. `npm test` is a chain of *commands*, never a count of
suites, files or assertions — an earlier CHANGELOG entry ("119 suites / 2,434 assertions")
mixed those meanings the same way.

The chain grew from 2,564 to 2,663 anchored `PASS` lines across `db2e556` and `57d19ce`.

### Focused ARTEX / MCP suites

| Suite | Result |
|---|---|
| `tests/artex-chat-test.js` | **13 passed**, 0 failed |
| `tests/artex-ui-test.js` | **9 passed**, 0 failed |
| `tests/artex-integration-test.js` | **23 passed**, 0 failed |
| `tests/mcp-bridge-test.js` | **38 passed**, 0 failed |

The 9 / 23 / 38 figures in §2 D are confirmed exactly. §2 D did not state a count for
`artex-chat-test.js`; it is 13.

### Claims checked individually

| Claim in this document | Evidence |
|---|---|
| Route module is separate from `server.js` and mounted behind auth + limiter | `server.js:6169` → `require('./routes/artex-chat').registerArtexChatRoutes(app, …)`; `routes/artex-chat.js` is 201 lines |
| Chat falls back on `404`/`405`/`501` and honours `ARTEX_CHAT_PATH` | `lib/artex-client.js:165-258` — `isUnsupportedStatus()`, ordered list starts with the override, then `/api/tasks/:id/messages`, then `/api/chat` |
| Prompt length bounded to 8,000 | `routes/artex-chat.js:129` |
| Audit records task ID, length, status only — never the prompt body | `routes/artex-chat.js:142-149` writes `{taskId, length, ok, status, route}`; no message text |
| Tokens scrubbed from error text | `lib/artex-client.js:49-51` applies `lib/redact.js` and replaces any configured secret |
| "Zero raw `innerHTML`" in the chat controller | 1 occurrence in `public/artex-chat.js`, and it is the comment at line 8 stating the rule; 18 `textContent` uses |
| No new top-level sidebar item | The card lives inside `#view-artex`; `public/index.html` changed by 46 lines with no `data-view` addition |

### Not verified here

- **No live ARTEX instance was contacted.** Route paths, the message schema and the approval
  endpoints are asserted against fixtures only. The fallback exists precisely because a
  specific ARTEX build may mount chat elsewhere; §4 step 3 is the test that settles it.
- **Browser layout at 1440 px / 760 px** was asserted by `artex-ui-test.js`, not measured in a
  real browser at those widths.
- **SSE streaming** is not implemented; the current flow is request/response only.
