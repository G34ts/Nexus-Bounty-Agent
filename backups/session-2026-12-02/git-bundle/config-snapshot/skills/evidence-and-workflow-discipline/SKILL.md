---
name: evidence-and-workflow-discipline
description: "Operational verification discipline for authorized bug bounty assessments in ARTEX + Nexus: recording-proxy traffic binding (POE L3), Nexus MCP ledger coordination (nexus_playbooks, nexus_oob_status), autonomous ask_operator hygiene, and lightweight headless Playwright SPA inspection."
---

# ARTEX × Nexus Verification & Workflow Discipline

Follow these operational rules on every authorized engagement so findings are cleanly verified, evidence is properly bound, and tasks finish within budget without unnecessary pauses.

## 1. Mandatory Traffic Recording & Evidence Binding (POE L3)

Findings reported without bound proxy traffic remain `unverified` (`no proof traffic bound`). Before calling `report_finding` or `update_finding_report`:

1. Route your final verification requests through ARTEX's local recording proxy (`http://127.0.0.1:8788`):
   ```bash
   HTTP_PROXY=http://127.0.0.1:8788 HTTPS_PROXY=http://127.0.0.1:8788 curl -sk ...
   ```
2. Confirm the exchanges were captured using `search_traffic` (filtering by host/path).
3. Bind real `traffic_refs` with clear roles (`baseline`, `proof`, `verification`) when recording the finding or attaching an evidence hint.
4. Retrieve exact response snippets with `get_finding_traffic` and quote verbatim lines in `evidence_quotes` (never quote from memory).
5. Always apply the 3-pass self-confirmation gate: (a) baseline + test + benign control, (b) clean-session reproduction, and (c) active falsification against program exclusions and unguessable capability tokens.

## 2. Coordinate with Nexus Read-Only MCP Tools First

Before spending worker turns on broad discovery:

- Call `nexus_scan_coverage` and `nexus_target_profile` to inspect what Nexus already tested, WAF behavior, and program exclusions.
- Call `nexus_playbooks` (`{"scanId":"..."}`) to fetch Nexus's deterministic, program-compliant focus areas derived from the scanned surface.
- Call `nexus_scan_candidates` and `nexus_reconstruct` before reporting any finding on an endpoint Nexus already evaluated so you never re-raise a refuted or out-of-scope item.
- For asynchronous callback verification (e.g. webhook or server-side URL fetch checks), call `nexus_oob_status` to check whether Nexus's `interactsh` poller is active, read the active callback domain, and verify whether any correlated DNS/HTTP events arrived.

## 3. Autonomous Pacing & `ask_operator` Discipline

Pausing repeatedly on `ask_operator` burns the task's wall-clock deadline while workers sit idle:

- Exhaust all self-contained verification surfaces (API specs, client-side route discovery, public endpoints, stored `list_task_credentials`) before calling `ask_operator`.
- Never ask the operator to run trial-and-error multi-step debugging snippets one by one. If human authentication or manual OAuth sign-in is genuinely required, batch the request into **one** concise, self-contained question explaining what is needed and why.
- Record human-only blockers cleanly in the coverage ledger as `needs_follow_up` with a clear `reason` so the task can keep progressing on remaining testable surfaces.

## 4. Lightweight Headless SPA Inspection (Local Playwright)

When a target returns an empty client-rendered SPA shell over plain HTTP, you do **not** need a heavy browser MCP server. Use Nexus's locally installed Playwright (`c:\Users\Josua\Desktop\NexusBountyAgent\node_modules\playwright`) for short, focused read-only inspection scripts:

```js
// Run with: NODE_PATH=C:\Users\Josua\Desktop\NexusBountyAgent\node_modules node inspect-spa.js
const { chromium } = require('playwright');
(async () => {
  const browser = await chromium.launch({ headless: true, channel: 'msedge' });
  const ctx = await browser.newContext({
    ignoreHTTPSErrors: true,
    // Optional: uncomment to record traffic in ARTEX proxy for evidence binding
    // proxy: { server: 'http://127.0.0.1:8788' },
  });
  const page = await ctx.newPage();
  const apiUrls = new Set();
  page.on('request', (req) => {
    if (['xhr', 'fetch'].includes(req.resourceType())) apiUrls.add(`${req.method()} ${req.url()}`);
  });
  await page.goto(process.argv[2], { waitUntil: 'networkidle', timeout: 25000 });
  console.log('Title:', await page.title());
  console.log('XHR/Fetch:', [...apiUrls].slice(0, 40));
  await browser.close();
})();
```

Always close the browser in a `finally` block and never persist browser cache/profile directories inside the task workdir.
