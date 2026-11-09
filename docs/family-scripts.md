# Family scripts

Nineteen payload families, one declared script each. This page describes the
script layer that sits between the payload forge and the active probe: how a
family is declared, how a run is scored, and what `proven | blocked | no-signal
| not-applicable | skipped | error` mean.

## What problem it solves

Before this layer, the forge (`lib/hunt.js`) held 19 families of payloads and the
active probe (`lib/inject.js`) held 19 inline probe functions. `familyPayloads()`
joined them. That worked, but:

- a run could not *name* what it executed, so the report read "19 families" with
  no per-family verdict;
- there was no vocabulary for "the edge ate the payload" versus "the app answered
  and did not flinch" — both looked like zero findings;
- a payload could be added to the forge and silently never run, because the probe
  map was separate from the payload list.

Now the payload list and the script are the same object.

## Declaration

`lib/scripts/family-scripts.js` — one entry per family:

```js
{
  id: 'xss',                 // stable id; also the report column
  name: 'Reflected XSS',
  severity: 'High',
  cwe: 'CWE-79',
  verify: 'raw payload reflected unescaped',   // what has to be true
  selector: (endpoint) => score,               // which endpoint to spend on
  ladder: ['plain', 'double-url', ...],        // encoding rungs to try
  encodedRetry: true,                          // retry one rung on a block
  payloads: familyPayloads('xss'),             // from the forge, same source
}
```

`lib/inject.js` attaches the verifier to each declaration at load
(`attachProbes(PROBES)`), and `runProbe` drives the declarations. There is no
second list to keep in sync: adding a family means adding it to the forge, and
the script layer picks it up.

## Run result

One row per family, in the response, the UI and the JSON report:

```js
{
  id, name, severity, cwe,
  status,      // see below
  findings,    // count
  requests,    // spent from the budget
  targets,     // endpoints actually probed
  bypass,      // encoding rung that survived the edge, or null
  note,        // human sentence for the status
  endpoints,   // the URLs the selector chose
}
```

## Status vocabulary

The distinction that matters is **not** "found / not found":

| Status | Means | Is it a negative? |
|---|---|---|
| `proven` | the verifier fired on a response | no — it is a finding |
| `blocked` | the edge answered and the payload never reached the app | **no** |
| `no-signal` | the app answered, the verifier did not fire | yes, for that encoding |
| `not-applicable` | no endpoint matched the family's required shape | no |
| `skipped` | excluded by `families` / `--skip` | no |
| `error` | the run itself failed (budget, timeout, transport) | no |

A `blocked` family is never folded into "clean". That is the whole point of the
vocabulary: a WAF block and a genuinely absent bug need different follow-up, and
a report that merges them is worse than no report.

### The encoded retry

When every plain payload is blocked, the script retries one rung higher
(`double-url` by default). It records which rung was used in `bypass`.

If the encoded payload passes the filter but the verifier still does not fire,
the family **stays `blocked`**. A filter that lets a string through is not
evidence that the class is absent — the string may have been neutralised
downstream. `bypass` records that the edge was defeated, not that the bug was
found.

## Where it is wired

| Surface | Detail |
|---|---|
| Scan | `options.activeProbe` → `runActiveProbeStage()` → per-script log lines, `templateId: family:<id>` on persisted findings |
| API | `GET /api/families/scripts`, `POST /api/families/run` (same handler as `/api/inject/run`); `GET /api/inject/families` returns `scripts` too |
| UI | Payloads → **Active probe**: target URL or scan, optional Cookie, request budget, targets-per-family, "Run 19 family scripts", 19 status rows rendered live |
| CLI | `npm run inject -- --target …` uses the same script layer |

`POST /api/families/run` accepts `targetsPerFamily` (1–20) to cap how many
endpoints each family probes. The UI exposes it as a number field; the API clamps
it server-side, so a hand-rolled request cannot widen it.

## Concurrency: the race family

`race-condition` needs requests that *arrive* together, not requests that were
*issued* together. `Promise.all(ctx.http(), …)` is not enough: each request
connects on its own schedule, and on loopback the arrival spread measured 71 ms
— wider than the 40 ms check-then-act window in the test lab. The burst then
looked clean while testing nothing.

The engine exposes `ctx.burst(requests, opts)` for this. It is a last-byte-sync
send:

1. open a socket per request (TCP, plus TLS handshake on https) on raw
   `node:net` / `node:tls` — not `ClientRequest`, which buffers and flushes on
   its own schedule;
2. write the whole request minus its final byte;
3. once every peer is primed, write the final byte on each socket in one
   synchronous pass, then read the raw responses.

Measured on this host: 20 peers, **1.74 ms** of server-side arrival spread (the
floor for a bare `net.Socket` write loop is ~5 ms; `ClientRequest` staggers at
46 ms).

```js
const results = await ctx.burst(
  Array.from({ length: 20 }, () => ({ url: '/redeem', method: 'POST', body })),
);
```

`opts.lastByteSync === false` falls back to a gated `ClientRequest` flush for
peers that need a well-formed request (an intercepting proxy, for example).

Because a burst is intrusive and state-changing, the template also sends one
**control** request with a fresh value first. If the control does not succeed,
the endpoint rejects the request shape and the burst would measure nothing, so
the script logs that and returns without claiming a negative. A `200` on
everything (a stub, a mock, a 404-shaped 200) is exactly what a control catches.

## Test coverage

`tests/scripts-test.js` runs all 30 templates against `tests/lab-server.js`
(30/30), checks the scope guard and the `script_runs` persistence path;
`tests/family-scripts-test.js` covers the 19 declarations end-to-end and the
blocked-page case (a WAF page yields `blocked` with zero findings).

## Limits

- No OAST listener: blind SSRF/XXE/JNDI report "reached" only when the response
  or timing proves it.
- A single-threaded Node process cannot make two packets leave at the same
  nanosecond. `burst` is the tightest shape one host can produce, not a
  guarantee of simultaneity on a high-RTT target — for those, a separate-packet
  sender is the next increment.
- `blocked` is only as good as the block detector; a target that returns a
  custom block page with status 200 and no known signature will read as
  `no-signal`.