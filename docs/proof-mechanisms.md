# Proof mechanisms

Five capabilities added to turn *claims* into *evidence*, and one that turns
evidence into a report a triager accepts. Every one of them exists because a
specific class of finding could not be proven before.

The rule they all follow: **a class is reported at the strength its evidence can
reach, and no higher.** A blind SSRF with no callback is a lead, not a Critical.

---

## 1. Out-of-band listener (`lib/oob.js`)

**The problem.** `ssrf-internal` was the only template with a callback channel.
Blind XXE, blind CMDI and JNDI had none, so they were capped at
`confidence: 'blind'` and the control quota pushed them to `Med`. That is the
largest class of payable bugs an HTTP scanner can reach, unreachable by construction.

**How it works.** A listener on an address you control, one unguessable token per
probe:

```text
ssrf      http://<token>.oob.example/          target fetches our URL
xxe       <!ENTITY % p SYSTEM "http://…">      parser resolves the entity
cmdi      ; curl -s http://… ;                 shell runs a command
jndi      ${jndi:ldap://<token>.oob.example/}  JNDI lookup resolves the name
```

When the interaction arrives it is recorded against the token, the probe sees it
within its wait window, and the finding becomes `confirmed` with `oobProven`.

**What it proves and does not.** A hit proves the target made a request to you.
`awaitInteraction` returning null proves nothing — the target may be filtered, the
callback unreachable, or the window too short. Null is `blind`, never "safe".

**Configuring it.** `oobDomain` must be a hostname that resolves to the listening
machine. With an IP only, the token moves into the path (`127.0.0.1:port/<token>/`):
that still proves the fetch, but cannot prove DNS resolution, and the result says
so (`dnsProof: false`).

```bash
# public hostname — the useful configuration
NEXUS_OOB_DOMAIN=oob.yourdomain.tld

# or per scan
POST /api/scan/start  {"targetId":1,"options":{"oobDomain":"oob.yourdomain.tld"}}
```

DNS-only evidence (blind XXE via external DTD, JNDI) needs a wildcard record
pointing at the listener; the module states this rather than implying Node serves
DNS answers.

**SSTI deliberately has no OOB path.** Jinja2, Twig, Freemarker and Velocity do
not fetch an arbitrary URL from a template expression without a gadget chain. The
arithmetic evaluation (`{{1337*7}}` → `9359`) is the honest proof for that class.

---

## 2. Subdomain takeover (`lib/takeover.js`)

**The problem.** None of it existed. `dnsx` ran `-a` only, so the CNAME chain was
never collected, and the provider fingerprints were prose in `hunt.js`.

**The rule that keeps it quiet.** A takeover needs **both halves**:

1. a CNAME pointing at a recognised provider, **and**
2. that provider saying the resource does not exist.

Either half alone is not a claim. An unknown provider answering 404 is a fact
about a page, not a stealable resource — `providerFor()` returning null is the
gate. A 200 page that merely mentions the provider is rejected too (the body is
long and the app is live around the marker).

**20 providers**, each with the vendor's own unclaimed-resource response
(`NoSuchBucket`, `There isn't a GitHub Pages site here`, `No such app`, …). A
guessed fingerprint produces a Critical a triager closes, which costs more than
silence — so a provider left out is better than one guessed.

**Where it runs.** After `httpx`, because that is where both halves exist: the
CNAME from `dnsx` (`-cname` now requested) and the response from `httpx`.

---

## 3. JavaScript mining (`lib/js-mine.js`)

**The problem.** A crawler finds linked URLs. An SPA links nothing — `katana` on a
React app returns one homepage while the routes sit as string literals in the bundle.

**Sources**, in order of value: **source maps** (`sourcesContent` is the
un-minified original, where route tables and internal API paths survive), then
bundles and lazy chunks.

**The failure mode is different from a probe's.** A bad extraction does not create
a false finding — it creates a wrong URL that wastes scan budget and pollutes the
endpoint list. So the filters are about *plausibility*:

- no template literals (`/api/user/${id}` cannot be probed, and `$` in a URL is worse than nothing)
- no content hashes, asset paths, stylesheets, over-long segments, bare numbers
- same-origin only (a CDN library's "routes" are not this app's surface)

Bounded to 12 scripts and one map each; **additive** — it appends endpoints and
every failure is a warning. It always logs either what it read or why nothing was
fetched, because silence is indistinguishable from never running (the first live
run against a WAF-fronted site was rejected at the TLS layer and said nothing).

---

## 4. Hidden parameter discovery (`lib/param-mine.js`)

**The problem.** `lib/inject.js` seeds ONE family-shaped parameter per endpoint
(`?url=` for ssrf, `?q=` for xss). That tests a family on a parameterless page; it
discovers nothing, because the name comes from a table.

**The measurement** is a differential, and the split is the point:

| verdict | meaning |
|---|---|
| `ignored` | same status, same body shape — the app does not read it |
| `reflected` | the canary came back — an echo, a lead, **not** processing |
| `processed` | status changed, or the body moved by more than an echo can explain |

Promoting every echo sends the families at parameters that do nothing.

Candidates are round-robin across five groups (redirect, id, search, file, misc)
so a 12-request pass samples every class. A baseline is any completed response —
**a 302 or a 401 is a perfectly good baseline**, which matters because most of a
real app is behind one or the other.

---

## 5. Role validation (`lib/role-check.js`)

**The problem that makes cross-account results fiction.** If both role files hold
cookies for the *same* account — a copy mistake, an expired session, a jar that
never logged in — then "the attacker read the victim's data" compares one account
with itself. The finding cannot show it.

**The check.** One profile-style endpoint (`/api/me`, `/whoami`, …) fetched as each
role, compared on **identity fields**, not page tokens: every profile page shares a
layout, so a token diff calls two different accounts identical.

| verdict | gate |
|---|---|
| `distinct` | run, no caveat |
| `probable` | run, downgraded — bodies differ but no identity field confirms it |
| `identical` | **refuse** — the comparison would be false |
| `unknown` | run, downgraded — no profile endpoint answered; a result is a lead |

Validated once per stage, only when a template requires `roles:2`.

---

## 6. Rendered XSS proof (`lib/xss-proof.js`)

**The problem.** "The payload is in the response" is the most-closed report class
in bounty work. The triager opens the URL, sees the script rendered as text, closes.

**The measurement.** The payload sets `window.__nxFired`. If the hook did not run,
the payload did not execute — no interpretation needed. The script tag existing in
the DOM is reported separately, so *inserted* and *executed* stay distinguishable.

A hit that executes is upgraded with the proof and a screenshot (1280×800 — the
default 800×600 crops an injected banner out of frame). A hit that does **not**
execute is kept as `review:inconclusive`, capped at Med — not closed. Failed
reproduction can mean a victim-browser CSP, a different engine, or a payload that
needs a stored value: those are review candidates, not false positives. Only the
payload's own `window.__nxFired` hook confirms execution; a dialog or a title
change is recorded as supporting evidence.

Uses a system browser (Edge/Chrome) before the bundled build — playwright's
chromium is a 150 MB download many machines do not have. The browser always closes
in `finally`; a leaked one holds a profile lock and the next run fails.

**Stated limits in the result:** proves execution in *this* browser with *this*
payload; does not account for a victim browser CSP, and cannot prove stored XSS
without the stored value existing.

---

## 7. Scan resume (`lib/resume.js`)

**The problem.** A scan dies at nuclei and the operator pays for subdomain
enumeration, DNS, HTTP probing and the crawl again, while the finished stages'
artifacts sit on disk.

**The rule.** An artifact is reusable only when the stage that writes it is
recorded as **completed**. A stage killed mid-write leaves a truncated file, and a
truncated host list is worse than none: the scan looks complete and silently omits
every host after the cut, and every later stage inherits the omission. Reusability
is decided by the status row, not by the file existing.

```bash
GET /api/scans/:id/resume-plan          # what a resume would do, without doing it
GET /api/scans/:id/resume-plan?from=katana
```

A completed or running scan is refused with a reason — it has no partial work.

---

## Assets and delta (`/api/assets`)

Assets used to exist only as WebSocket frames: the console saw them, SQLite never
did, so continuous monitoring was impossible by construction rather than omission.
Every asset is now persisted with `first_scan` / `last_scan`.

```bash
GET /api/assets?targetId=1              # whole inventory, counts by kind
GET /api/assets?targetId=1&scan=<id>    # what that scan saw and what was NEW
```

**The property that matters:** an asset seen in scan 1 and again in scan 2 is
`seen`, not `added`. Getting that wrong turns every rescan into a page of false
"new subdomain" alerts, which is how a monitoring feature trains its operator to
ignore it.

---

## Triage: one gate for every source

The 24 known false-positive classes lived in `lib/writeups.js` and were consulted
by the library and probe stages — but **nuclei was never routed through triage at
all**, so a hardening-only template was stored at the severity the template
declared. Nuclei now passes through the same `triage.triage()`:

```text
security-headers (hardening only)  → close, capped Low, closed:missing-headers
CVE-2021-1234   (unknown mapping)  → keep, capped Med, needs-control
```

The second line is the point of the cap: an unknown template is **not** closed by
a guess (a wrong close-list entry buries a real finding) and **not** promoted
either (a signature match with no control is not proof).

A verdict is only a gate if something reads it: `findings.triage` is filtered in
every query that returns findings, with `?closed=1` as the opt-in and
`closedCount` so the console can say what it hid.