# Scope — exact host, and the program's own CSV

Two mechanisms, one rule: **the scan must not leave the authorisation the
operator was given.**

```
config/scope.json          permanent policy: out-of-scope suffixes, blocked CIDRs
config/scope-targets.json  imported program scope (HackerOne CSV), per engagement
```

Both fail closed. `scope.json` is edited by hand; `scope-targets.json` is written
by the import route and is gitignored, because it is engagement data.

## 1. Exact host — "scan this URL and nothing else"

The scan form's **Scope shape → Exact host only** (`scopeMode: "exact"`) changes
what the pipeline is allowed to touch:

| stage | apex mode (default) | exact mode |
| --- | --- | --- |
| subfinder | enumerates `*.apex` | **never runs** |
| discovered hosts | accepted if inside the apex | dropped unless they are the submitted host |
| discovered URLs | any path on an in-scope host | host must match, **and** the path must sit under the submitted path |
| katana | crawl scope regex for the apex | same host, path filtered again on ingest |

What it does *not* do: it does not stop nuclei or the library stage from probing
different paths on that host. Scope is a host/path boundary, not a URL whitelist
of one exact string — a sale of one path usually still needs its assets.

```bash
curl -s -X POST localhost:7780/api/scans -H 'content-type: application/json' -d '{
  "target": "https://www.example.com/en/stocks",
  "scopeMode": "exact",
  "skipStages": ["subfinder"]
}'
```

The log says so, so a later reader can tell why the host count is 1:

```
[nexus] exact scope · www.example.com/en/stocks · subdomain enumeration disabled
```

## 2. Importing a program's scope CSV

HackerOne → program → Scope → export produces one row per asset:

```csv
identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,availability_requirement,confidentiality_requirement,integrity_requirement,max_severity,system_tags,created_at,updated_at
*.example.com,WILDCARD,,true,true,,,,critical,,
https://www.example.com/en/stocks,URL,"Use testnet, never real cards",true,true,,,,critical,,
https://apps.apple.com/us/app/example/id123,APPLE_STORE_APP_ID,,true,true,,,,critical,,
```

Only `identifier` is required; `asset_type` is inferred when the column is
missing, so a hand-written `identifier,asset_type` file also parses.

### Asset types

| `asset_type` | matches | scannable |
| --- | --- | --- |
| `URL` | that host, and only paths under the listed path | yes |
| `WILDCARD` (`*.x`) | `x` and every subdomain of it | yes |
| `DOMAIN` | that host **only** — subdomains need their own `WILDCARD` row | yes |
| `IP_ADDRESS` | that literal address | yes |
| `CIDR` | a literal address inside the range | yes |
| `APPLE_STORE_APP_ID`, `GOOGLE_PLAY_APP_ID`, `SOURCE_CODE`, `HARDWARE`, `EXECUTABLE`, `AI_MODEL`, `OTHER` | nothing — imported and shown, never matched | no |

Path matching is a **prefix on a path boundary**: `/en/stocks` covers
`/en/stocks` and `/en/stocks/aapl`, not `/en/stocksx`. A URL row beats a wildcard
row for the same host, so a finding cites the narrowest asset that authorised it.

### Enforcement

With **Enforce this list** on (the default), a target or discovered host that is
not on the list is rejected *before* any tool runs:

```json
POST /api/targets  {"target": "https://api.other.com/"}
400 {"ok": false, "error": "NOT_IN_IMPORTED_SCOPE",
     "detail": "api.other.com is not in the imported scope list (config/scope-targets.json)"}
```

The order of checks is: grammar → `outOfScope` suffixes → imported list → DNS /
private-address guard. Turning enforcement off keeps the list for reference and
returns to the normal `scope.json` policy.

### API and console

```text
GET    /api/scope               entries, counts, enforced flag, source file
POST   /api/scope/import        { csv, source, enforced, replace }  (2 MB cap)
POST   /api/scope/enforce       { enforced: true|false }
DELETE /api/scope               clear the list (enforcement off)
```

In the console the **Scope** page takes the file, shows every asset with its type,
path, max severity and whether it is scannable, and a dot on the nav rail marks an
enforced list. Importing a list with nothing scannable in it is refused
(`NO_SCANNABLE_ASSET`) rather than leaving an empty policy that looks enforced.

## 3. Proving it in a scan

- The target-creation response carries the matched seed; a rejected one carries
  `NOT_IN_IMPORTED_SCOPE`.
- The pipeline reports drops: `N discovered host(s) dropped as out of scope`.
- Exact mode reports its host and path at the start of the run.
- `store.audit('scope.imported' | 'scope.enforced' | 'scope.cleared')` records every
  change to the list, so an engagement's scope history is reconstructable.

## 4. Limits worth knowing

- A store listing or repo row is not a host. Those rows are recorded, counted in
  `unscannable`, and never turned into a request.
- `CIDR` rows match a **literal** target address; a hostname that resolves into
  the range is not matched by name. Resolve it first and submit the address.
- Scheme is not enforced (`http://` vs `https://` rows both authorise the host);
  TLS downgrade decisions are the scanner's, not the CSV's.
- Importing replaces the list by default. `replace: false` appends, which is how
  two programs can be held at once — enforcement then passes if *any* row matches.