# Knowledge base — CVEs, ATT&CK, D3FEND, OWASP

Four corpora, one build step, four join tables, and a rule for each: **never
report a number the corpus cannot back.**

```
python tools/build-kb.py                     # all four, needs ~300 MB of downloads
python tools/build-kb.py --only cves --cve-index
python tools/build-kb.py --only attack
python tools/build-kb.py --only d3fend
python tools/build-kb.py --only owasp
python tools/build-kb.py --cve-index --temp-dir D:/nvdfeeds
```

```
node scripts/rag.js kb --coverage
node scripts/rag.js kb "log4j"
node scripts/rag.js kb --primitive sqli
```

```
GET /api/kb                          coverage of every corpus
GET /api/kb/ask?q=log4j              all four corpora answer one question
GET /api/kb/primitive?name=sqli      CVE + ATT&CK + D3FEND + OWASP for one primitive
GET /api/kb/cves?family=cmdi         CVEs the cmdi probe can test (?exploited=1)
GET /api/kb/cve/CVE-2021-44228       one CVE: primitive, family, proof, KEV
GET /api/kb/cve/CVE-2021-44228/template    the generated module source
```

## What is in the box

| corpus | source | size | shape |
| --- | --- | --- | --- |
| `config/kb/cves.json` | NVD 2.0 yearly feeds 2002→now | manifest, ~5 KB | coverage per year, completeness, counts |
| `config/kb/kev.json` | CISA KEV | 1,779 rows | every known-exploited CVE with date + ransomware flag |
| `config/kb/attack.json` | ATT&CK Enterprise STIX | 867 techniques, 15 tactics, 268 mitigations | tactic → technique, mitigation edges |
| `config/kb/d3fend.json` | D3FEND ontology CSV | 271 techniques, 7 tactics | defensive technique + definition |
| `config/kb/owasp.json` | OWASP Top 10 repo | 10 categories × edition | id → title |
| `config/.cache/cve-index.jsonl` | derived from the NVD feeds | 405,469 rows / 270 MB | one JSON record per CVE, gitignored |

`cve-index.jsonl` is the full corpus. It is **not committed** — it is 270 MB and
rebuilt deterministically by one command — and every module that needs it
(`lib/cve-reference.js`) says `indexBuilt: false` and refuses to guess when it
is absent.

A cached year feed is checked against NVD's `.meta` (published `gzSize` and
`lastModifiedDate`) before it is used, so a stale `nvdcve-2.0-<year>.json.gz`
is re-fetched instead of silently rebuilding yesterday's counts. `--offline`
skips the check and trusts the cache, for a build with no network. NVD's own
`.meta` sha256 does not always match the bytes it serves, so the digest is
confirmation rather than the gate.

## Derived artifacts (gitignored — build once per machine)

A fresh clone has none of these, and the CVE explorer answers **409
`CATALOG_MISSING`** until the catalog exists:

| artifact | built by | size | missing means |
| --- | --- | --- | --- |
| `config/.cache/cve-index.jsonl` | `npm run kb:cves` | 270 MB | `lookup()` refuses; `INDEX_MISSING` |
| `config/.cache/cve-catalog.jsonl` | `npm run cve:catalog` | 19 MB | explorer 409; 3 explorer assertions fail |
| `config/.cache/cve-catalog.manifest.json` | same | small | `--verify` and `--stats` refuse |

`cve-catalog.js` streams the index, so the catalog build is a 7-second pass
over 405,469 rows and never loads the 270 MB file into memory.

## The one number that matters

On the 2026-11-13 build: **405,469 CVE records, 1,779 known-exploited, 604 of
those (34%) map to a probe this repo can actually run.** The rest are a real
gap and the coverage block prints it rather than rounding it away:

```
kevTotal 1779 · kevMappedToProbe 604 · kevUnmapped 1175
```

## What a CVE band actually runs — and what "all KEV" means

A band never becomes one run per CVE. `representatives()` collapses it to **one
probe per exploitation family**, capped by `maxFamilies`, and the probe proves
the primitive, not the CVE. The honest question is therefore not "did all 207
KEV run" but "which families did the band select, and did they execute".

Worked example — **2026 + KEV only**, on the 2026-11-13 corpus:

| number | value | meaning |
| --- | --- | --- |
| CVE rows in band, KEV only | **207** | every 2026 CVE on the KEV list |
| testable | **78** | rows a family verifier can stand in for |
| unclassified | **129** | no probe exists; `cve-inventory` lists them, `cve-sweep` cannot run them |
| families | **12** | cmdi 20 · ssti 13 · lfi 11 · sqli 9 · deser 8 · ssrf 7 · bypass-403 3 · graphql 2 · jwt 2 · proto 1 · xss 1 · xxe 1 |
| default `cveMaxFamilies` | **6** | first six families → 68 of the 78 testable KEV |
| `cveMaxFamilies: 19` | **12** | every family with a member · `truncatedFamilies: 0` |

Then the gate that usually explains "nothing happened": **8 of those 12 families
are intrusive** — cmdi, ssti, lfi, sqli, deser, ssrf, proto, xxe, which carry 70
of the 78 testable KEV. With `libraryIntrusive` off they are skipped, one
explicit log line each:

```
family-cmdi · skipped · intrusive (enable "Include intrusive templates")
```

Only bypass-403, graphql, jwt and xss (8 KEV) run with the box unticked.

### Config that applies every KEV this repo can test

| field | value | why |
| --- | --- | --- |
| `cveYears` | `2026` (or `all`) | turns the library stage on by itself |
| `cveKevOnly` | `true` | band = exploited-in-the-wild rows only |
| `cveMaxFamilies` | `19` | no truncation; 12 families for 2026 KEV, 19 for `all` |
| `libraryStage` | `true` | the stage that runs the probes |
| `libraryIntrusive` | `true` | **required** — the payload families live behind this gate |
| `libraryBudget` | `2000` | 19 probes × the stage's 60-request ceiling = 1140 |
| `libraryScripts` | the 19 `family-*` ids | the "KEV + 19 family probes" preset fills this |

The console preset **"KEV + 19 family probes"** sets exactly that set
(`cveYears: all`, `cveKevOnly`, `cveMaxFamilies: 19`, `libraryIntrusive`,
`libraryBudget: 2000`, all nineteen family ids); change the band to a single
year afterwards if you want the cost bounded to that year.

### How to verify the band actually ran

1. **Before spending a request** — run the inventory template, which sends
   zero packets and prints the plan:

   ```
   node scripts/run-script.js cve-inventory --target https://target.example \
     --param years=2026 --param kevOnly=true --param maxFamilies=19
   ```

   Expected first line: `cve band 2026 · 207 CVE(s) · 78 testable · 129
   unclassified · 207 KEV`, then one line per family with its CVE and KEV
   counts and the representative ids.

2. **During the sweep** — every family logs its own result:

   ```
   family-cmdi · proven · 1 finding(s) · 27 request(s)
   family-xxe · clean · 0 finding(s) · 12 request(s)
   family-jwt · skipped · required-param
   ```

   `skipped` always carries a reason (`intrusive`, `required-param`,
   `budget`, `no-endpoint`). A family that never appears in the log was never
   selected — raise `cveMaxFamilies`.

3. **In the audit trail** — `scan.library_stage` records
   `cve: { years, cveTotal, families }` plus `byStatus`, so a run that skipped
   everything is visible as `byStatus: { skipped: 19 }`.

4. **In the finding** — `cveCandidates` lists the representative ids the probe
   was standing in for, and `cveNote` says the probe proves the primitive, not
   that a specific CVE was exploited. `perFamily` only controls how many ids are
   cited; it never changes how many probes run.

5. **A clean family is not "no CVE"** — it means the verifier for that
   primitive found nothing on the endpoint it was pointed at. The sweep runs
   against **one chosen endpoint per family**, not every URL.

### Why a finding can be missing from the panel

Nuclei results streamed to the panel live; family-probe and library findings
were only written to SQLite, so a hit at minute 3 looked like no hit until the
scan ended. Both stages now broadcast the same `finding` event nuclei does, so
the panel, the counts and the report update as each finding is persisted.

## "A script for every CVE"

`scripts/cve-scripts.js` generates a module per CVE whose primitive maps to a
probe. It refuses the rest, on purpose:

```
node scripts/cve-scripts.js --kev --write      # 604 modules, the exploited set
node scripts/cve-scripts.js --all --write      # ~143k, every classifiable CVE
node scripts/cve-scripts.js --id CVE-2014-6271 --write
node scripts/cve-scripts.js --revert           # remove generated files
node scripts/cve-scripts.js --list
```

A generated module is **not a bespoke exploit**. It is a thin, honest wrapper
around the family verifier the CWE maps to:

```js
const base = family.templateFor(require('../family-scripts').get('cmdi'));
module.exports = { ...base, id: 'cve-2014-6271', cve: { id: 'CVE-2014-6271', … } };
```

So `cve-2014-6271.js` proves exactly what the cmdi verifier proves (a staged
marker across a real command boundary), and nothing it does not. 1,175
exploited CVEs have **no probe** — those get `NO_PROBE_FOR_PRIMITIVE`, not a
template that pretends.

Generated files live in `lib/scripts/cve/` (gitignored), not in
`lib/scripts/templates/`: the registry validates every file in `templates/` and
143k ids in the picker would make the library unusable. To put one CVE on the
scan path:

```
node scripts/cve-scripts.js --install CVE-2014-6271
# writes lib/scripts/templates/cve-2014-6271.js, registry picks it up next load
```

## The four join tables

Hand-written, reviewable, checked by `tests/kb-test.js` against the downloaded
ontology:

| file | joins |
| --- | --- |
| `lib/kb/cwe-primitive.json` | primitive vocabulary + aliases → CWE |
| `lib/kb/cve-family-map.json` | CWE → primitive → family probe + template |
| `lib/kb/attack-cwe.json` | CWE → ATT&CK technique ids |
| `lib/kb/d3fend-cwe.json` | CWE → D3FEND technique ids |
| `lib/kb/owasp-cwe.json` | CWE → OWASP 2025 category |

The d3fend table was corrected once already: `D3-ITT`, `D3-IPI`, `D3-OTA`,
`D3-OTS`, `D3-ECR`, `D3-ECA`, `D3-ALD`, `D3-HP` are not in the published CSV,
so they were replaced with the verified nearest control rather than aliased.
That is what the test is for — a defence recommendation that does not exist is
worse than none.

## Why yearly feeds and not the REST API

The NVD REST API caps at 2,000 rows per page at ~5 requests / 30 s, so the full
corpus is ~150 requests and 15+ minutes, and it shifts under you while you page.
The yearly `nvdcve-2.0-<year>.json.gz` feeds are the same data in 25 requests,
with a `meta` file carrying sha256 + size so a cached copy can be verified.
`tools/fetch-nvd-history.sh` does that caching (idempotent, size-checked).

One real bug worth knowing: the cache script first built the URL as
`.../2.0/$y` instead of `.../2.0/nvdcve-2.0-$y.json.gz`. curl wrote **0-byte
files** and still exited 0, so the build then skipped every year and reported a
complete corpus over an empty cache. The builder now treats a sub-1 KB gz as
missing and lists it in `missingYears`, and the test asserts the manifest count
equals the lines in the index.

## Staleness

`coverage()` reports `ageDays` per corpus. NVD feeds are daily, KEV daily,
ATT&CK a few times a year, D3FEND rarely. A 14-day-old CVE corpus is reported,
not hidden — `lib/cve.js` already applies the same rule to its own feed.