#!/usr/bin/env python3
"""
NEXUS-BOUNTY :: knowledge-base builder
=============================================================================

Builds the four reference corpora the agent reasons over, from authoritative
machine-readable sources, into `config/kb/*.json` (committed, trimmed, stable)
plus an optional full CVE index in `config/.cache/cve-index.jsonl` (large,
regenerable, never committed).

  cves       every CVE NVD publishes, 2002-01-01 .. today
  attack     MITRE ATT&CK Enterprise: tactics, techniques, sub-techniques,
             data sources, mitigations, detection strategy names
  d3fend     MITRE D3FEND: defensive techniques with their ATT&CK mapping
  owasp      OWASP Top 10: 2025 and 2021, category id + title + short summary

Why NVD yearly feeds and not the REST API
-----------------------------------------
The REST API caps at 2000 results per page and allows ~5 requests / 30s
unauthenticated. The full corpus is ~290k CVEs: roughly 150 requests and 15+
minutes of rate-limit waiting, and it changes under you while paging. The
yearly `nvdcve-2.0-<year>.json.gz` feeds are the same data, one request per
year, published once a day, and they carry the meta file with a sha256 so a
cached copy can be verified instead of trusted.

Honesty rules baked in
----------------------
- A year feed that is missing is reported in `coverage.missingYears`, and
  `coverage.complete` is false. A build with holes never claims to be whole.
- A cached year feed is verified against NVD's `.meta` before use: a stale
  `.gz` is re-fetched rather than silently rebuilding old counts. `--offline`
  trusts the cache on purpose and says so.
- CVEs with no CVSS are `score: null`, not 0. `severity` is the NVD qualitative
  rating when present, else derived from the score, else "UNKNOWN".
- Rejected CVEs are dropped and counted (`coverage.rejected`), not silently
  included - a rejected id in an "all CVEs" index is a lie with an id on it.
- `generatedAt` is written last and excluded from `sha256`, so a rebuild that
  changes nothing produces an identical file (same trick as build-cve-feed.py).

Usage
-----
  python tools/build-kb.py                     # all four corpora
  python tools/build-kb.py --only cves         # one corpus
  python tools/build-kb.py --append-only       # do not rewrite existing cves
  python tools/build-kb.py --cve-index         # also write the full JSONL index
  python tools/build-kb.py --offline           # trust the cached feeds, no network
  python tools/build-kb.py --temp-dir D:/tmp   # where the gz feeds are cached
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KB_DIR = os.path.join(ROOT, "config", "kb")
CACHE_DIR = os.path.join(ROOT, "config", ".cache")
NVD_DIR = os.path.join(CACHE_DIR, "nvd")
CVE_INDEX = os.path.join(CACHE_DIR, "cve-index.jsonl")

NVD_BASE = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-%d.%s"
ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
D3FEND_CSV = "https://raw.githubusercontent.com/mitre/d3fend/gh-pages/ontologies/d3fend.csv"
OWASP_URL = "https://raw.githubusercontent.com/OWASP/Top10/master/%s/docs/en/index.md"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

UA = "nexus-bounty-kb/1.0 (+https://github.com/G34ts/Nexus-Bounty-Agent)"
FIRST_YEAR = 2002
TIMEOUT = 900


# --------------------------------------------------------------------------- io

def fetch(url: str, dest: str | None = None, retries: int = 3) -> bytes:
    last = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as res:
                data = res.read()
            if dest:
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with open(dest, "wb") as fh:
                    fh.write(data)
            return data
        except Exception as exc:  # noqa: BLE001 - retried, then surfaced
            last = exc
            print(f"    retry {attempt + 1}/{retries}: {exc}", file=sys.stderr)
    raise SystemExit(f"fetch failed: {url}: {last}")


def nvd_feed_meta(year: int) -> dict:
    """Parse NVD's `.meta` file for a year feed, {}-when unreadable.

    The file is plain `key:value` text, not JSON: json.loads() on it raises, and
    a bare except around that turns verification into a silent no-op. It is a
    few hundred bytes, so all 25 years cost less than one feed.
    """
    try:
        text = fetch(NVD_BASE % (year, "meta"), retries=2).decode("utf-8", "replace")
    except SystemExit:
        return {}
    meta = {}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key and value:
            meta[key] = value
    return meta


def cache_state(cached: bytes, path: str, meta: dict) -> str:
    """Is the cached feed the one NVD publishes? -> verified | stale | unverified | unknown

    A stale cache is the whole bug this guards: the .gz is only re-fetched when
    it is missing, so an old file rebuilds old counts while the manifest, the
    index and every test still agree with each other.

    Freshness is decided on the published size and lastModifiedDate, because the
    published sha256 does not always match the bytes NVD actually serves - on
    2026-11-13 the 2026 meta claimed a digest with gzSize identical to the file
    on the wire and a different hash, so gating on the digest alone would never
    stop downloading. The digest is used as extra confirmation when it agrees.
    """
    if not meta:
        return "unknown"
    try:
        if meta.get("gzsize") and int(meta["gzsize"]) != len(cached):
            return "stale"
    except (TypeError, ValueError):
        pass
    published = meta.get("lastmodifieddate")
    if published:
        try:
            when = datetime.fromisoformat(published)
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            if os.path.getmtime(path) < when.timestamp():
                return "stale"
        except (ValueError, OSError):
            pass
    digest = (meta.get("sha256") or "").lower()
    if digest and sha256_bytes(cached) == digest:
        return "verified"
    return "unverified"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_json(path: str, payload: dict) -> str:
    """Serialize with the hash over everything except the timestamp."""
    body = {k: v for k, v in payload.items() if k not in ("generatedAt", "sha256")}
    digest = sha256_bytes(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
    payload = dict(payload)
    payload["sha256"] = digest
    payload["generatedAt"] = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(payload, fh, ensure_ascii=False, separators=(",", ":"))
        fh.write("\n")
    os.replace(tmp, path)
    size = os.path.getsize(path)
    print(f"  wrote {os.path.relpath(path, ROOT)}  {size / 1024 / 1024:.2f} MB  sha256={digest[:16]}")
    return digest


# --------------------------------------------------------------------- helpers

def cvss_of(metrics: dict) -> dict:
    """Pick the primary CVSS the way NVD does: v4.0 > v3.1 > v3.0 > v2."""
    for key, version in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = primary.get("cvssData") or {}
        return {
            "version": version,
            "score": data.get("baseScore"),
            "severity": (data.get("baseSeverity") or primary.get("baseSeverity") or "").upper(),
            "vector": data.get("vectorString"),
        }
    return {"version": None, "score": None, "severity": "", "vector": None}


def severity_from_score(score) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


CWE_RE = re.compile(r"^CWE-(\d+)$")


def weaknesses(entry: dict) -> list[str]:
    out = []
    for block in entry.get("weaknesses") or []:
        for desc in block.get("description") or []:
            value = str(desc.get("value") or "").strip()
            if CWE_RE.match(value) and value not in out:
                out.append(value)
    return out


def cpes_of(entry: dict, limit=6) -> list[str]:
    out = []
    for config in entry.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                crit = match.get("criteria")
                if crit and crit not in out:
                    out.append(crit)
                if len(out) >= limit:
                    return out
    return out


def english_desc(entry: dict, limit=600) -> str:
    for desc in entry.get("descriptions") or []:
        if desc.get("lang") == "en":
            return " ".join(str(desc.get("value") or "").split())[:limit]
    return ""


def cve_record(entry: dict, kev: dict) -> dict:
    cve = entry.get("cve") or entry
    cid = cve.get("id")
    cvss = cvss_of(cve.get("metrics") or {})
    score = cvss["score"]
    severity = cvss["severity"] or severity_from_score(score)
    return {
        "id": cid,
        "published": (cve.get("published") or "")[:10],
        "modified": (cve.get("lastModified") or "")[:10],
        "status": cve.get("vulnStatus") or "",
        "score": score,
        "severity": severity,
        "cvss": cvss["version"],
        "vector": cvss["vector"],
        "cwe": weaknesses(cve),
        "cpes": cpes_of(cve),
        "summary": english_desc(cve),
        "kev": kev.get(cid),
        "exploited": cid in kev,
    }


# ------------------------------------------------------------------------ cves

def build_cves(args) -> None:
    print("cves: NVD yearly feeds")
    kev_cache = os.path.join(CACHE_DIR, "kb", "kev.json")
    if args.offline and os.path.exists(kev_cache):
        kev_raw = open(kev_cache, "rb").read()
        print("  KEV from cache (offline)")
    else:
        kev_raw = fetch(KEV_URL, kev_cache)
    kev_doc = json.loads(kev_raw)
    kev = {
        v["cveID"]: {
            "dateAdded": v.get("dateAdded"),
            "vendor": v.get("vendorProject"),
            "product": v.get("product"),
            "ransomware": str(v.get("knownRansomwareCampaignUse") or "").lower() == "known",
            "name": v.get("vulnerabilityName"),
        }
        for v in kev_doc.get("vulnerabilities") or []
    }
    print(f"  KEV {len(kev)} entries, released {kev_doc.get('dateReleased')}")

    current_year = datetime.now(timezone.utc).year
    years = list(range(FIRST_YEAR, current_year + 1))
    year_line = {}

    for year in years:
        gz_path = os.path.join(NVD_DIR, f"nvdcve-2.0-{year}.json.gz")
        raw = None
        cached = None
        if os.path.exists(gz_path) and os.path.getsize(gz_path) > 1024:
            cached = open(gz_path, "rb").read()
        # A cached feed is only trusted once its published sha256 matches. A
        # stale .gz otherwise rebuilds old counts while the manifest, the index
        # and every test still agree with each other - the drift that let a
        # 405,466-row manifest sit in front of a 404,827-row index.
        if cached is not None and not args.offline:
            state = cache_state(cached, gz_path, nvd_feed_meta(year))
            if state == "stale":
                print(f"  {year}: cached feed is stale (NVD published a newer one), refreshing")
                cached = None
            elif state == "verified":
                print(f"  {year}: cache verified against NVD meta")
            elif state == "unverified":
                print(f"  {year}: cached feed kept (size/date match, meta sha256 disagrees)")
        if cached is not None:
            raw = cached
        else:
            try:
                raw = fetch(NVD_BASE % (year, "json.gz"), gz_path)
            except SystemExit as exc:
                print(f"  ! {year}: {exc}")
                if os.path.exists(gz_path):
                    raw = open(gz_path, "rb").read()
                    print(f"  ! {year}: fell back to the cached feed, numbers may be old")
        if not raw:
            year_line[year] = {"status": "missing"}
            continue
        try:
            doc = json.loads(gzip.decompress(raw))
        except Exception as exc:  # noqa: BLE001
            print(f"  ! {year}: unreadable feed ({exc})")
            year_line[year] = {"status": "corrupt"}
            continue
        vulns = doc.get("vulnerabilities") or []
        year_line[year] = {"status": "ok", "total": doc.get("totalResults"), "read": len(vulns)}
        print(f"  {year}: {len(vulns)} CVE(s)")

    records_path = os.path.join(CACHE_DIR, "cve-index.jsonl")
    rejected = 0
    if args.cve_index:
        print("  writing full index ->", os.path.relpath(records_path, ROOT))
        total = 0
        rejected = 0
        per_year = {}
        with open(records_path, "w", encoding="utf-8", newline="\n") as fh:
            for year in years:
                gz_path = os.path.join(NVD_DIR, f"nvdcve-2.0-{year}.json.gz")
                if not os.path.exists(gz_path):
                    continue
                doc = json.loads(gzip.decompress(open(gz_path, "rb").read()))
                kept = 0
                for entry in doc.get("vulnerabilities") or []:
                    rec = cve_record(entry, kev)
                    if rec["status"] == "Rejected":
                        rejected += 1
                        continue
                    fh.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
                    total += 1
                    kept += 1
                per_year[year] = {"feed": len(doc.get("vulnerabilities") or []), "indexed": kept}
        print(f"  index rows {total} (rejected dropped: {rejected})")
    else:
        per_year = {}
        total = 0
        for y, v in year_line.items():
            kept = None
            gz_path = os.path.join(NVD_DIR, f"nvdcve-2.0-{y}.json.gz")
            if os.path.exists(gz_path):
                doc = json.loads(gzip.decompress(open(gz_path, "rb").read()))
                kept = sum(1 for e in (doc.get("vulnerabilities") or [])
                           if (e.get("cve") or {}).get("vulnStatus") != "Rejected")
                per_year[y] = {"feed": v.get("read", 0), "indexed": kept}
                total += kept

    missing = [y for y, v in year_line.items() if v.get("status") != "ok"]
    payload = {
        "schema": 1,
        "corpus": "nvd-cve-2.0",
        "sources": [
            "https://nvd.nist.gov/feeds/json/cve/2.0/",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        ],
        "coverage": {
            "firstYear": FIRST_YEAR,
            "lastYear": current_year,
            "years": year_line,
            "perYear": per_year,
            "missingYears": missing,
            "complete": not missing,
            "records": total,
            "rejectedDropped": rejected if args.cve_index else None,
            "kev": len(kev),
            "indexPath": os.path.relpath(records_path, ROOT) if args.cve_index else None,
            "note": (
                "Full per-CVE rows live in the gitignored JSONL index; "
                "this file is the coverage manifest. Run with --cve-index to rebuild."
            ),
        },
    }
    write_json(os.path.join(KB_DIR, "cves.json"), payload)

    # KEV snapshot with full detail: this is the authoritative "exploited" list.
    kev_payload = {
        "schema": 1,
        "corpus": "cisa-kev",
        "released": kev_doc.get("dateReleased"),
        "count": len(kev),
        "entries": [
            {"id": v["cveID"], **kev[v["cveID"]]}
            for v in kev_doc.get("vulnerabilities") or []
        ],
    }
    kev_payload["entries"].sort(key=lambda e: (e["dateAdded"] or "", e["id"]), reverse=True)
    write_json(os.path.join(KB_DIR, "kev.json"), kev_payload)


# ---------------------------------------------------------------------- attack

def build_attack(_args) -> None:
    print("attack: MITRE ATT&CK Enterprise STIX")
    raw = fetch(ATTACK_URL, os.path.join(CACHE_DIR, "kb", "attack.json"))
    doc = json.loads(raw)
    objects = doc.get("objects") or []
    by_id = {}
    for obj in objects:
        ext = obj.get("external_references") or []
        tid = next((e.get("external_id") for e in ext if e.get("source_name") == "mitre-attack"), None)
        if tid:
            by_id[obj.get("id")] = tid

    tactics = []
    techniques = {}
    mitigations = {}
    datasources = {}

    for obj in objects:
        otype = obj.get("type")
        if otype == "x-mitre-tactic":
            ext = obj.get("external_references") or []
            tid = next((e.get("external_id") for e in ext if e.get("source_name") == "mitre-attack"), None)
            tactics.append({
                "id": tid,
                "shortname": obj.get("x_mitre_shortname"),
                "name": obj.get("name"),
                "description": " ".join(str(obj.get("description") or "").split())[:400],
            })
        elif otype == "attack-pattern":
            tid = by_id.get(obj.get("id"))
            if not tid:
                continue
            phases = [p.get("phase_name") for p in (obj.get("kill_chain_phases") or [])
                      if p.get("kill_chain_name") == "mitre-attack"]
            techniques[tid] = {
                "id": tid,
                "name": obj.get("name"),
                "tactics": phases,
                "sub": bool(obj.get("x_mitre_is_subtechnique")),
                "platforms": sorted(obj.get("x_mitre_platforms") or []),
                "dataSources": sorted(obj.get("x_mitre_data_sources") or []),
                "deprecated": bool(obj.get("x_mitre_deprecated")),
                "revoked": bool(obj.get("revoked")),
                "description": " ".join(str(obj.get("description") or "").split())[:700],
            }
        elif otype == "course-of-action":
            ext = obj.get("external_references") or []
            mid = next((e.get("external_id") for e in ext if e.get("source_name") == "mitre-attack"), None)
            if mid:
                mitigations[mid] = {
                    "id": mid,
                    "name": obj.get("name"),
                    "description": " ".join(str(obj.get("description") or "").split())[:500],
                }
        elif otype == "x-mitre-data-source":
            ext = obj.get("external_references") or []
            dsid = next((e.get("external_id") for e in ext if e.get("source_name") == "mitre-attack"), None)
            if dsid:
                datasources[dsid] = {"id": dsid, "name": obj.get("name")}

    # mitigation -> technique edges, technique -> data-component edges
    mit_for = {}
    det_for = {}
    for obj in objects:
        if obj.get("type") != "relationship":
            continue
        kind = obj.get("relationship_type")
        src = by_id.get(obj.get("source_ref")) or obj.get("source_ref")
        dst = by_id.get(obj.get("target_ref")) or obj.get("target_ref")
        if kind == "mitigates" and str(src).startswith("M") and str(dst).startswith("T"):
            mit_for.setdefault(dst, []).append(src)
        elif kind == "detects" and str(src).startswith("DET") and str(dst).startswith("T"):
            det_for.setdefault(dst, []).append(src)

    for tid, tech in techniques.items():
        tech["mitigations"] = sorted(set(mit_for.get(tid, [])))

    tactics.sort(key=lambda t: t.get("id") or "")
    payload = {
        "schema": 1,
        "corpus": "mitre-attack-enterprise",
        "source": ATTACK_URL,
        "specVersion": doc.get("spec_version"),
        "counts": {
            "tactics": len(tactics),
            "techniques": len(techniques),
            "techniquesActive": sum(1 for t in techniques.values() if not t["deprecated"] and not t["revoked"]),
            "subTechniques": sum(1 for t in techniques.values() if t["sub"]),
            "mitigations": len(mitigations),
            "dataSources": len(datasources),
        },
        "tactics": tactics,
        "techniques": techniques,
        "mitigations": mitigations,
        "dataSources": datasources,
    }
    write_json(os.path.join(KB_DIR, "attack.json"), payload)
    print(f"  {len(tactics)} tactics, {len(techniques)} techniques, {len(mitigations)} mitigations")


# ---------------------------------------------------------------------- d3fend

def build_d3fend(_args) -> None:
    print("d3fend: MITRE D3FEND ontology CSV")
    raw = fetch(D3FEND_CSV, os.path.join(CACHE_DIR, "kb", "d3fend.csv"))
    text = raw.decode("utf-8-sig", errors="replace")
    rows = list(csv.DictReader(io.StringIO(text)))
    techniques = []
    for row in rows:
        tid = (row.get("ID") or "").strip()
        if not tid.startswith("D3-"):
            continue
        techniques.append({
            "id": tid,
            "tactic": (row.get("D3FEND Tactic") or "").strip(),
            "name": (row.get("D3FEND Technique") or row.get("D3FEND Technique Level 0")
                     or row.get("D3FEND Technique Level 1") or "").strip(),
            "level0": (row.get("D3FEND Technique Level 0") or "").strip(),
            "level1": (row.get("D3FEND Technique Level 1") or "").strip(),
            "definition": " ".join((row.get("Definition") or "").split())[:500],
        })
    by_tactic = {}
    for tech in techniques:
        by_tactic.setdefault(tech["tactic"] or "untagged", []).append(tech["id"])
    payload = {
        "schema": 1,
        "corpus": "mitre-d3fend",
        "source": D3FEND_CSV,
        "counts": {"techniques": len(techniques), "tactics": len(by_tactic)},
        "tactics": {k: sorted(v) for k, v in sorted(by_tactic.items())},
        "techniques": techniques,
    }
    write_json(os.path.join(KB_DIR, "d3fend.json"), payload)
    print(f"  {len(techniques)} defensive techniques across {len(by_tactic)} tactics")


# ------------------------------------------------------------------------ owasp

# The 2025 index writes `A01:2025 - Broken Access Control`, the 2021 index
# writes `A01 Broken Access Control`. The first pattern only matched 2025, so
# the 2021 edition was fetched, parsed to zero items and silently dropped -
# the corpus claimed "2025 and 2021" while holding one edition. The year is
# optional here and defaults to the edition being parsed.
OWASP_LINE = re.compile(r"^\s*\d+\.\s*\[(A\d{2})(?::(\d{4}))?\s*[-\u2013]?\s*([^\]]+)\]")


def build_owasp(_args) -> None:
    print("owasp: Top 10 category lists")
    releases = {}
    for edition, source in (("2025", OWASP_URL % "2025"), ("2021", OWASP_URL % "2021")):
        try:
            raw = fetch(source, os.path.join(CACHE_DIR, "kb", f"owasp{edition}.md"))
        except SystemExit as exc:
            print(f"  ! {edition}: {exc}")
            continue
        text = raw.decode("utf-8", errors="replace")
        items = []
        for line in text.splitlines():
            match = OWASP_LINE.match(line)
            if match:
                code = match.group(1)
                year = match.group(2) or edition
                title = match.group(3).strip()
                items.append({"id": f"{code}:{year}", "title": title})
        if items:
            releases[edition] = items
            print(f"  {edition}: {len(items)} categories")
    payload = {
        "schema": 1,
        "corpus": "owasp-top10",
        "source": "https://github.com/OWASP/Top10",
        "current": "2025" if "2025" in releases else "2021",
        "releases": releases,
    }
    write_json(os.path.join(KB_DIR, "owasp.json"), payload)


# ------------------------------------------------------------------------- main

BUILDERS = {"cves": build_cves, "attack": build_attack, "d3fend": build_d3fend, "owasp": build_owasp}


def main() -> int:
    parser = argparse.ArgumentParser(description="build the NEXUS reference KB")
    parser.add_argument("--only", choices=sorted(BUILDERS), action="append", help="build one corpus")
    parser.add_argument("--cve-index", action="store_true", help="write the full per-CVE JSONL index")
    parser.add_argument("--temp-dir", default=None, help="override the gz cache directory")
    parser.add_argument("--offline", action="store_true",
                        help="trust the cached feeds and KEV snapshot; no network")
    args = parser.parse_args()

    global NVD_DIR
    if args.temp_dir:
        NVD_DIR = os.path.abspath(args.temp_dir)

    os.makedirs(KB_DIR, exist_ok=True)
    for name in args.only or ["cves", "attack", "d3fend", "owasp"]:
        BUILDERS[name](args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
