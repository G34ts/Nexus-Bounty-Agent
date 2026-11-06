#!/usr/bin/env python3
"""
Build config/waf-profile.json from the exported WAF rule sets.

Inputs (operator-supplied exports, not shipped):
  f5-rules-<date>.csv             policy objects  (violations, evasions, protocol checks, sets)
  f5-rules-<date>-signatures.csv  per-signature state (enabled / staging / block)
  Imperva_Rule_Descriptions.xlsx  policy -> rule -> severity / status / action

The output is an inventory, not an opinion: every claim in lib/waf.js's gap
list must point at a rule name or a count that came from here.

  python tools/build-waf-profile.py --f5 <policy.csv> --sigs <signatures.csv> \
      --imperva <rules.xlsx> --out config/waf-profile.json
"""

import argparse
import csv
import json
import os
import re
import sys
import zipfile
from datetime import datetime, timezone
from xml.etree import ElementTree as ET

NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
TRUE = {"true", "1", "yes"}
MAX_STAGING_SAMPLE = 60


def truthy(value):
    return str(value or "").strip().lower() in TRUE


# --------------------------------------------------------------------------- F5
def load_f5(policy_path, sig_path):
    with open(policy_path, encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    with open(sig_path, encoding="utf-8-sig", newline="") as fh:
        sigs = list(csv.DictReader(fh))

    policies = {}
    for row in rows:
        pol = row["policy"]
        entry = policies.setdefault(pol, {
            "name": pol,
            "mode": row.get("policy_mode") or "",
            "active": truthy(row.get("policy_active")),
            "virtualServers": row.get("virtual_servers") or "",
            "disabledProtocolChecks": [],
            "disabledEvasions": [],
            "alertOnlySignatureSets": [],
            "settings": {},
        })
        cat = (row.get("category") or "").strip()

        if cat == "blocking-settings/http-protocols" and not truthy(row.get("enabled")):
            entry["disabledProtocolChecks"].append(row["name"])
        elif cat == "blocking-settings/evasions" and not truthy(row.get("enabled")):
            entry["disabledEvasions"].append(row["name"])
        elif cat == "signature-sets" and not truthy(row.get("block")):
            entry["alertOnlySignatureSets"].append(row["name"])
        elif cat in ("antivirus", "blocking-settings/general", "behavioral-enforcement"):
            try:
                entry["settings"].update(json.loads(row.get("other_settings") or "{}"))
            except json.JSONDecodeError:
                pass

    for pol, entry in policies.items():
        mine = [s for s in sigs if s["policy"] == pol]
        staging = [s for s in mine if truthy(s.get("staging"))]
        enabled = [s for s in mine if truthy(s.get("enabled"))]
        blocking = [s for s in mine if truthy(s.get("block"))]

        by_type = {}
        for s in staging:
            by_type[s["attack_type"]] = by_type.get(s["attack_type"], 0) + 1

        entry["signatures"] = {
            "total": len(mine),
            "enabled": len(enabled),
            "staging": len(staging),
            "blocking": len(blocking),
            "stagingByType": dict(sorted(by_type.items(), key=lambda kv: -kv[1])),
            # A staging policy can hold thousands of signatures; the inventory
            # only needs the risky head of the list plus the totals.
            "stagingSignatures": [
                {
                    "id": s["signature_id"],
                    "name": s["name"],
                    "attackType": s["attack_type"],
                    "risk": s.get("risk") or "",
                    "accuracy": s.get("accuracy") or "",
                }
                for s in sorted(
                    staging,
                    key=lambda s: ({"high": 0, "medium": 1}.get((s.get("risk") or "").lower(), 2),
                                   {"high": 0, "medium": 1}.get((s.get("accuracy") or "").lower(), 2)),
                )[:MAX_STAGING_SAMPLE]
            ],
            "stagingSampleTruncated": len(staging) > MAX_STAGING_SAMPLE,
        }
        entry["settings"].pop("violationReferences", None)
    return {"policies": list(policies.values())}


# ---------------------------------------------------------------------- Imperva
def read_xlsx(path):
    """Minimal reader: first worksheet -> list of rows (strings)."""
    with zipfile.ZipFile(path) as z:
        shared = []
        if "xl/sharedStrings.xml" in z.namelist():
            root = ET.fromstring(z.read("xl/sharedStrings.xml"))
            for si in root.findall(f"{NS}si"):
                shared.append("".join(t.text or "" for t in si.iter(f"{NS}t")))

        sheets = sorted(n for n in z.namelist() if re.match(r"xl/worksheets/sheet\d+\.xml$", n))
        if not sheets:
            raise SystemExit("no worksheet found in workbook")
        root = ET.fromstring(z.read(sheets[0]))

    rows = []
    for row in root.iter(f"{NS}row"):
        cells = {}
        for c in row.findall(f"{NS}c"):
            ref = c.get("r") or ""
            col = re.sub(r"\d+", "", ref)
            kind = c.get("t")
            value = ""
            if kind == "s":
                v = c.find(f"{NS}v")
                if v is not None and v.text is not None:
                    idx = int(v.text)
                    value = shared[idx] if idx < len(shared) else ""
            else:
                v = c.find(f"{NS}v")
                if v is not None:
                    value = v.text or ""
                else:
                    is_ = c.find(f"{NS}is")
                    if is_ is not None:
                        value = "".join(t.text or "" for t in is_.iter(f"{NS}t"))
            cells[col] = value
        rows.append(cells)
    return rows


def load_imperva(path):
    rows = read_xlsx(path)
    if not rows:
        raise SystemExit("empty workbook")

    header = rows[0]
    cols = {name.strip().upper(): col for col, name in header.items() if name}
    need = ["IMPERVA POLICY", "IMPERVA RULE TITLE", "SEVERITY", "STATUS", "ACTION"]
    missing = [n for n in need if n not in cols]
    if missing:
        raise SystemExit(f"unexpected workbook columns, missing: {missing}")

    def get(row, key):
        return (row.get(cols[key]) or "").strip()

    policies = {}
    for row in rows[1:]:
        title = get(row, "IMPERVA RULE TITLE")
        status = get(row, "STATUS").upper()
        if not title or not status:  # note rows / empty spacer rows
            continue
        pol = get(row, "IMPERVA POLICY") or "unassigned"
        entry = policies.setdefault(pol, {"name": pol, "type": "", "rules": []})
        if not entry["type"]:
            # The published template misspells this column; real exports use
            # either spelling, so probe both against the actual header map
            # instead of indexing a header that may not exist.
            for key in ("IMPERVA POLOCY TYPE", "IMPERVA POLICY TYPE"):
                if key in cols:
                    entry["type"] = (row.get(cols[key]) or "").strip()
                    break
        entry["rules"].append({
            "title": title,
            "severity": get(row, "SEVERITY"),
            "status": status,
            "action": (get(row, "ACTION") or "NONE").upper(),
        })

    disabled = []
    totals = {"rules": 0, "enabled": 0, "disabled": 0, "blocking": 0, "detectOnly": 0}
    for pol, entry in policies.items():
        for rule in entry["rules"]:
            totals["rules"] += 1
            if rule["status"] == "DISABLED":
                totals["disabled"] += 1
                disabled.append({"policy": pol, **rule})
            else:
                totals["enabled"] += 1
                if rule["action"] == "BLOCK":
                    totals["blocking"] += 1
                else:
                    totals["detectOnly"] += 1
    return {"policies": list(policies.values()), "disabledRules": disabled, "totals": totals}


# ------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--f5", required=True)
    ap.add_argument("--sigs", required=True)
    ap.add_argument("--imperva", required=True)
    ap.add_argument("--out", default="config/waf-profile.json")
    args = ap.parse_args()

    profile = {
        # Provenance marker. tools/make-waf-fixture.py sets NEXUS_WAF_SYNTHETIC=1
        # so a fixture can never be presented as customer evidence.
        "synthetic": os.environ.get("NEXUS_WAF_SYNTHETIC") == "1",
        "generatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sources": {
            "f5Policy": args.f5.replace("\\", "/").split("/")[-1],
            "f5Signatures": args.sigs.replace("\\", "/").split("/")[-1],
            "imperva": args.imperva.replace("\\", "/").split("/")[-1],
        },
        "f5": load_f5(args.f5, args.sigs),
        "imperva": load_imperva(args.imperva),
    }

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(profile, fh, indent=2)
        fh.write("\n")

    f5 = profile["f5"]["policies"]
    im = profile["imperva"]
    print(f"wrote {args.out}")
    print(f"  F5 policies   : {len(f5)}  signatures: {sum(p['signatures']['total'] for p in f5)}")
    for p in f5:
        s = p["signatures"]
        print(f"    {p['name']:45} {s['total']:5} sigs · {s['staging']:4} staging · {s['blocking']:5} blocking")
    print(f"  Imperva rules : {im['totals']['rules']}  disabled: {im['totals']['disabled']}  blocking: {im['totals']['blocking']}")


if __name__ == "__main__":
    sys.exit(main())