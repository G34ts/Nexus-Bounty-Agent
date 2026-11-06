#!/usr/bin/env python3
"""
Generate SYNTHETIC WAF exports so the coverage model can be developed and
tested without a customer export.

This does NOT produce evidence. Every number here is invented. It exists so
`tools/build-waf-profile.py` and `tests/waf-test.js` can run in a fresh clone;
before an engagement you replace the generated files with the real F5 CSV /
signature CSV / Imperva XLSX and rebuild.

  python tools/make-waf-fixture.py --out fixtures/waf
  python tools/build-waf-profile.py \
      --f5       fixtures/waf/f5-rules.csv \
      --sigs     fixtures/waf/f5-rules-signatures.csv \
      --imperva  fixtures/waf/Imperva_Rule_Descriptions.xlsx \
      --out      config/waf-profile.json

The generated profile is written with a "synthetic": true marker that
lib/waf.js surfaces, so a fixture profile can never be mistaken for evidence.
"""

import argparse
import csv
import os
import zipfile
from xml.sax.saxutils import escape

F5_POLICIES = [
    # name, mode, active, virtual_servers, staging_target, blocking_target
    ("/Common/WAF_PUBLIC_EDGE", "blocking", True, "/Common/vs_public_443", 44, 900),
    ("/Common/WAF_PARTNER_API", "blocking", True, "/Common/vs_partner_8443", 31, 640),
    ("/Common/WAF_LEGACY_MONITOR", "transparent", True, "/Common/vs_legacy_80", 12, 0),
]

DISABLED_PROTOCOLS = [
    "POST with chunked encoding",
    "HTTP/2 to HTTP/1.1 downgrade",
    "Request with both Content-Length and Transfer-Encoding",
]

DISABLED_EVASIONS = [
    "Apache whitespace",
    "IIS Unicode codepoints",
    "Bare LF response splitting",
    "Multiple decoding of percent-encoded characters",
]

ALERT_ONLY_SETS = [
    "Generic Detection Signatures (High Accuracy)",
    "Server Side Request Forgery Signatures",
]

ATTACK_TYPES = [
    "Remote Command Execution",
    "SQL Injection",
    "Cross Site Scripting",
    "Path Traversal",
    "Server Side Request Forgery",
    "Deserialization",
    "LDAP Injection",
    "XML External Entity",
]

RISKS = ["high", "medium", "low"]
ACCURACY = ["high", "medium", "low"]


def write_f5_policy_csv(path):
    rows = []
    for name, mode, active, vs, _staging, _blocking in F5_POLICIES:
        for check in DISABLED_PROTOCOLS:
            rows.append({
                "policy": name, "policy_mode": mode,
                "policy_active": "true" if active else "false",
                "virtual_servers": vs,
                "category": "blocking-settings/http-protocols",
                "name": check, "enabled": "false", "block": "", "other_settings": "",
            })
        for check in DISABLED_EVASIONS:
            rows.append({
                "policy": name, "policy_mode": mode,
                "policy_active": "true" if active else "false",
                "virtual_servers": vs,
                "category": "blocking-settings/evasions",
                "name": check, "enabled": "false", "block": "", "other_settings": "",
            })
        for sset in ALERT_ONLY_SETS:
            rows.append({
                "policy": name, "policy_mode": mode,
                "policy_active": "true" if active else "false",
                "virtual_servers": vs,
                "category": "signature-sets",
                "name": sset, "enabled": "true", "block": "false", "other_settings": "",
            })
        rows.append({
            "policy": name, "policy_mode": mode,
            "policy_active": "true" if active else "false",
            "virtual_servers": vs,
            "category": "antivirus",
            "name": "Antivirus enforcement",
            "enabled": "true", "block": "true",
            "other_settings": '{"avEnforcement": "disabled"}',
        })

    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=[
            "policy", "policy_mode", "policy_active", "virtual_servers",
            "category", "name", "enabled", "block", "other_settings",
        ])
        w.writeheader()
        w.writerows(rows)


def write_f5_signature_csv(path):
    rows = []
    for name, _mode, _active, _vs, staging_target, blocking_target in F5_POLICIES:
        for i in range(staging_target):
            attack = ATTACK_TYPES[i % len(ATTACK_TYPES)]
            rows.append({
                "policy": name,
                "signature_id": "20000%03d" % (i + 1),
                "name": "%s signature %03d" % (attack, i + 1),
                "attack_type": attack,
                "risk": RISKS[i % len(RISKS)],
                "accuracy": ACCURACY[i % len(ACCURACY)],
                "enabled": "true",
                "staging": "true",
                "block": "false",
            })
        for i in range(blocking_target):
            attack = ATTACK_TYPES[i % len(ATTACK_TYPES)]
            rows.append({
                "policy": name,
                "signature_id": "30000%03d" % (i + 1),
                "name": "%s blocking signature %04d" % (attack, i + 1),
                "attack_type": attack,
                "risk": RISKS[i % len(RISKS)],
                "accuracy": ACCURACY[i % len(ACCURACY)],
                "enabled": "true",
                "staging": "false",
                "block": "true",
            })

    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=[
            "policy", "signature_id", "name", "attack_type",
            "risk", "accuracy", "enabled", "staging", "block",
        ])
        w.writeheader()
        w.writerows(rows)


# ---------------------------------------------------------------- xlsx writer
def col_letter(index):
    """0 -> A, 25 -> Z, 26 -> AA"""
    out = ""
    index += 1
    while index:
        index, rem = divmod(index - 1, 26)
        out = chr(65 + rem) + out
    return out


def write_xlsx(path, header, rows):
    """Minimal single-sheet .xlsx: inline strings only, no sharedStrings."""
    def cell(ref, value):
        return '<c r="%s" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>' % (
            ref, escape(str(value)),
        )

    sheet_rows = []
    all_rows = [header] + rows
    for r_i, values in enumerate(all_rows, start=1):
        cells = "".join(cell("%s%d" % (col_letter(c_i), r_i), v) for c_i, v in enumerate(values))
        sheet_rows.append('<row r="%d">%s</row>' % (r_i, cells))

    sheet = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData>%s</sheetData></worksheet>" % "".join(sheet_rows)
    )

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Rules" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    workbook_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )

    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", content_types)
        z.writestr("_rels/.rels", root_rels)
        z.writestr("xl/workbook.xml", workbook)
        z.writestr("xl/_rels/workbook.xml.rels", workbook_rels)
        z.writestr("xl/worksheets/sheet1.xml", sheet)


IMPERVA_RULES = [
    # policy, policy type, title, severity, status, action
    ("Public-Web", "Reverse Proxy", "SQL Injection - generic", "Critical", "ENABLED", "BLOCK"),
    ("Public-Web", "Reverse Proxy", "SQL Injection in cookies", "High", "DISABLED", "NONE"),
    ("Public-Web", "Reverse Proxy", "Cross Site Scripting - reflected", "High", "ENABLED", "BLOCK"),
    ("Public-Web", "Reverse Proxy", "Cross Site Scripting - DOM", "Medium", "DISABLED", "NONE"),
    ("Public-Web", "Reverse Proxy", "Command injection in headers", "Critical", "ENABLED", "BLOCK"),
    ("Public-Web", "Reverse Proxy", "Path traversal (encoded)", "High", "DISABLED", "NONE"),
    ("Public-Web", "Reverse Proxy", "Known scanners", "Low", "ENABLED", "NONE"),
    ("Public-Web", "Reverse Proxy", "HTTP response splitting", "Medium", "DISABLED", "NONE"),
    ("Partner-API", "Reverse Proxy", "JSON body parser attack", "High", "ENABLED", "BLOCK"),
    ("Partner-API", "Reverse Proxy", "XXE in SOAP envelope", "Critical", "DISABLED", "NONE"),
    ("Partner-API", "Reverse Proxy", "SSRF to metadata endpoint", "Critical", "ENABLED", "NONE"),
    ("Partner-API", "Reverse Proxy", "Deserialization - Java", "Critical", "DISABLED", "NONE"),
    ("Partner-API", "Reverse Proxy", "Rate limit bypass", "Medium", "ENABLED", "BLOCK"),
]


def write_imperva_xlsx(path):
    header = ["Imperva Policy", "Imperva Policy Type", "Imperva Rule Title",
              "Severity", "Status", "Action"]
    rows = [[p, t, title, sev, status, action] for p, t, title, sev, status, action in IMPERVA_RULES]
    write_xlsx(path, header, rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="fixtures/waf", help="output directory")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    policy = os.path.join(args.out, "f5-rules.csv")
    sigs = os.path.join(args.out, "f5-rules-signatures.csv")
    imperva = os.path.join(args.out, "Imperva_Rule_Descriptions.xlsx")

    write_f5_policy_csv(policy)
    write_f5_signature_csv(sigs)
    write_imperva_xlsx(imperva)

    print("wrote synthetic fixtures (NOT evidence):")
    for p in (policy, sigs, imperva):
        print("  %s  %d bytes" % (p, os.path.getsize(p)))
    print("\nbuild with:")
    print("  python tools/build-waf-profile.py --f5 %s --sigs %s --imperva %s --out config/waf-profile.json"
          % (policy, sigs, imperva))


if __name__ == "__main__":
    raise SystemExit(main())