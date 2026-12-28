#!/usr/bin/env python3
"""VGS-004 compliance gate: schema + cross-reference + README + link checks.

Usage: python scripts/validate_vgs004.py [repo_root]
Exit code 0 = pass, 1 = fail.
"""
import json
import re
import sys
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "veklom.schema.json"
README_SECTIONS = [
    "01. Corporate & Product Identity", "02. Executive Overview", "03. Problem, Solution & Differentiation",
    "04. Capabilities & Maturity", "05. System Architecture", "06. Product Boundaries & Limitations",
    "07. System Requirements", "08. Installation & Downloads", "09. Reproducibility & Evidence",
    "10. Security & Privacy", "11. Intellectual Property & Ownership", "12. Licensing",
    "13. Commercial Applications", "14. Machine Discovery & Integration", "15. Search & AI Discovery",
    "16. Release & Governance", "17. Roadmap", "18. Support & Contributions",
    "19. Federal Incorporation Disclaimer", "20. Legal Notices", "21. Corporate Footer",
]
SECRET_PATTERNS = [r"-----BEGIN [A-Z ]*PRIVATE KEY-----", r"AKIA[0-9A-Z]{16}", r"ghp_[A-Za-z0-9]{36}", r"sk-[A-Za-z0-9]{32,}"]


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    errors = []

    manifest_file = root / "veklom.yaml"
    if not manifest_file.exists():
        print("FAIL: veklom.yaml missing")
        return 1
    raw = manifest_file.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)

    # 1. JSON Schema
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    for e in sorted(Draft202012Validator(schema).iter_errors(data), key=lambda e: list(e.path)):
        errors.append(f"schema: {'/'.join(map(str, e.path)) or '<root>'}: {e.message}")

    # 2. No unsupported VERIFIED labels / evidence cross references
    evidence = {e["id"]: e for e in data.get("verification", {}).get("evidence", [])}
    for cap in data.get("capabilities", {}).get("entries", []):
        for eid in cap.get("evidence_ids", []):
            if eid not in evidence:
                errors.append(f"claims: {cap['id']} references unknown evidence {eid}")
        if cap.get("status") == "VERIFIED":
            ok = [evidence[i] for i in cap.get("evidence_ids", []) if i in evidence and evidence[i].get("status") != "PENDING"]
            if not ok:
                errors.append(f"claims: {cap['id']} is VERIFIED without non-pending evidence")
    if data.get("product", {}).get("development_status") == "VERIFIED" and data["verification"].get("overall_status") == "PENDING":
        errors.append("claims: product VERIFIED while overall verification is PENDING")

    # 3. Required documents exist (reported as errors only when publication is approved)
    missing = [d for d in data.get("governance", {}).get("required_documents", []) if not (root / d).exists()]
    if missing:
        msg = f"docs: missing required documents: {', '.join(missing)}"
        if data.get("manifest", {}).get("approved_for_publication"):
            errors.append(msg)
        else:
            print(f"WARN: {msg} (draft)")

    # 4. README sections + internal links
    readme = (root / "README.md").read_text(encoding="utf-8") if (root / "README.md").exists() else ""
    if not readme:
        errors.append("readme: README.md missing")
    for s in README_SECTIONS:
        if f"# {s}" not in readme:
            errors.append(f"readme: missing section '{s}'")
    for target in re.findall(r"\]\((\./[^)#\s]+)", readme):
        if not (root / target).exists():
            msg = f"links: README links to missing file {target}"
            if data.get("manifest", {}).get("approved_for_publication"):
                errors.append(msg)
            else:
                print(f"WARN: {msg} (draft)")

    # 5. Secret scan of public manifest
    for pat in SECRET_PATTERNS:
        if re.search(pat, raw):
            errors.append(f"security: possible secret in veklom.yaml matching {pat}")

    if errors:
        print("VGS-004 compliance gate: FAIL")
        for e in errors:
            print(" -", e)
        return 1
    print("VGS-004 compliance gate: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
