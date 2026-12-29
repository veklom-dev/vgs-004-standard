#!/usr/bin/env python3
"""VGS-004 Corporate Release Gate v1.0 compliance validator.

Usage:
  python scripts/validate_vgs004.py [repo_root] [--json] [--strict] [--allow-unassessed] [--schema PATH]

Mandatory Release Decisions:
  - PASS:             Valid manifest, zero HOLD triggers, zero warnings.
  - CONDITIONAL_PASS: Valid manifest, zero HOLD triggers, one or more non-blocking warnings/open gates.
  - HOLD:             One or more Automatic HOLD triggers fired (or invalid schema).
  - NOT_ASSESSED:     No veklom.yaml manifest present and no Automatic HOLD secret/PII trigger hit.

Exit codes:
  - 0: PASS or CONDITIONAL_PASS (unless --strict, which fails CONDITIONAL_PASS),
       or NOT_ASSESSED when --allow-unassessed is set.
  - 1: HOLD, or NOT_ASSESSED (default), or CONDITIONAL_PASS with --strict.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

STANDARD_ID = "VGS-004"
GATE_VERSION = "1.1.0"
DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "veklom.schema.json"

EXTENSION_IDS = (
    "VGS-004-IP",
    "VGS-004-SEC",
    "VGS-004-EVD",
    "VGS-004-REL",
    "VGS-004-CORP",
    "VGS-004-DISC",
    "VGS-004-SBOM",
)

README_SECTIONS = [
    "01. Corporate & Product Identity",
    "02. Executive Overview",
    "03. Problem, Solution & Differentiation",
    "04. Capabilities & Maturity",
    "05. System Architecture",
    "06. Product Boundaries & Limitations",
    "07. System Requirements",
    "08. Installation & Downloads",
    "09. Reproducibility & Evidence",
    "10. Security & Privacy",
    "11. Intellectual Property & Ownership",
    "12. Licensing",
    "13. Commercial Applications",
    "14. Machine Discovery & Integration",
    "15. Search & AI Discovery",
    "16. Release & Governance",
    "17. Roadmap",
    "18. Support & Contributions",
    "19. Federal Incorporation Disclaimer",
    "20. Legal Notices",
    "21. Corporate Footer",
]

# Patterns are checked against manifest and README without ever echoing matched values.
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN_CLASSIC", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("GITHUB_TOKEN_FINE_GRAINED", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("STRIPE_LIVE_KEY", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("STRIPE_TEST_KEY", re.compile(r"\bsk_test_[A-Za-z0-9]{16,}\b")),
    ("API_SECRET_SK", re.compile(r"\bsk-[A-Za-z0-9]{32,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIzaSy[A-Za-z0-9_-]{33}\b")),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b")),
    ("CDP_SECRET_ASSIGNMENT", re.compile(r"CDP_API_KEY_SECRET\s*[:=]\s*['\"]?[A-Za-z0-9+/=_-]{20,}")),
)

# Public PII/identifier leak format checks (no real values embedded in this validator).
PUBLIC_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("CRA_BUSINESS_NUMBER", re.compile(r"\b\d{9}\s*RC\d{4}\b")),
)

# Hardware and regulatory certification claims requiring matching non-pending evidence.
RESTRICTED_CLAIM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("FIPS_140_3_CERTIFIED", re.compile(r"\bFIPS[\s-]?140[\s-]?3\s+certified\b", re.IGNORECASE)),
    ("FIPS_140_2_CERTIFIED", re.compile(r"\bFIPS[\s-]?140[\s-]?2\s+certified\b", re.IGNORECASE)),
    ("SOC2_CERTIFIED", re.compile(r"\bSOC\s?2(?:\s+Type\s+(?:I|II|1|2))?\s+certified\b", re.IGNORECASE)),
    ("ISO_27001_CERTIFIED", re.compile(r"\bISO[\s/-]?27001\s+certified\b", re.IGNORECASE)),
    ("COMMON_CRITERIA_CERTIFIED", re.compile(r"\bCommon\s+Criteria\s+certified\b", re.IGNORECASE)),
    ("LEAN4_COMPLETE", re.compile(r"\bLean\s?4\s+complete\b", re.IGNORECASE)),
    ("LEAN4_FORMALLY_VERIFIED", re.compile(r"\bformally\s+verified\s+in\s+Lean\s?4\b", re.IGNORECASE)),
    ("BARE_METAL_VERIFIED", re.compile(r"\bbare[\s-]metal\s+verified\b", re.IGNORECASE)),
    ("TPM_ATTESTED", re.compile(r"\bTPM[\s-]attested\b", re.IGNORECASE)),
    ("PKU_VERIFIED", re.compile(r"\bPKU\s+verified\b", re.IGNORECASE)),
    ("HSM_CERTIFIED", re.compile(r"\bHSM\s+certified\b", re.IGNORECASE)),
)

NEGATION_PREFIX = re.compile(
    r"(?:\bnot\b|\bno\b|\bnever\b|\bnone\b|\bwithout\b|\bnon-|\bunverified\b|\bpending\b|"
    r"\bopen\b|\bdoes\s+not\s+claim\b|\bdo\s+not\s+claim\b|\bnot\s+claiming\b|"
    r"\bawaiting\b|\bprohibited\b|\bunsupported\b|\bexamples?\s*[:(]|\be\.g\.|"
    r"\btriggers?\b|\bdetect(?:s|ed|ing)?\b|\bpattern\b)",
    re.IGNORECASE,
)

INVALID_LICENSE_STATUSES = {"", "NONE", "UNKNOWN", "UNSPECIFIED", "TBD", "N/A", "NULL"}
NON_PENDING_EVIDENCE_STATUSES = {
    "DEVELOPER_REPORTED",
    "VERIFIED_LOCAL",
    "VERIFIED_CI",
    "VERIFIED_CLEAN_HOST",
    "CI_VERIFIED",
    "INDEPENDENTLY_REPRODUCED",
}
STRONG_CLAIM_EVIDENCE_STATUSES = {
    "CI_VERIFIED",
    "VERIFIED_CI",
    "VERIFIED_CLEAN_HOST",
    "INDEPENDENTLY_REPRODUCED",
}


def strip_fenced_code_blocks(text: str) -> str:
    """Replace fenced code blocks with blank lines to avoid flagging schema examples."""
    lines = text.splitlines()
    out: list[str] = []
    in_fence = False
    for line in lines:
        if re.match(r"^\s*```", line):
            in_fence = not in_fence
            out.append("")
        elif in_fence:
            out.append("")
        else:
            out.append(line)
    return "\n".join(out)


def find_secret_hits(text: str, rel_path: str) -> list[dict[str, str]]:
    """Scan text for secret patterns. Never returns the matched secret value."""
    hits: list[dict[str, str]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for pattern_name, regex in SECRET_PATTERNS:
            if regex.search(line):
                hits.append({
                    "code": "HOLD_SECRET_PATTERN",
                    "severity": "HOLD",
                    "control": "VGS-004-SEC",
                    "location": f"{rel_path}:{line_no}",
                    "pattern": pattern_name,
                    "message": f"Possible secret pattern ({pattern_name}) detected at {rel_path}:{line_no} (value redacted).",
                    "remediation": "Remove the credential from repository files, rotate it immediately, and review git history.",
                })
    return hits


def find_pii_hits(text: str, rel_path: str) -> list[dict[str, str]]:
    """Scan public text for restricted corporate/personal identifier formats."""
    hits: list[dict[str, str]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for pattern_name, regex in PUBLIC_PII_PATTERNS:
            if regex.search(line):
                hits.append({
                    "code": "HOLD_PUBLIC_PII_PATTERN",
                    "severity": "HOLD",
                    "control": "VGS-004-CORP",
                    "location": f"{rel_path}:{line_no}",
                    "pattern": pattern_name,
                    "message": f"Restricted identifier format ({pattern_name}) detected in public file {rel_path}:{line_no} (value redacted).",
                    "remediation": "Move non-public corporate tax identifiers and personal addresses to private corporate records.",
                })
    return hits


def find_unsupported_text_claims(
    text: str,
    rel_path: str,
    evidence_map: dict[str, dict[str, Any]],
) -> list[dict[str, str]]:
    """Detect positive hardware/certification claims lacking strong matching evidence."""
    hits: list[dict[str, str]] = []
    cleaned = strip_fenced_code_blocks(text)
    strong_evidence_text = " ".join(
        json.dumps(ev)
        for ev in evidence_map.values()
        if ev.get("status") in STRONG_CLAIM_EVIDENCE_STATUSES
    ).lower()

    for line_no, line in enumerate(cleaned.splitlines(), start=1):
        for claim_code, regex in RESTRICTED_CLAIM_PATTERNS:
            for match in regex.finditer(line):
                start = max(0, match.start() - 60)
                prefix = line[start:match.start()]
                if NEGATION_PREFIX.search(prefix):
                    continue
                claim_token = match.group(0).lower()
                # Check whether a strong evidence entry substantiates this exact claim keyword.
                key_hint = claim_code.split("_")[0].lower()
                if strong_evidence_text and (claim_token in strong_evidence_text or key_hint in strong_evidence_text):
                    continue
                hits.append({
                    "code": "HOLD_UNSUPPORTED_CLAIM",
                    "severity": "HOLD",
                    "control": "VGS-004-EVD",
                    "location": f"{rel_path}:{line_no}",
                    "pattern": claim_code,
                    "message": f"Unsupported hardware/certification claim ({claim_code}) at {rel_path}:{line_no} without matching CI/clean-host/independent evidence.",
                    "remediation": "Downgrade the claim to an explicit OPEN_GATE / planned item or attach strong matching evidence (CI_VERIFIED / VERIFIED_CLEAN_HOST / INDEPENDENTLY_REPRODUCED).",
                })
    return hits


SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
SHELL_CMD_PREFIX_RE = re.compile(
    r"^(?:npm|npx|node|python|python3|pytest|cargo|go|git|bash|sh|powershell|pwsh|curl|make|vitest|jest|tsc|eslint)\s",
    re.IGNORECASE,
)


def compute_sha256(path: Path, line_ending_mode: str = "raw") -> str:
    data = path.read_bytes()
    if line_ending_mode == "lf":
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest().lower()


def verify_jsonl_ledger_chain(path: Path, expected_head_hash: str) -> dict[str, Any]:
    """Verify append-only JSONL ledger prevHash chain continuity and head hash presence.

    Note: Checks predecessor linkage (prevHash[i] == hash[i-1]) and head hash match.
    Reports per_block_recompute as 'EXTERNAL_OR_CUSTOM' when block hash formulas are not
    declared inside the JSONL record itself.
    """
    lines = [ln.strip() for ln in path.read_text(encoding="utf-8-sig").splitlines() if ln.strip()]
    if not lines:
        return {"ok": False, "reason": "EMPTY_LEDGER", "blocks": 0}
    prev_seen: str | None = None
    last_hash: str | None = None
    broken_at: int | None = None
    for idx, raw in enumerate(lines):
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            return {"ok": False, "reason": f"INVALID_JSON_LINE_{idx + 1}", "blocks": idx}
        if not isinstance(obj, dict):
            return {"ok": False, "reason": f"NON_OBJECT_LINE_{idx + 1}", "blocks": idx}
        blk_hash = str(obj.get("hash") or obj.get("self_hash") or obj.get("digest") or "").strip().lower()
        blk_prev = obj.get("prevHash") if "prevHash" in obj else obj.get("prev_hash")
        blk_prev_norm = str(blk_prev).strip().lower() if blk_prev is not None else None
        if idx > 0 and prev_seen is not None and blk_prev_norm is not None and blk_prev_norm != prev_seen:
            broken_at = idx
            break
        if blk_hash:
            prev_seen = blk_hash
            last_hash = blk_hash
    if broken_at is not None:
        return {"ok": False, "reason": f"PREV_HASH_BROKEN_AT_{broken_at}", "blocks": len(lines)}
    if last_hash != expected_head_hash.lower():
        return {
            "ok": False,
            "reason": f"HEAD_HASH_MISMATCH_GOT_{last_hash[:12] if last_hash else 'NONE'}",
            "blocks": len(lines),
            "observed_head": last_hash,
        }
    return {
        "ok": True,
        "blocks": len(lines),
        "observed_head": last_hash,
        "chain_continuity": "VERIFIED",
        "per_block_recompute": "NOT_DECLARED_IN_RECORD",
    }


def is_local_artifact_ref(ref: str) -> bool:
    """Return True if ref looks like a local relative file path (not URL or shell command)."""
    val = ref.strip()
    if not val:
        return False
    low = val.lower()
    if low.startswith(("http://", "https://", "mailto:", "ftp://", "ssh://", "git://")):
        return False
    if SHELL_CMD_PREFIX_RE.match(val):
        return False
    if any(ch in val for ch in ("|", "`", ";", "\n", "\r", "$(")):
        return False
    if " " in val and not val.endswith((".json", ".md", ".txt", ".jsonl", ".yaml", ".yml", ".ts", ".mjs", ".js", ".py", ".rs", ".toml", ".log", ".csv")):
        return False
    return True


def verify_evidence_authenticity(
    root: Path,
    evidence_list: list[Any],
) -> tuple[list[dict[str, str]], list[dict[str, str]], list[dict[str, Any]]]:
    """Verify local evidence artifacts (existence + SHA-256) and git source_commit authenticity."""
    holds: list[dict[str, str]] = []
    warns: list[dict[str, str]] = []
    records: list[dict[str, Any]] = []

    is_git_repo = (root / ".git").exists()
    head_sha: str | None = None
    if is_git_repo:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            head_sha = proc.stdout.strip().lower()

    for ev in evidence_list:
        if not isinstance(ev, dict):
            continue
        eid = str(ev.get("id", "<unknown>"))
        status_norm = str(ev.get("status", "")).strip().upper()
        is_non_pending = status_norm not in {"", "PENDING", "OPEN_GATE"}

        rec: dict[str, Any] = {
            "id": eid,
            "status": status_norm or None,
            "artifact_check": "SKIPPED",
            "hash_check": "SKIPPED",
            "commit_check": "SKIPPED",
        }

        # 1. Artifact SHA-256 format check when non-PENDING
        raw_hash = ev.get("artifact_sha256")
        expected_hash: str | None = None
        if raw_hash is not None and str(raw_hash).strip() != "":
            h_str = str(raw_hash).strip().lower()
            if is_non_pending and not SHA256_RE.match(h_str):
                rec["hash_check"] = "INVALID_FORMAT"
                holds.append(make_hold(
                    "HOLD_EVIDENCE_HASH_INVALID",
                    "VGS-004-EVD",
                    f"Evidence {eid} has malformed/truncated artifact_sha256 (expected 64 hex chars).",
                    "Compute and record the full 64-character SHA-256 hex digest or set artifact_sha256 to null if unavailable.",
                    f"veklom.yaml:{eid}",
                ))
            elif SHA256_RE.match(h_str):
                expected_hash = h_str

        # 2. Local artifact existence & SHA-256 disk check when non-PENDING
        raw_ref = ev.get("artifact_path") if ev.get("artifact_path") not in (None, "") else ev.get("artifact_url")
        if is_non_pending and isinstance(raw_ref, str) and is_local_artifact_ref(raw_ref):
            clean_ref = raw_ref.strip().split("#", 1)[0].split("?", 1)[0].replace("\\", "/")
            if clean_ref.startswith("./"):
                clean_ref = clean_ref[2:]
            target = (root / clean_ref).resolve()
            try:
                in_repo = target.is_relative_to(root)
            except AttributeError:
                in_repo = str(target).startswith(str(root))
            if not in_repo or not target.exists() or not target.is_file():
                rec["artifact_check"] = "MISSING"
                holds.append(make_hold(
                    "HOLD_EVIDENCE_ARTIFACT_MISSING",
                    "VGS-004-EVD",
                    f"Evidence {eid} references missing local artifact '{clean_ref}'.",
                    "Commit/restore the referenced artifact inside the repository or downgrade the evidence status to PENDING.",
                    f"veklom.yaml:{eid}",
                ))
            else:
                rec["artifact_check"] = "EXISTS"
                le_mode = str(ev.get("line_ending_mode") or "raw").strip().lower()
                if le_mode not in {"raw", "lf"}:
                    le_mode = "raw"
                rec["line_ending_mode"] = le_mode
                if expected_hash is not None:
                    actual_hash = compute_sha256(target, line_ending_mode=le_mode)
                    rec["actual_sha256"] = actual_hash
                    if actual_hash != expected_hash:
                        rec["hash_check"] = "MISMATCH"
                        holds.append(make_hold(
                            "HOLD_EVIDENCE_HASH_MISMATCH",
                            "VGS-004-EVD",
                            f"Evidence {eid} artifact '{clean_ref}' SHA-256 mismatch (expected {expected_hash[:12]}..., got {actual_hash[:12]}...).",
                            "Investigate artifact tampering or regenerate the receipt hash after verifying the artifact contents.",
                            f"veklom.yaml:{eid}",
                        ))
                    else:
                        rec["hash_check"] = "MATCH"

                # v1.1: Optional internal payload_receipt_sha256 check (separate from whole-file hash)
                raw_payload_hash = ev.get("payload_receipt_sha256")
                if raw_payload_hash is not None and str(raw_payload_hash).strip() != "":
                    ph_str = str(raw_payload_hash).strip().lower()
                    if not SHA256_RE.match(ph_str):
                        rec["payload_hash_check"] = "INVALID_FORMAT"
                        holds.append(make_hold(
                            "HOLD_EVIDENCE_PAYLOAD_HASH_MISMATCH",
                            "VGS-004-EVD",
                            f"Evidence {eid} has malformed payload_receipt_sha256 (expected 64 hex chars).",
                            "Record the exact 64-character internal receiptSha256 / receipt_sha256 digest.",
                            f"veklom.yaml:{eid}",
                        ))
                    else:
                        try:
                            parsed_json = json.loads(target.read_text(encoding="utf-8-sig"))
                        except Exception:
                            parsed_json = None
                        obs_payload = None
                        if isinstance(parsed_json, dict):
                            for k in ("receiptSha256", "receipt_sha256", "payloadReceiptSha256"):
                                if isinstance(parsed_json.get(k), str) and parsed_json[k].strip():
                                    obs_payload = parsed_json[k].strip().lower()
                                    break
                        if obs_payload != ph_str:
                            rec["payload_hash_check"] = "MISMATCH"
                            holds.append(make_hold(
                                "HOLD_EVIDENCE_PAYLOAD_HASH_MISMATCH",
                                "VGS-004-EVD",
                                f"Evidence {eid} internal payload_receipt_sha256 mismatch in '{clean_ref}' (expected {ph_str[:12]}..., got {(obs_payload or 'MISSING')[:12]}...).",
                                "Verify the internal receiptSha256 / receipt_sha256 field matches the manifest without conflating it with whole-file artifact_sha256.",
                                f"veklom.yaml:{eid}",
                            ))
                        else:
                            rec["payload_hash_check"] = "MATCH"

                # v1.1: Optional append-only JSONL ledger_head_hash continuity check
                raw_ledger_head = ev.get("ledger_head_hash")
                if raw_ledger_head is not None and str(raw_ledger_head).strip() != "":
                    lh_str = str(raw_ledger_head).strip().lower()
                    if not SHA256_RE.match(lh_str):
                        rec["ledger_chain_check"] = "INVALID_FORMAT"
                        holds.append(make_hold(
                            "HOLD_EVIDENCE_LEDGER_CHAIN_INVALID",
                            "VGS-004-EVD",
                            f"Evidence {eid} has malformed ledger_head_hash (expected 64 hex chars).",
                            "Record the exact 64-character ledger head hash from the immutable snapshot.",
                            f"veklom.yaml:{eid}",
                        ))
                    else:
                        chain_res = verify_jsonl_ledger_chain(target, lh_str)
                        rec["ledger_chain_check"] = "MATCH" if chain_res["ok"] else "INVALID"
                        rec["ledger_chain_detail"] = chain_res
                        if not chain_res["ok"]:
                            holds.append(make_hold(
                                "HOLD_EVIDENCE_LEDGER_CHAIN_INVALID",
                                "VGS-004-EVD",
                                f"Evidence {eid} JSONL ledger '{clean_ref}' chain check failed ({chain_res.get('reason')}).",
                                "Snapshot the immutable ledger fixture separately from live mutable runtime logs and verify prevHash links.",
                                f"veklom.yaml:{eid}",
                            ))

        # 3. Git source_commit authenticity check
        raw_commit = ev.get("source_commit")
        if isinstance(raw_commit, str) and raw_commit.strip():
            commit_ref = raw_commit.strip()
            if not is_git_repo:
                rec["commit_check"] = "NO_GIT_REPO"
            else:
                t_proc = subprocess.run(
                    ["git", "-C", str(root), "cat-file", "-t", commit_ref],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                obj_type = t_proc.stdout.strip().lower() if t_proc.returncode == 0 else ""
                resolved_sha: str | None = None
                if obj_type in {"commit", "tag"}:
                    r_proc = subprocess.run(
                        ["git", "-C", str(root), "rev-parse", f"{commit_ref}^{{commit}}"],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if r_proc.returncode == 0:
                        resolved_sha = r_proc.stdout.strip().lower()
                if not resolved_sha:
                    rec["commit_check"] = "UNKNOWN"
                    holds.append(make_hold(
                        "HOLD_EVIDENCE_COMMIT_UNKNOWN",
                        "VGS-004-EVD",
                        f"Evidence {eid} references source_commit '{commit_ref}' which does not exist in git history.",
                        "Correct source_commit to a real commit SHA in repository history or set it to null if unrecorded.",
                        f"veklom.yaml:{eid}",
                    ))
                else:
                    rec["resolved_commit"] = resolved_sha
                    if head_sha and resolved_sha == head_sha:
                        rec["commit_check"] = "EXACT_HEAD"
                    elif head_sha:
                        a_proc = subprocess.run(
                            ["git", "-C", str(root), "merge-base", "--is-ancestor", resolved_sha, head_sha],
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        if a_proc.returncode == 0:
                            rec["commit_check"] = "ANCESTOR"
                        else:
                            rec["commit_check"] = "DIVERGED"
                            warns.append(make_warning(
                                "WARN_EVIDENCE_COMMIT_DIVERGED",
                                "VGS-004-EVD",
                                f"Evidence {eid} source_commit '{commit_ref}' exists in git but is not an ancestor of HEAD.",
                                f"veklom.yaml:{eid}",
                            ))
                    else:
                        rec["commit_check"] = "EXISTS_NO_HEAD"

        records.append(rec)

    return holds, warns, records


def make_warning(code: str, control: str, message: str, location: str = "") -> dict[str, str]:
    item = {"code": code, "severity": "WARN", "control": control, "message": message}
    if location:
        item["location"] = location
    return item


def make_hold(code: str, control: str, message: str, remediation: str, location: str = "") -> dict[str, str]:
    item = {
        "code": code,
        "severity": "HOLD",
        "control": control,
        "message": message,
        "remediation": remediation,
    }
    if location:
        item["location"] = location
    return item


def validate_repo(root: Path, schema_path: Path = DEFAULT_SCHEMA_PATH) -> dict[str, Any]:
    root = root.resolve()
    hold_triggers: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    schema_errors: list[str] = []

    manifest_file = root / "veklom.yaml"
    readme_file = root / "README.md"
    license_file = root / "LICENSE"
    if not license_file.exists():
        # Check common alternative filename casing / suffixes (e.g., LICENSE.md, LICENSE.txt)
        for alt in ("LICENSE.md", "LICENSE.txt", "LICENCE"):
            if (root / alt).exists():
                license_file = root / alt
                break
    license_present = license_file.exists() and license_file.is_file()

    readme_text = readme_file.read_text(encoding="utf-8", errors="replace") if readme_file.exists() else ""

    # Baseline secret + PII scan on README (runs even when NOT_ASSESSED).
    if readme_text:
        hold_triggers.extend(find_secret_hits(readme_text, "README.md"))
        hold_triggers.extend(find_pii_hits(readme_text, "README.md"))

    extensions_status = {ext_id: "MISSING" for ext_id in EXTENSION_IDS}
    checks = {
        "schema": "NOT_ASSESSED",
        "secrets": "FAIL" if any(h["code"] == "HOLD_SECRET_PATTERN" for h in hold_triggers) else "PASS",
        "pii": "FAIL" if any(h["code"] == "HOLD_PUBLIC_PII_PATTERN" for h in hold_triggers) else "PASS",
        "license": "PASS" if license_present else "MISSING",
        "ownership": "NOT_ASSESSED",
        "evidence": "NOT_ASSESSED",
        "claims": "NOT_ASSESSED",
        "docs": "NOT_ASSESSED",
        "links": "NOT_ASSESSED",
    }

    if not manifest_file.exists():
        if not license_present:
            warnings.append(make_warning(
                "WARN_MISSING_LICENSE_UNASSESSED",
                "VGS-004-IP",
                "LICENSE file not found (repository is NOT_ASSESSED because veklom.yaml is missing).",
                "LICENSE",
            ))
        if not readme_text:
            warnings.append(make_warning("WARN_MISSING_README", "VGS-004-DISC", "README.md missing.", "README.md"))
        decision = "HOLD" if hold_triggers else "NOT_ASSESSED"
        return {
            "standard": STANDARD_ID,
            "version": GATE_VERSION,
            "repository_path": str(root),
            "repository_name": root.name,
            "decision": decision,
            "manifest_present": False,
            "approved_for_publication": None,
            "license": {
                "file_present": license_present,
                "file_name": license_file.name if license_present else None,
                "status": None,
                "identifier": None,
            },
            "ownership_status": None,
            "extensions": extensions_status,
            "hold_triggers": hold_triggers,
            "warnings": warnings,
            "schema_errors": schema_errors,
            "checks": checks,
            "evidence_checks": [],
            "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        }

    raw_manifest = manifest_file.read_text(encoding="utf-8", errors="replace")

    # Secret + PII scan on veklom.yaml
    hold_triggers.extend(find_secret_hits(raw_manifest, "veklom.yaml"))
    hold_triggers.extend(find_pii_hits(raw_manifest, "veklom.yaml"))

    try:
        data = yaml.safe_load(raw_manifest)
    except yaml.YAMLError as exc:
        data = None
        schema_errors.append(f"YAML parse error: {exc}")
        hold_triggers.append(make_hold(
            "HOLD_SCHEMA_INVALID",
            "VGS-004-REL",
            f"veklom.yaml could not be parsed: {exc}",
            "Fix YAML syntax in veklom.yaml.",
            "veklom.yaml",
        ))

    if not isinstance(data, dict):
        if data is not None:
            schema_errors.append("Root of veklom.yaml must be a YAML mapping/object.")
            hold_triggers.append(make_hold(
                "HOLD_SCHEMA_INVALID",
                "VGS-004-REL",
                "veklom.yaml root must be a YAML object.",
                "Restore valid VGS-004 veklom.yaml structure.",
                "veklom.yaml",
            ))
        data = {}

    # 1. JSON Schema validation
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(data), key=lambda e: list(e.path)):
        path_str = "/".join(map(str, err.path)) or "<root>"
        msg = f"schema: {path_str}: {err.message}"
        schema_errors.append(msg)
    if schema_errors and not any(h["code"] == "HOLD_SCHEMA_INVALID" for h in hold_triggers):
        hold_triggers.append(make_hold(
            "HOLD_SCHEMA_INVALID",
            "VGS-004-REL",
            f"veklom.yaml failed JSON Schema validation ({len(schema_errors)} error(s)).",
            "Fix all schema errors reported in schema_errors.",
            "veklom.yaml",
        ))
    checks["schema"] = "FAIL" if schema_errors else "PASS"

    manifest_meta = data.get("manifest") if isinstance(data.get("manifest"), dict) else {}
    approved_for_pub = bool(manifest_meta.get("approved_for_publication", False))
    if not approved_for_pub:
        warnings.append(make_warning(
            "WARN_DRAFT_NOT_APPROVED",
            "VGS-004-REL",
            "manifest.approved_for_publication is false (draft / pending release approval).",
            "veklom.yaml",
        ))

    # Track 7 extensions
    ext_obj = data.get("extensions") if isinstance(data.get("extensions"), dict) else {}
    missing_exts = []
    for ext_id in EXTENSION_IDS:
        if isinstance(ext_obj.get(ext_id), dict):
            extensions_status[ext_id] = "PRESENT"
        else:
            missing_exts.append(ext_id)
    if missing_exts:
        warnings.append(make_warning(
            "WARN_EXTENSIONS_MISSING",
            "VGS-004-REL",
            f"Optional VGS-004 v1.0 extensions not populated: {', '.join(missing_exts)}.",
            "veklom.yaml",
        ))

    # 2. Automatic HOLD: License file & license decision
    licensing = data.get("licensing") if isinstance(data.get("licensing"), dict) else {}
    license_status = licensing.get("license_status")
    license_status_norm = str(license_status).strip().upper() if license_status is not None else ""
    license_identifier = licensing.get("license_identifier")
    license_id_norm = str(license_identifier).strip() if license_identifier is not None else ""

    if not license_present:
        hold_triggers.append(make_hold(
            "HOLD_MISSING_LICENSE_FILE",
            "VGS-004-IP",
            "Missing LICENSE file in repository root.",
            "Add an approved LICENSE file (never overwrite an existing OSI license without legal sign-off).",
            "LICENSE",
        ))
    if license_status_norm in INVALID_LICENSE_STATUSES:
        hold_triggers.append(make_hold(
            "HOLD_MISSING_LICENSE_DECISION",
            "VGS-004-IP",
            f"Missing or invalid licensing.license_status ({license_status!r}).",
            "Record an explicit license decision in licensing.license_status and licensing.license_identifier.",
            "veklom.yaml",
        ))
    elif license_status_norm == "PENDING_REVIEW":
        if approved_for_pub:
            hold_triggers.append(make_hold(
                "HOLD_MISSING_LICENSE_DECISION",
                "VGS-004-IP",
                "licensing.license_status is PENDING_REVIEW while manifest.approved_for_publication is true.",
                "Complete license review before setting approved_for_publication: true.",
                "veklom.yaml",
            ))
        else:
            warnings.append(make_warning(
                "WARN_LICENSE_PENDING_REVIEW_DRAFT",
                "VGS-004-IP",
                "licensing.license_status is PENDING_REVIEW (draft mode).",
                "veklom.yaml",
            ))
    elif approved_for_pub and not license_id_norm:
        hold_triggers.append(make_hold(
            "HOLD_MISSING_LICENSE_DECISION",
            "VGS-004-IP",
            "licensing.license_identifier is empty while manifest.approved_for_publication is true.",
            "Set licensing.license_identifier (SPDX ID or LicenseRef-...).",
            "veklom.yaml",
        ))
    checks["license"] = (
        "FAIL"
        if any(h["code"] in {"HOLD_MISSING_LICENSE_FILE", "HOLD_MISSING_LICENSE_DECISION"} for h in hold_triggers)
        else ("WARN" if any(w["code"] == "WARN_LICENSE_PENDING_REVIEW_DRAFT" for w in warnings) else "PASS")
    )

    # 3. Automatic HOLD: Unverified ownership when approved_for_publication: true
    ip_obj = data.get("intellectual_property") if isinstance(data.get("intellectual_property"), dict) else {}
    ownership_status = ip_obj.get("ownership_status")
    ext_ip = ext_obj.get("VGS-004-IP") if isinstance(ext_obj.get("VGS-004-IP"), dict) else {}
    if approved_for_pub and ownership_status != "VERIFIED":
        hold_triggers.append(make_hold(
            "HOLD_UNVERIFIED_OWNERSHIP",
            "VGS-004-IP",
            f"intellectual_property.ownership_status is {ownership_status!r} while manifest.approved_for_publication is true.",
            "Verify chain-of-title ownership or set approved_for_publication: false.",
            "veklom.yaml",
        ))
    elif approved_for_pub and ext_ip.get("public_release_authorization") == "HOLD":
        hold_triggers.append(make_hold(
            "HOLD_UNVERIFIED_OWNERSHIP",
            "VGS-004-IP",
            "extensions.VGS-004-IP.public_release_authorization is HOLD while manifest.approved_for_publication is true.",
            "Resolve legal/IP hold before setting approved_for_publication: true.",
            "veklom.yaml",
        ))
    elif ownership_status != "VERIFIED":
        warnings.append(make_warning(
            "WARN_OWNERSHIP_PENDING_DRAFT",
            "VGS-004-IP",
            f"intellectual_property.ownership_status is {ownership_status!r} (draft / pending legal closure).",
            "veklom.yaml",
        ))
    checks["ownership"] = (
        "FAIL"
        if any(h["code"] == "HOLD_UNVERIFIED_OWNERSHIP" for h in hold_triggers)
        else ("WARN" if any(w["code"] == "WARN_OWNERSHIP_PENDING_DRAFT" for w in warnings) else "PASS")
    )

    # 4. Automatic HOLD: Missing evidence reference for VERIFIED capability
    verif_obj = data.get("verification") if isinstance(data.get("verification"), dict) else {}
    evidence_list = verif_obj.get("evidence") if isinstance(verif_obj.get("evidence"), list) else []
    evidence_map = {
        e["id"]: e for e in evidence_list if isinstance(e, dict) and isinstance(e.get("id"), str)
    }
    caps_obj = data.get("capabilities") if isinstance(data.get("capabilities"), dict) else {}
    cap_entries = caps_obj.get("entries") if isinstance(caps_obj.get("entries"), list) else []

    for cap in cap_entries:
        if not isinstance(cap, dict):
            continue
        cap_id = str(cap.get("id", "<unknown>"))
        eids = cap.get("evidence_ids") if isinstance(cap.get("evidence_ids"), list) else []
        for eid in eids:
            if eid not in evidence_map:
                hold_triggers.append(make_hold(
                    "HOLD_MISSING_EVIDENCE_FOR_VERIFIED",
                    "VGS-004-EVD",
                    f"Capability {cap_id} references unknown evidence ID {eid}.",
                    f"Add {eid} to verification.evidence or remove the dangling reference.",
                    "veklom.yaml",
                ))
        if cap.get("status") == "VERIFIED":
            valid_ev = [
                evidence_map[eid]
                for eid in eids
                if eid in evidence_map and evidence_map[eid].get("status") in NON_PENDING_EVIDENCE_STATUSES
            ]
            if not valid_ev:
                hold_triggers.append(make_hold(
                    "HOLD_MISSING_EVIDENCE_FOR_VERIFIED",
                    "VGS-004-EVD",
                    f"Capability {cap_id} is marked VERIFIED without non-pending evidence.",
                    "Attach at least one non-pending verification.evidence entry or downgrade capability status.",
                    "veklom.yaml",
                ))

    prod_obj = data.get("product") if isinstance(data.get("product"), dict) else {}
    if prod_obj.get("development_status") == "VERIFIED" and verif_obj.get("overall_status") in {None, "", "PENDING", "OPEN_GATE"}:
        hold_triggers.append(make_hold(
            "HOLD_MISSING_EVIDENCE_FOR_VERIFIED",
            "VGS-004-EVD",
            "product.development_status is VERIFIED while verification.overall_status is PENDING/OPEN_GATE.",
            "Update verification.overall_status with backed evidence or downgrade product.development_status.",
            "veklom.yaml",
        ))
    # 4b. Cryptographic & git-history authenticity verification on evidence entries
    auth_holds, auth_warns, evidence_checks = verify_evidence_authenticity(root, evidence_list)
    hold_triggers.extend(auth_holds)
    warnings.extend(auth_warns)

    checks["evidence"] = (
        "FAIL"
        if any(
            h["code"]
            in {
                "HOLD_MISSING_EVIDENCE_FOR_VERIFIED",
                "HOLD_EVIDENCE_ARTIFACT_MISSING",
                "HOLD_EVIDENCE_HASH_INVALID",
                "HOLD_EVIDENCE_HASH_MISMATCH",
                "HOLD_EVIDENCE_COMMIT_UNKNOWN",
            }
            for h in hold_triggers
        )
        else "PASS"
    )

    # 5. Automatic HOLD: Unsupported hardware / certification claims
    sec_obj = data.get("security") if isinstance(data.get("security"), dict) else {}
    sec_certs = sec_obj.get("certifications") if isinstance(sec_obj.get("certifications"), dict) else {}
    claimed_certs = sec_certs.get("claimed") if isinstance(sec_certs.get("claimed"), list) else []
    strong_ids = {
        eid for eid, ev in evidence_map.items() if ev.get("status") in STRONG_CLAIM_EVIDENCE_STATUSES
    }
    if claimed_certs:
        strong_blob = " ".join(json.dumps(evidence_map[i]) for i in strong_ids).lower()
        for cert in claimed_certs:
            if not isinstance(cert, str) or not cert.strip():
                continue
            if not strong_ids or cert.strip().lower() not in strong_blob:
                hold_triggers.append(make_hold(
                    "HOLD_UNSUPPORTED_CLAIM",
                    "VGS-004-EVD",
                    f"security.certifications.claimed includes '{cert}' without matching strong evidence.",
                    "Remove the certification claim or add matching CI_VERIFIED / INDEPENDENTLY_REPRODUCED evidence referencing it.",
                    "veklom.yaml",
                ))

    legal_obj = data.get("legal") if isinstance(data.get("legal"), dict) else {}
    if legal_obj.get("regulatory_certification_claimed") is True and not strong_ids:
        hold_triggers.append(make_hold(
            "HOLD_UNSUPPORTED_CLAIM",
            "VGS-004-EVD",
            "legal.regulatory_certification_claimed is true without matching strong evidence.",
            "Set regulatory_certification_claimed to false or attach verified certification evidence.",
            "veklom.yaml",
        ))
    if legal_obj.get("government_endorsement_claimed") is True:
        hold_triggers.append(make_hold(
            "HOLD_UNSUPPORTED_CLAIM",
            "VGS-004-CORP",
            "legal.government_endorsement_claimed is true; CBCA incorporation does not confer government endorsement.",
            "Set government_endorsement_claimed to false unless backed by written government authorization.",
            "veklom.yaml",
        ))
    priv_obj = data.get("privacy") if isinstance(data.get("privacy"), dict) else {}
    if priv_obj.get("compliance_certification_claimed") is True and not strong_ids:
        hold_triggers.append(make_hold(
            "HOLD_UNSUPPORTED_CLAIM",
            "VGS-004-EVD",
            "privacy.compliance_certification_claimed is true without matching strong evidence.",
            "Set compliance_certification_claimed to false or attach verified audit certification evidence.",
            "veklom.yaml",
        ))

    ext_evd = ext_obj.get("VGS-004-EVD") if isinstance(ext_obj.get("VGS-004-EVD"), dict) else {}
    for bucket in ("hardware_claims", "certification_claims"):
        items = ext_evd.get(bucket) if isinstance(ext_evd.get(bucket), list) else []
        for entry in items:
            if not isinstance(entry, dict):
                continue
            status = entry.get("status")
            eid = entry.get("evidence_id")
            if status in {"CLAIMED", "VERIFIED"}:
                if not eid or eid not in evidence_map or evidence_map[eid].get("status") not in STRONG_CLAIM_EVIDENCE_STATUSES:
                    hold_triggers.append(make_hold(
                        "HOLD_UNSUPPORTED_CLAIM",
                        "VGS-004-EVD",
                        f"extensions.VGS-004-EVD.{bucket} claim '{entry.get('claim')}' lacks matching strong evidence ({eid!r}).",
                        "Change status to OPEN_GATE / NOT_CLAIMED or attach matching strong evidence.",
                        "veklom.yaml",
                    ))

    if readme_text:
        hold_triggers.extend(find_unsupported_text_claims(readme_text, "README.md", evidence_map))
    hold_triggers.extend(find_unsupported_text_claims(raw_manifest, "veklom.yaml", evidence_map))
    checks["claims"] = (
        "FAIL"
        if any(h["code"] == "HOLD_UNSUPPORTED_CLAIM" for h in hold_triggers)
        else "PASS"
    )

    # 5b. Automatic HOLD: manifest self-declares an open security gate or release HOLD
    # Case- and whitespace-normalized so casing/spacing tricks cannot bypass enforcement.
    def _norm_upper(val: Any) -> str:
        return str(val).strip().upper() if val is not None else ""

    ext_sec = ext_obj.get("VGS-004-SEC") if isinstance(ext_obj.get("VGS-004-SEC"), dict) else {}
    ext_rel = ext_obj.get("VGS-004-REL") if isinstance(ext_obj.get("VGS-004-REL"), dict) else {}
    if (
        _norm_upper(ext_sec.get("history_secret_scan_status")) == "FAIL_REQUIRES_ROTATION"
        or _norm_upper(ext_sec.get("secret_scan_status")) == "FAIL"
        or _norm_upper(ext_sec.get("rotation_status")) == "OPEN_HUMAN_GATE"
    ):
        hold_triggers.append(make_hold(
            "HOLD_SECRET_ROTATION_OPEN",
            "VGS-004-SEC",
            "extensions.VGS-004-SEC declares an open secret exposure / rotation gate (FAIL_REQUIRES_ROTATION, FAIL, or OPEN_HUMAN_GATE).",
            "Rotate the exposed credential, purge history as needed, then set rotation_status to ROTATED_VERIFIED and re-scan.",
            "veklom.yaml",
        ))
    if _norm_upper(ext_rel.get("release_decision")) == "HOLD":
        hold_triggers.append(make_hold(
            "HOLD_DECLARED_RELEASE_HOLD",
            "VGS-004-REL",
            "extensions.VGS-004-REL.release_decision is HOLD (manifest self-declares release hold).",
            "Resolve the documented hold conditions and update release_decision after independent review.",
            "veklom.yaml",
        ))

    # 6. Required documents & SBOM checks
    gov_obj = data.get("governance") if isinstance(data.get("governance"), dict) else {}
    req_docs = gov_obj.get("required_documents") if isinstance(gov_obj.get("required_documents"), list) else []
    missing_docs = [d for d in req_docs if isinstance(d, str) and not (root / d).exists()]
    if missing_docs:
        msg = f"Missing required documents: {', '.join(missing_docs)}"
        if approved_for_pub:
            hold_triggers.append(make_hold(
                "HOLD_MISSING_REQUIRED_DOCS",
                "VGS-004-REL",
                msg,
                "Add all governance.required_documents before publication.",
                "veklom.yaml",
            ))
            checks["docs"] = "FAIL"
        else:
            warnings.append(make_warning("WARN_MISSING_REQUIRED_DOCS", "VGS-004-REL", msg, "veklom.yaml"))
            checks["docs"] = "WARN"
    else:
        checks["docs"] = "PASS"

    ext_sbom = ext_obj.get("VGS-004-SBOM") if isinstance(ext_obj.get("VGS-004-SBOM"), dict) else {}
    if not ext_sbom.get("available"):
        warnings.append(make_warning(
            "WARN_SBOM_MISSING",
            "VGS-004-SBOM",
            "SBOM not declared as available (extensions.VGS-004-SBOM.available != true).",
            "veklom.yaml",
        ))

    # 7. README sections + relative links
    missing_sections: list[str] = []
    if not readme_text:
        warnings.append(make_warning("WARN_MISSING_README", "VGS-004-DISC", "README.md missing.", "README.md"))
        checks["links"] = "WARN"
    else:
        for section in README_SECTIONS:
            if f"# {section}" not in readme_text:
                missing_sections.append(section)
        if missing_sections:
            msg = f"README.md missing {len(missing_sections)} standard section(s): {', '.join(missing_sections[:5])}"
            if len(missing_sections) > 5:
                msg += f" (+{len(missing_sections) - 5} more)"
            warnings.append(make_warning("WARN_README_SECTIONS", "VGS-004-DISC", msg, "README.md"))

        broken_links = []
        for target in re.findall(r"\]\((\./[^)#\s]+)", readme_text):
            if not (root / target).exists():
                broken_links.append(target)
        if broken_links:
            msg = f"README.md links to missing local file(s): {', '.join(sorted(set(broken_links)))}"
            if approved_for_pub:
                hold_triggers.append(make_hold(
                    "HOLD_BROKEN_README_LINK",
                    "VGS-004-DISC",
                    msg,
                    "Fix or remove broken relative links in README.md.",
                    "README.md",
                ))
                checks["links"] = "FAIL"
            else:
                warnings.append(make_warning("WARN_BROKEN_LINK", "VGS-004-DISC", msg, "README.md"))
                checks["links"] = "WARN"
        else:
            checks["links"] = "PASS"

    # Re-evaluate secrets/pii check status after manifest scan
    checks["secrets"] = "FAIL" if any(h["code"] == "HOLD_SECRET_PATTERN" for h in hold_triggers) else "PASS"
    checks["pii"] = "FAIL" if any(h["code"] == "HOLD_PUBLIC_PII_PATTERN" for h in hold_triggers) else "PASS"

    # 8. Mandatory 4-state release decision
    if hold_triggers:
        decision = "HOLD"
    elif warnings:
        decision = "CONDITIONAL_PASS"
    else:
        decision = "PASS"

    return {
        "standard": STANDARD_ID,
        "version": GATE_VERSION,
        "repository_path": str(root),
        "repository_name": root.name,
        "decision": decision,
        "manifest_present": True,
        "approved_for_publication": approved_for_pub,
        "license": {
            "file_present": license_present,
            "file_name": license_file.name if license_present else None,
            "status": license_status,
            "identifier": license_identifier,
        },
        "ownership_status": ownership_status,
        "extensions": extensions_status,
        "hold_triggers": hold_triggers,
        "warnings": warnings,
        "schema_errors": schema_errors,
        "checks": checks,
        "evidence_checks": evidence_checks,
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def compute_exit_code(result: dict[str, Any], strict: bool, allow_unassessed: bool) -> int:
    decision = result["decision"]
    if decision == "PASS":
        return 0
    if decision == "CONDITIONAL_PASS":
        return 1 if strict else 0
    if decision == "NOT_ASSESSED":
        return 0 if allow_unassessed else 1
    return 1


def format_human(result: dict[str, Any]) -> str:
    lines = [
        f"VGS-004 Corporate Release Gate v{result['version']}: {result['decision']} ({result['repository_name']})",
        f"  manifest_present: {result['manifest_present']} | license_file: {result['license']['file_present']} | ownership: {result['ownership_status']}",
    ]
    ext_present = sum(1 for v in result["extensions"].values() if v == "PRESENT")
    lines.append(f"  extensions: {ext_present}/{len(EXTENSION_IDS)} present")
    if result["hold_triggers"]:
        lines.append(f"  HOLD triggers ({len(result['hold_triggers'])}):")
        for h in result["hold_triggers"]:
            lines.append(f"    - [{h['code']}] ({h['control']}) {h['message']}")
    if result["schema_errors"]:
        lines.append(f"  Schema errors ({len(result['schema_errors'])}):")
        for err in result["schema_errors"][:20]:
            lines.append(f"    - {err}")
    if result["warnings"]:
        lines.append(f"  Warnings ({len(result['warnings'])}):")
        for w in result["warnings"]:
            lines.append(f"    - [{w['code']}] ({w['control']}) {w['message']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="VGS-004 Corporate Release Gate v1.0 validator")
    parser.add_argument("repo_root", nargs="?", default=".", help="Path to repository root")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON output")
    parser.add_argument("--strict", action="store_true", help="Exit 1 on CONDITIONAL_PASS")
    parser.add_argument("--allow-unassessed", action="store_true", help="Exit 0 on NOT_ASSESSED")
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA_PATH, help="Path to veklom.schema.json")
    args = parser.parse_args(argv)

    result = validate_repo(Path(args.repo_root), schema_path=args.schema)
    exit_code = compute_exit_code(result, strict=args.strict, allow_unassessed=args.allow_unassessed)
    result["exit_code"] = exit_code

    if args.as_json:
        print(json.dumps(result, indent=2))
    else:
        print(format_human(result))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
