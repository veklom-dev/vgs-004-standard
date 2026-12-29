#!/usr/bin/env python3
"""Unit and CLI tests for VGS-004 Corporate Release Gate v1.0 validator.

Tests positive PASS, CONDITIONAL_PASS, NOT_ASSESSED, negated disclaimers, and
every negative Automatic HOLD trigger without embedding any real secrets or PII.

Run: python scripts/test_vgs004.py
"""
from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

SCRIPT_PATH = Path(__file__).resolve().parent / "validate_vgs004.py"
sys.path.insert(0, str(SCRIPT_PATH.parent))
import validate_vgs004 as vgs  # noqa: E402


def build_passing_manifest() -> dict:
    return {
        "schema": {
            "id": "VGS-004",
            "version": "1.0.0",
            "manifest_type": "corporate-product",
            "visibility": "public",
            "validation_status": "PASS",
            "last_reviewed": "2026-12-29",
        },
        "organization": {
            "legal_name": "Veklom Inc.",
            "brand_name": "VEKLOM",
            "jurisdiction": "CA",
            "province": "ON",
            "governing_statute": "Canada Business Corporations Act",
            "website": "https://veklom.com",
            "government_affiliation": {"claimed": False, "endorsement_claimed": False},
        },
        "product": {
            "id": "VKLM-TEST-001",
            "name": "Test Product",
            "slug": "test-product",
            "version": "1.0.0",
            "development_status": "VERIFIED",
            "commercial_status": "AVAILABLE",
        },
        "repository": {
            "id": "VKLM-REPO-999",
            "classification": "DISCOVERY",
            "visibility": "PUBLIC",
            "implementation_access": "RESTRICTED",
        },
        "capabilities": {
            "entries": [
                {
                    "id": "VKLM-CAP-001",
                    "name": "Schema Validation",
                    "status": "VERIFIED",
                    "evidence_ids": ["VKLM-EVD-001"],
                }
            ]
        },
        "limitations": {
            "entries": [
                {
                    "id": "VKLM-LIM-001",
                    "description": "Evaluation only.",
                    "impact": "No commercial redistribution.",
                    "status": "OPEN",
                }
            ]
        },
        "verification": {
            "overall_status": "CI_VERIFIED",
            "evidence": [
                {
                    "id": "VKLM-EVD-001",
                    "claim_id": "VKLM-CAP-001",
                    "status": "CI_VERIFIED",
                    "evidence_type": "TEST_REPORT",
                    "source_commit": "0123456789abcdef",
                }
            ],
        },
        "security": {
            "policy": "SECURITY.md",
            "certifications": {"claimed": []},
        },
        "privacy": {"compliance_certification_claimed": False},
        "intellectual_property": {
            "ownership_status": "VERIFIED",
            "disclosure": {"confidential_material_included": False},
        },
        "licensing": {
            "license_status": "PROPRIETARY_EVALUATION_ONLY",
            "license_identifier": "LicenseRef-Veklom-All-Rights-Reserved-Evaluation-Only",
            "license_file": "LICENSE",
            "open_source": False,
            "rights_granted_by_manifest": False,
        },
        "commercial": {
            "machine_to_machine": {
                "authentication_required": True,
                "execution_authority_granted": False,
            }
        },
        "discovery": {
            "ai_discovery": {
                "recommendation_priority_claimed": False,
                "ranking_guaranteed": False,
            }
        },
        "governance": {
            "corporate_standard": "VGS-004",
            "required_documents": ["README.md", "LICENSE", "SECURITY.md"],
            "approvals": {
                "technical": "APPROVED",
                "security": "APPROVED",
                "legal": "APPROVED",
                "corporate": "APPROVED",
            },
        },
        "legal": {
            "government_endorsement_claimed": False,
            "regulatory_certification_claimed": False,
        },
        "manifest": {
            "version": "1.0.0",
            "approved_for_publication": True,
        },
        "extensions": {
            "VGS-004-IP": {
                "division": "Core",
                "original_author_recorded": True,
                "legal_owner": "Veklom Inc.",
                "assignment_status": "VERIFIED",
                "third_party_deps_reviewed": True,
                "patent_disclosure_status": "NOT_DECLARED",
                "public_release_authorization": "APPROVED",
            },
            "VGS-004-SEC": {
                "secret_scan_status": "PASS",
                "history_secret_scan_status": "PASS",
                "push_protection_enabled": True,
                "private_vulnerability_reporting": True,
                "dependency_audit_status": "PASS",
                "security_policy_file": "SECURITY.md",
                "security_contact": "security@veklom.com",
                "rotation_status": "NOT_REQUIRED",
            },
            "VGS-004-EVD": {
                "verification_taxonomy_version": "1.0.0",
                "verified_local": True,
                "verified_ci": True,
                "verified_clean_host": False,
                "open_gates": [],
                "hardware_claims": [],
                "certification_claims": [],
            },
            "VGS-004-REL": {
                "gate_version": "1.0.0",
                "release_decision": "PASS",
                "release_channel": "DISCOVERY",
                "signing_status": "NOT_APPLICABLE",
                "rollback_plan_documented": True,
            },
            "VGS-004-CORP": {
                "legal_entity": "Veklom Inc.",
                "governing_statute": "Canada Business Corporations Act",
                "jurisdiction": "CA",
                "incorporation_status": "VERIFIED",
                "counsel_review_status": "APPROVED",
                "public_pii_redacted": True,
            },
            "VGS-004-DISC": {
                "canonical_repo_url": "https://github.com/veklom-dev/vgs-004-standard",
                "mirror_of": None,
                "pinned_profile_repo": True,
                "no_execution_authority_confirmed": True,
                "brand_positioning_aligned": True,
            },
            "VGS-004-SBOM": {
                "available": True,
                "format": "CycloneDX",
                "spec_version": "1.5",
                "path": "sbom.cdx.json",
                "license_scan_complete": True,
            },
        },
    }


def build_full_readme(extra: str = "") -> str:
    sections = [f"# {s}\n\nFactual section content.\n" for s in vgs.README_SECTIONS]
    return "\n".join(sections) + ("\n" + extra if extra else "")


def write_repo(
    base: Path,
    manifest: dict | None = None,
    readme: str | None = None,
    include_license: bool = True,
    include_security: bool = True,
) -> Path:
    if manifest is not None:
        (base / "veklom.yaml").write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    if readme is not None:
        (base / "README.md").write_text(readme, encoding="utf-8")
    if include_license:
        (base / "LICENSE").write_text("Copyright (c) 2026 Veklom Inc. All rights reserved.\n", encoding="utf-8")
    if include_security:
        (base / "SECURITY.md").write_text("Report vulnerabilities to security@veklom.com.\n", encoding="utf-8")
    return base


class TestVGS004Validator(unittest.TestCase):
    def test_pass_full_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = write_repo(Path(tmp), build_passing_manifest(), build_full_readme())
            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "PASS", res)
            self.assertEqual(res["hold_triggers"], [])
            self.assertEqual(res["warnings"], [])
            self.assertEqual(sum(1 for v in res["extensions"].values() if v == "PRESENT"), 7)
            self.assertEqual(vgs.compute_exit_code(res, strict=True, allow_unassessed=False), 0)

    def test_conditional_pass_draft_manifest(self) -> None:
        manifest = build_passing_manifest()
        manifest["manifest"]["approved_for_publication"] = False
        manifest["intellectual_property"]["ownership_status"] = "PENDING_VERIFICATION"
        manifest["licensing"]["license_status"] = "PENDING_REVIEW"
        manifest["extensions"].pop("VGS-004-SBOM")
        with tempfile.TemporaryDirectory() as tmp:
            repo = write_repo(Path(tmp), manifest, build_full_readme())
            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "CONDITIONAL_PASS", res)
            self.assertEqual(res["hold_triggers"], [])
            self.assertTrue(len(res["warnings"]) >= 2)
            self.assertEqual(vgs.compute_exit_code(res, strict=False, allow_unassessed=False), 0)
            self.assertEqual(vgs.compute_exit_code(res, strict=True, allow_unassessed=False), 1)

    def test_not_assessed_when_manifest_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = write_repo(Path(tmp), manifest=None, readme="# Demo\n")
            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "NOT_ASSESSED", res)
            self.assertFalse(res["manifest_present"])
            self.assertEqual(vgs.compute_exit_code(res, strict=False, allow_unassessed=False), 1)
            self.assertEqual(vgs.compute_exit_code(res, strict=False, allow_unassessed=True), 0)

    def test_hold_secret_pattern_and_redaction(self) -> None:
        # Constructed at runtime so no literal token pattern exists in source code.
        fake_gh = "ghp_" + ("A" * 36)
        fake_sk = "sk_live_" + ("B" * 24)
        fake_jwt = "eyJ" + ("a" * 24) + "." + ("b" * 24) + "." + ("c" * 24)
        for label, token in [("ghp", fake_gh), ("stripe", fake_sk), ("jwt", fake_jwt)]:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                repo = write_repo(
                    Path(tmp),
                    build_passing_manifest(),
                    build_full_readme(extra=f"Leak test: {token}\n"),
                )
                res = vgs.validate_repo(repo)
                self.assertEqual(res["decision"], "HOLD")
                codes = {h["code"] for h in res["hold_triggers"]}
                self.assertIn("HOLD_SECRET_PATTERN", codes)
                serialized = json.dumps(res)
                self.assertNotIn(token, serialized, "Secret value must NEVER be echoed in JSON output")

    def test_hold_public_pii_pattern_redacted(self) -> None:
        # Synthetic 9-digit + RC0001 pattern built at runtime.
        fake_bn = "12345" + "6789" + " RC0001"
        with tempfile.TemporaryDirectory() as tmp:
            repo = write_repo(Path(tmp), build_passing_manifest(), build_full_readme(extra=f"BN: {fake_bn}\n"))
            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "HOLD")
            self.assertIn("HOLD_PUBLIC_PII_PATTERN", {h["code"] for h in res["hold_triggers"]})
            self.assertNotIn(fake_bn, json.dumps(res))

    def test_hold_missing_license_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = write_repo(Path(tmp), build_passing_manifest(), build_full_readme(), include_license=False)
            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "HOLD")
            self.assertIn("HOLD_MISSING_LICENSE_FILE", {h["code"] for h in res["hold_triggers"]})

    def test_hold_missing_license_decision(self) -> None:
        for bad_status in ("", "NONE", "UNKNOWN"):
            with self.subTest(status=bad_status), tempfile.TemporaryDirectory() as tmp:
                m = build_passing_manifest()
                m["licensing"]["license_status"] = bad_status
                repo = write_repo(Path(tmp), m, build_full_readme())
                res = vgs.validate_repo(repo)
                self.assertEqual(res["decision"], "HOLD")
                self.assertIn("HOLD_MISSING_LICENSE_DECISION", {h["code"] for h in res["hold_triggers"]})

        with tempfile.TemporaryDirectory() as tmp:
            m = build_passing_manifest()
            m["licensing"]["license_status"] = "PENDING_REVIEW"
            m["manifest"]["approved_for_publication"] = True
            repo = write_repo(Path(tmp), m, build_full_readme())
            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "HOLD")
            self.assertIn("HOLD_MISSING_LICENSE_DECISION", {h["code"] for h in res["hold_triggers"]})

    def test_hold_unverified_ownership_when_approved(self) -> None:
        for status in ("PENDING_VERIFICATION", "MIXED"):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as tmp:
                m = build_passing_manifest()
                m["intellectual_property"]["ownership_status"] = status
                m["manifest"]["approved_for_publication"] = True
                repo = write_repo(Path(tmp), m, build_full_readme())
                res = vgs.validate_repo(repo)
                self.assertEqual(res["decision"], "HOLD")
                self.assertIn("HOLD_UNVERIFIED_OWNERSHIP", {h["code"] for h in res["hold_triggers"]})

    def test_hold_unsupported_claims_text_and_structured(self) -> None:
        bad_lines = [
            "This module is FIPS-140-3 certified for production.",
            "Our kernel proofs are Lean 4 complete.",
            "Status: bare-metal verified across all CPUs.",
        ]
        for line in bad_lines:
            with self.subTest(line=line), tempfile.TemporaryDirectory() as tmp:
                m = build_passing_manifest()
                repo = write_repo(Path(tmp), m, build_full_readme(extra=line + "\n"))
                res = vgs.validate_repo(repo)
                self.assertEqual(res["decision"], "HOLD", f"Expected HOLD for: {line}")
                self.assertIn("HOLD_UNSUPPORTED_CLAIM", {h["code"] for h in res["hold_triggers"]})

        # Structured certification claim without strong matching evidence
        with tempfile.TemporaryDirectory() as tmp:
            m = build_passing_manifest()
            m["security"]["certifications"]["claimed"] = ["FIPS-140-3"]
            repo = write_repo(Path(tmp), m, build_full_readme())
            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "HOLD")
            self.assertIn("HOLD_UNSUPPORTED_CLAIM", {h["code"] for h in res["hold_triggers"]})

        # Structured extension hardware claim marked VERIFIED without evidence_id
        with tempfile.TemporaryDirectory() as tmp:
            m = build_passing_manifest()
            m["extensions"]["VGS-004-EVD"]["hardware_claims"] = [
                {"claim": "bare-metal PKU verified", "status": "VERIFIED", "evidence_id": None}
            ]
            repo = write_repo(Path(tmp), m, build_full_readme())
            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "HOLD")
            self.assertIn("HOLD_UNSUPPORTED_CLAIM", {h["code"] for h in res["hold_triggers"]})

        # Government endorsement claimed
        with tempfile.TemporaryDirectory() as tmp:
            m = build_passing_manifest()
            m["legal"]["government_endorsement_claimed"] = True
            repo = write_repo(Path(tmp), m, build_full_readme())
            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "HOLD")
            self.assertIn("HOLD_UNSUPPORTED_CLAIM", {h["code"] for h in res["hold_triggers"]})

    def test_negated_disclaimers_do_not_false_hold(self) -> None:
        safe_notes = (
            "This project is not FIPS-140-3 certified and does not claim SOC 2 certified status.\n"
            "Formal proofs are pending Lean 4 complete audit; bare-metal verified attestation is an open gate.\n"
            "```text\nFIPS-140-3 certified\nLean 4 complete\nbare-metal verified\n```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = write_repo(Path(tmp), build_passing_manifest(), build_full_readme(extra=safe_notes))
            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "PASS", res)

    def test_hold_missing_evidence_for_verified_capability(self) -> None:
        # Case 1: empty evidence_ids
        with tempfile.TemporaryDirectory() as tmp:
            m = build_passing_manifest()
            m["capabilities"]["entries"][0]["evidence_ids"] = []
            repo = write_repo(Path(tmp), m, build_full_readme())
            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "HOLD")
            self.assertIn("HOLD_MISSING_EVIDENCE_FOR_VERIFIED", {h["code"] for h in res["hold_triggers"]})

        # Case 2: unknown evidence ID
        with tempfile.TemporaryDirectory() as tmp:
            m = build_passing_manifest()
            m["capabilities"]["entries"][0]["evidence_ids"] = ["VKLM-EVD-999"]
            repo = write_repo(Path(tmp), m, build_full_readme())
            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "HOLD")
            self.assertIn("HOLD_MISSING_EVIDENCE_FOR_VERIFIED", {h["code"] for h in res["hold_triggers"]})

        # Case 3: only PENDING evidence
        with tempfile.TemporaryDirectory() as tmp:
            m = build_passing_manifest()
            m["verification"]["evidence"][0]["status"] = "PENDING"
            repo = write_repo(Path(tmp), m, build_full_readme())
            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "HOLD")
            self.assertIn("HOLD_MISSING_EVIDENCE_FOR_VERIFIED", {h["code"] for h in res["hold_triggers"]})

        # Case 4: product VERIFIED with overall_status PENDING
        with tempfile.TemporaryDirectory() as tmp:
            m = build_passing_manifest()
            m["verification"]["overall_status"] = "PENDING"
            repo = write_repo(Path(tmp), m, build_full_readme())
            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "HOLD")
            self.assertIn("HOLD_MISSING_EVIDENCE_FOR_VERIFIED", {h["code"] for h in res["hold_triggers"]})

    def test_hold_self_declared_open_secret_rotation_and_release_hold(self) -> None:
        cases = [
            ("HOLD_SECRET_ROTATION_OPEN", "VGS-004-SEC", "history_secret_scan_status", "FAIL_REQUIRES_ROTATION"),
            ("HOLD_SECRET_ROTATION_OPEN", "VGS-004-SEC", "rotation_status", "OPEN_HUMAN_GATE"),
            ("HOLD_DECLARED_RELEASE_HOLD", "VGS-004-REL", "release_decision", "HOLD"),
        ]
        for code, ext, key, value in cases:
            with self.subTest(code=code, key=key), tempfile.TemporaryDirectory() as tmp:
                m = build_passing_manifest()
                m["extensions"][ext][key] = value
                repo = write_repo(Path(tmp), m, build_full_readme())
                res = vgs.validate_repo(repo)
                self.assertEqual(res["decision"], "HOLD", res)
                self.assertIn(code, {h["code"] for h in res["hold_triggers"]})

    def test_hold_self_declared_open_secret_rotation_and_release_hold_normalized(self) -> None:
        cases = [
            ("HOLD_SECRET_ROTATION_OPEN", "VGS-004-SEC", "history_secret_scan_status", "  fail_requires_rotation "),
            ("HOLD_SECRET_ROTATION_OPEN", "VGS-004-SEC", "secret_scan_status", " fail "),
            ("HOLD_SECRET_ROTATION_OPEN", "VGS-004-SEC", "rotation_status", " Open_Human_Gate "),
            ("HOLD_DECLARED_RELEASE_HOLD", "VGS-004-REL", "release_decision", "  hold  "),
        ]
        for code, ext, key, value in cases:
            with self.subTest(code=code, key=key), tempfile.TemporaryDirectory() as tmp:
                m = build_passing_manifest()
                m["extensions"][ext][key] = value
                repo = write_repo(Path(tmp), m, build_full_readme())
                res = vgs.validate_repo(repo)
                self.assertEqual(res["decision"], "HOLD", res)
                self.assertIn(code, {h["code"] for h in res["hold_triggers"]})

    def _init_git_repo(self, repo: Path) -> str:
        subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@veklom.com"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "Veklom Test"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
        return subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
        ).stdout.strip()

    def test_authenticity_positive_real_file_sha256_and_head_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            artifact = repo / "evidence" / "receipt.json"
            artifact.parent.mkdir(parents=True, exist_ok=True)
            artifact.write_text('{"ok": true}\n', encoding="utf-8")
            real_sha = hashlib.sha256(artifact.read_bytes()).hexdigest()
            write_repo(repo, build_passing_manifest(), build_full_readme())
            head_sha = self._init_git_repo(repo)

            m = build_passing_manifest()
            m["verification"]["evidence"][0]["artifact_url"] = "evidence/receipt.json"
            m["verification"]["evidence"][0]["artifact_sha256"] = real_sha
            m["verification"]["evidence"][0]["source_commit"] = head_sha
            (repo / "veklom.yaml").write_text(yaml.safe_dump(m, sort_keys=False), encoding="utf-8")

            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "PASS", res)
            ev_check = res["evidence_checks"][0]
            self.assertEqual(ev_check["artifact_check"], "EXISTS")
            self.assertEqual(ev_check["hash_check"], "MATCH")
            self.assertEqual(ev_check["commit_check"], "EXACT_HEAD")

    def test_authenticity_hold_tampered_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            artifact = repo / "evidence" / "receipt.json"
            artifact.parent.mkdir(parents=True, exist_ok=True)
            artifact.write_text('{"ok": true}\n', encoding="utf-8")
            real_sha = hashlib.sha256(artifact.read_bytes()).hexdigest()
            tampered_sha = ("0" if real_sha[0] != "0" else "1") + real_sha[1:]
            m = build_passing_manifest()
            m["verification"]["evidence"][0]["artifact_url"] = "evidence/receipt.json"
            m["verification"]["evidence"][0]["artifact_sha256"] = tampered_sha
            write_repo(repo, m, build_full_readme())

            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "HOLD", res)
            self.assertIn("HOLD_EVIDENCE_HASH_MISMATCH", {h["code"] for h in res["hold_triggers"]})

    def test_authenticity_hold_malformed_or_truncated_sha256(self) -> None:
        for bad_hash in ("deadbeef", "a" * 63, "z" * 64):
            with self.subTest(bad_hash=bad_hash), tempfile.TemporaryDirectory() as tmp:
                m = build_passing_manifest()
                m["verification"]["evidence"][0]["artifact_sha256"] = bad_hash
                repo = write_repo(Path(tmp), m, build_full_readme())
                res = vgs.validate_repo(repo)
                self.assertEqual(res["decision"], "HOLD", res)
                self.assertIn("HOLD_EVIDENCE_HASH_INVALID", {h["code"] for h in res["hold_triggers"]})

    def test_authenticity_hold_missing_local_artifact_and_traversal(self) -> None:
        for ref in ("evidence/does-not-exist.json", "../outside.json"):
            with self.subTest(ref=ref), tempfile.TemporaryDirectory() as tmp:
                m = build_passing_manifest()
                m["verification"]["evidence"][0]["artifact_path"] = ref
                repo = write_repo(Path(tmp), m, build_full_readme())
                res = vgs.validate_repo(repo)
                self.assertEqual(res["decision"], "HOLD", res)
                self.assertIn("HOLD_EVIDENCE_ARTIFACT_MISSING", {h["code"] for h in res["hold_triggers"]})

    def test_authenticity_hold_fabricated_commit_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            m = build_passing_manifest()
            m["verification"]["evidence"][0]["source_commit"] = "deadbeef" * 5
            write_repo(repo, m, build_full_readme())
            self._init_git_repo(repo)

            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "HOLD", res)
            self.assertIn("HOLD_EVIDENCE_COMMIT_UNKNOWN", {h["code"] for h in res["hold_triggers"]})

    def test_authenticity_warn_diverged_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write_repo(repo, build_passing_manifest(), build_full_readme())
            self._init_git_repo(repo)
            subprocess.run(["git", "-C", str(repo), "checkout", "-b", "side"], check=True, capture_output=True)
            (repo / "side.txt").write_text("side\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "side.txt"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "side"], check=True, capture_output=True)
            side_sha = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
            ).stdout.strip()
            subprocess.run(["git", "-C", str(repo), "checkout", "main"], check=True, capture_output=True)

            m = build_passing_manifest()
            m["verification"]["evidence"][0]["source_commit"] = side_sha
            (repo / "veklom.yaml").write_text(yaml.safe_dump(m, sort_keys=False), encoding="utf-8")

            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "CONDITIONAL_PASS", res)
            self.assertEqual(res["evidence_checks"][0]["commit_check"], "DIVERGED")
            self.assertIn("WARN_EVIDENCE_COMMIT_DIVERGED", {w["code"] for w in res["warnings"]})

    def test_hold_invalid_schema(self) -> None:
        m = copy.deepcopy(build_passing_manifest())
        m["commercial"]["machine_to_machine"]["execution_authority_granted"] = True
        with tempfile.TemporaryDirectory() as tmp:
            repo = write_repo(Path(tmp), m, build_full_readme())
            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "HOLD")
            self.assertIn("HOLD_SCHEMA_INVALID", {h["code"] for h in res["hold_triggers"]})

    def test_cli_json_output_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = write_repo(Path(tmp), build_passing_manifest(), build_full_readme())
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), str(repo), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["decision"], "PASS")
            self.assertEqual(payload["exit_code"], 0)
            self.assertEqual(payload["standard"], "VGS-004")
            self.assertEqual(payload["version"], "1.1.0")

    def test_v11_payload_receipt_and_lf_mode_pass_and_tamper_hold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            inner_digest = hashlib.sha256(b"payload-body").hexdigest()
            raw_lf = json.dumps({"ok": True, "receiptSha256": inner_digest}, indent=2) + "\n"
            raw_crlf = raw_lf.replace("\n", "\r\n").encode("utf-8")
            (repo / "receipt.json").write_bytes(raw_crlf)
            lf_sha = hashlib.sha256(raw_lf.encode("utf-8")).hexdigest()

            m = build_passing_manifest()
            m["verification"]["evidence"][0]["artifact_url"] = "./receipt.json"
            m["verification"]["evidence"][0]["artifact_sha256"] = lf_sha
            m["verification"]["evidence"][0]["line_ending_mode"] = "lf"
            m["verification"]["evidence"][0]["payload_receipt_sha256"] = inner_digest
            m["extensions"] = {**m.get("extensions", {}), "VGS-004-EVD": {**m.get("extensions", {}).get("VGS-004-EVD", {}), "hardware_qualification_required": False}}
            write_repo(repo, m, build_full_readme())
            (repo / "receipt.json").write_bytes(raw_crlf)
            res = vgs.validate_repo(repo)
            self.assertEqual(res["decision"], "PASS", res)
            self.assertEqual(res["evidence_checks"][0]["payload_hash_check"], "MATCH")

            # Negative: wrong payload_receipt_sha256 -> HOLD_EVIDENCE_PAYLOAD_HASH_MISMATCH
            m["verification"]["evidence"][0]["payload_receipt_sha256"] = "0" * 64
            (repo / "veklom.yaml").write_text(yaml.safe_dump(m, sort_keys=False), encoding="utf-8")
            bad = vgs.validate_repo(repo)
            self.assertEqual(bad["decision"], "HOLD")
            self.assertIn("HOLD_EVIDENCE_PAYLOAD_HASH_MISMATCH", {h["code"] for h in bad["hold_triggers"]})

    def test_v11_jsonl_ledger_chain_continuity_and_break_hold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            h0 = hashlib.sha256(b"b0").hexdigest()
            h1 = hashlib.sha256(b"b1").hexdigest()
            ledger_bytes = (
                json.dumps({"blockIndex": 0, "prevHash": "0" * 64, "hash": h0}) + "\n"
                + json.dumps({"blockIndex": 1, "prevHash": h0, "hash": h1}) + "\n"
            ).encode("utf-8")
            (repo / "ledger.jsonl").write_bytes(ledger_bytes)
            m = build_passing_manifest()
            m["verification"]["evidence"][0]["artifact_url"] = "./ledger.jsonl"
            m["verification"]["evidence"][0]["artifact_sha256"] = hashlib.sha256(ledger_bytes).hexdigest()
            m["verification"]["evidence"][0]["ledger_head_hash"] = h1
            write_repo(repo, m, build_full_readme())
            (repo / "ledger.jsonl").write_bytes(ledger_bytes)
            ok = vgs.validate_repo(repo)
            self.assertEqual(ok["decision"], "PASS", ok)
            self.assertEqual(ok["evidence_checks"][0]["ledger_chain_check"], "MATCH")

            # Negative: break prevHash link
            broken_bytes = (
                json.dumps({"blockIndex": 0, "prevHash": "0" * 64, "hash": h0}) + "\n"
                + json.dumps({"blockIndex": 1, "prevHash": "f" * 64, "hash": h1}) + "\n"
            ).encode("utf-8")
            (repo / "ledger.jsonl").write_bytes(broken_bytes)
            m["verification"]["evidence"][0]["artifact_sha256"] = hashlib.sha256(broken_bytes).hexdigest()
            (repo / "veklom.yaml").write_text(yaml.safe_dump(m, sort_keys=False), encoding="utf-8")
            bad = vgs.validate_repo(repo)
            self.assertEqual(bad["decision"], "HOLD")
            self.assertIn("HOLD_EVIDENCE_LEDGER_CHAIN_INVALID", {h["code"] for h in bad["hold_triggers"]})


if __name__ == "__main__":
    unittest.main(verbosity=2)
