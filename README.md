<div align="center">
<img src="./assets/veklom-logo.svg" alt="VEKLOM" width="240">

# VGS-004 Corporate Release Gate v1.0

### Canonical schema, validator CLI, Automatic HOLD controls, and CI gate for every VEKLOM repository.

**A VEKLOM Technology Standard** · **Single Canonical Repository:** `veklom-dev/vgs-004-standard`

[Website](https://veklom.com/) | [Schema](./schemas/veklom.schema.json) | [Validator](./scripts/validate_vgs004.py) | [Tests](./scripts/test_vgs004.py) | [Security](./SECURITY.md) | [Licensing](./LICENSE)
</div>

---

> **Canonical notice:** This repository (`https://github.com/veklom-dev/vgs-004-standard`) is the single canonical source of truth for **VGS-004 Corporate Release Gate v1.0**. Older mirror repositories (such as `veklom-dev/vgs-004`) are retained for historical reference only.

# 01. Corporate & Product Identity

| Field | Value |
|---|---|
| Legal Entity | Veklom Inc. |
| Jurisdiction | Canada |
| Corporate Statute | Canada Business Corporations Act (CBCA) |
| Standard | VGS-004 Corporate Release Gate |
| Product ID | `VKLM-STD-004` |
| Version | `1.0.0` |
| Development Status | `IMPLEMENTED` |
| Verification Status | `VERIFIED_LOCAL` (CI verification pending post-push) |
| Ownership Status | `PENDING_VERIFICATION` |
| License | All Rights Reserved — Evaluation & Discovery Only (`./LICENSE`) |
| Security Contact | `security@veklom.com` |
| Last Reviewed | `2026-12-29` |

---

# 02. Mandatory 4-State Release Decision

`scripts/validate_vgs004.py` evaluates any repository and emits one of four deterministic decisions:

| Decision | Meaning | Default Exit Code |
|---|---|---|
| `PASS` | Valid `veklom.yaml` manifest, zero Automatic HOLD triggers, zero warnings. | `0` |
| `CONDITIONAL_PASS` | Valid `veklom.yaml` manifest, zero Automatic HOLD triggers, one or more draft/non-blocking warnings or open gates. | `0` (`1` with `--strict`) |
| `HOLD` | One or more Automatic HOLD triggers fired (or invalid manifest schema). Release blocked. | `1` |
| `NOT_ASSESSED` | No `veklom.yaml` manifest present and no secret/PII Automatic HOLD trigger hit. | `1` (`0` with `--allow-unassessed`) |

---

# 03. Seven VGS-004 v1.0 Extensions

Existing `v1.0.0-draft` manifests remain backwards-compatible. v1.0 adds optional structured extension blocks under `extensions:` in `veklom.yaml` (validated by Draft 2020-12 JSON Schema in [`./schemas/veklom.schema.json`](./schemas/veklom.schema.json)):

| Extension | Control Domain |
|---|---|
| `VGS-004-IP` | Chain-of-title ownership, legal owner, assignment status, third-party dependency review, patent disclosure status, publication authorization |
| `VGS-004-SEC` | Secret scan & history scan status, push protection, private vulnerability reporting, dependency audit, rotation status |
| `VGS-004-EVD` | Evidence taxonomy (`VERIFIED_LOCAL`, `VERIFIED_CI`, `VERIFIED_CLEAN_HOST`, `OPEN_GATE`), CI run links, hardware/certification claim tracking, artifact hashes |
| `VGS-004-REL` | Release decision (`PASS`/`CONDITIONAL_PASS`/`HOLD`/`NOT_ASSESSED`), channel, signing status, provenance, rollback plan, approvers |
| `VGS-004-CORP` | Corporate entity identity, governing statute, incorporation status, counsel review status, public PII redaction |
| `VGS-004-DISC` | Canonical repository URL, mirror tracking, pinned profile status, `llms.txt` ref, no-execution-authority boundary |
| `VGS-004-SBOM` | SBOM availability, format (`CycloneDX`/`SPDX`), spec version, path, SHA-256, license scan completion |

---

# 04. Automatic HOLD Triggers

Any of the following immediately forces decision **`HOLD`** (exit code `1`):

1. **Secret pattern hit** (`HOLD_SECRET_PATTERN`) in `veklom.yaml` or `README.md` (values are always redacted in output).
2. **Restricted public identifier leak** (`HOLD_PUBLIC_PII_PATTERN`) in `veklom.yaml` or `README.md` (values are always redacted in output).
3. **Missing `LICENSE` file or missing license decision** (`HOLD_MISSING_LICENSE_FILE`, `HOLD_MISSING_LICENSE_DECISION`).
4. **Unverified ownership when `approved_for_publication: true`** (`HOLD_UNVERIFIED_OWNERSHIP`).
5. **Unsupported hardware or regulatory certification claim** (`HOLD_UNSUPPORTED_CLAIM`) — claims such as FIPS, SOC 2, ISO 27001, Lean 4 proof completion, or bare-metal/TPM/PKU verification without matching strong evidence (`CI_VERIFIED`, `VERIFIED_CI`, `VERIFIED_CLEAN_HOST`, or `INDEPENDENTLY_REPRODUCED`). Negated disclaimers and fenced examples are excluded.
6. **Missing or pending evidence for a `VERIFIED` capability** (`HOLD_MISSING_EVIDENCE_FOR_VERIFIED`).
7. **Schema validation failure** (`HOLD_SCHEMA_INVALID`).
8. **Self-declared open secret-rotation gate** (`HOLD_SECRET_ROTATION_OPEN`: `VGS-004-SEC` `FAIL_REQUIRES_ROTATION` / `FAIL` / `OPEN_HUMAN_GATE`) or **self-declared release hold** (`HOLD_DECLARED_RELEASE_HOLD`: `VGS-004-REL.release_decision: HOLD`) — case- and whitespace-normalized.
9. **Evidence authenticity failures** (`HOLD_EVIDENCE_ARTIFACT_MISSING`, `HOLD_EVIDENCE_HASH_INVALID`, `HOLD_EVIDENCE_HASH_MISMATCH`, `HOLD_EVIDENCE_COMMIT_UNKNOWN`) — verifies local evidence files exist within the repository, validates 64-char SHA-256 digests on disk, and checks `source_commit` via `git cat-file -t` (emitting `WARN_EVIDENCE_COMMIT_DIVERGED` if a valid commit is not an ancestor of `HEAD`).

---

# 05. Usage & Verification

```bash
pip install pyyaml jsonschema

# Run unit & negative HOLD test suite
python scripts/test_vgs004.py

# Validate a repository (human-readable)
python scripts/validate_vgs004.py /path/to/repo

# Machine-readable JSON output
python scripts/validate_vgs004.py /path/to/repo --json

# Strict CI mode (fails on CONDITIONAL_PASS)
python scripts/validate_vgs004.py /path/to/repo --strict

# Batch inventory mode (exit 0 on NOT_ASSESSED, still fails on HOLD)
python scripts/validate_vgs004.py /path/to/repo --json --allow-unassessed
```

---

# 19. Federal Incorporation Disclaimer & Legal Notices

Veklom Inc. is a Canadian corporation incorporated under the *Canada Business Corporations Act* (CBCA). Federal incorporation does not constitute Government of Canada endorsement, regulatory certification, approval of software or security claims, patent protection, trademark registration, automatic transfer of intellectual property, or a guarantee of commercial or technical performance.

Public availability of this repository is for evaluation and discovery only unless otherwise granted by a separate written agreement with Veklom Inc. (`./LICENSE`).

---

<div align="center">

**VEKLOM**  
*Where Cloud Meets Its Private Side.*  
[https://veklom.com](https://veklom.com) · Standard: `VGS-004` (`1.0.0`) · Last Reviewed: `2026-12-29`

</div>
