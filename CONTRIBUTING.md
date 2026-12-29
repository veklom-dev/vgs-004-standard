# Contributing to VGS-004 Corporate Release Gate

This repository hosts the canonical **VGS-004 Corporate Release Gate v1.0** specification, JSON Schema, validator CLI, and test suite maintained by **Veklom Inc.**

## Contribution Status

Public availability is for evaluation and discovery only (`LICENSE`). External pull requests are reviewed selectively and require explicit written agreement regarding intellectual property assignment before merge.

## Local Validation

Before proposing changes:

```bash
pip install pyyaml jsonschema
python scripts/test_vgs004.py
python scripts/validate_vgs004.py . --json
```

## Non-Negotiable Rules

1. **Zero secrets or non-public PII:** Never commit credentials, tokens, private keys, tax/business numbers, personal street addresses, or internal infrastructure IP/port tables.
2. **Evidence before claims:** Never mark a capability `VERIFIED` or claim hardware/regulatory certifications without matching CI, clean-host, or independent evidence.
3. **Preserve existing licenses:** Never overwrite an existing OSI license with a proprietary license (or vice versa) without written legal authorization.
4. **No force-pushes:** Keep git history append-only and auditable.
5. **Test every rule:** Any change to `schemas/veklom.schema.json` or `scripts/validate_vgs004.py` must include corresponding tests in `scripts/test_vgs004.py`.
