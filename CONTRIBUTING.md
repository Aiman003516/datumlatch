# Contributing to DatumLatch

Thank you for helping improve deterministic ROS 2 system-contract verification.

## License & Developer Certificate of Origin (DCO)

DatumLatch is open-source under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).

To ensure clean provenance for all contributors:
1. All commits must include a Developer Certificate of Origin (DCO) sign-off:
   ```bash
   git commit -s -m "fix: ..."
   ```
2. By submitting a Pull Request, your contribution is provided under the standard terms of Apache-2.0 (Section 5 — Submission of Contributions), with no separate contributor license agreement required.

## Local Development & Verification

```bash
pip install -e ".[dev]"
pytest -q
```
