# SovereignScan

Local, self-sovereign file inspection. Own your rules, evidence, and history.
No cloud. No external feeds. Absence of evidence is never proof of safety.

## Quickstart
    python3 -m venv .venv && source .venv/bin/activate
    pip install -e ".[dev]"
    pytest -q
    dsc scan ~/Downloads/somefile.pdf
    dsc history
    dsc stats

## Status
- [x] M1 Foundation: hash, identify, record, report (verdict always UNKNOWN)
- [ ] M2 Static detectors  - [ ] M3 Decision engine  - [ ] M4 Behavioral
- [ ] M5 Quarantine        - [ ] M6 Proxy            - [ ] M7 Dashboard
