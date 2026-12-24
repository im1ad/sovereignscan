"""Common finding format. Every detector emits these; the M3 decision
engine consumes them without knowing which detector produced them."""
from __future__ import annotations

SEVERITIES = ("info", "low", "medium", "high")


def make_finding(detector: str, rule_id: str, severity: str,
                 description: str, **evidence) -> dict:
    if severity not in SEVERITIES:
        raise ValueError(f"invalid severity: {severity!r}")
    return {
        "detector": detector,
        "rule_id": rule_id,
        "severity": severity,
        "description": description,
        "evidence": evidence,
    }
