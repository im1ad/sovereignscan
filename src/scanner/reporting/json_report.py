"""Structured evidence reports. Atomic write + 0600."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path


def build_report(*, sha256, metadata, magic, scan_id, scanner_version,
                 rules_version, static_status, behavioral_status, findings,
                 verdict, verdict_reason, risk_level="unknown", risk_score=None,
                 static_details=None, risk_breakdown=None, intelligence=None,
                 policy_version=None) -> dict:
    return {
        "scan_id": scan_id,
        "sha256": sha256,
        "filename": metadata.filename,
        "file_type": magic.description,
        "mime_type": magic.mime_type,
        "identification_engine": magic.engine,
        "scanner_version": scanner_version,
        "rules_version": rules_version,
        "policy_version": policy_version,
        "metadata": metadata.to_dict(),
        "analysis": {
            "static": static_status,
            "behavioral": behavioral_status,
            "static_details": static_details or {},
        },
        "risk": {"level": risk_level, "score": risk_score,
                 "breakdown": risk_breakdown or {}},
        "intelligence": intelligence or {},
        "findings": findings,
        "verdict": verdict,
        "verdict_reason": verdict_reason,
    }


def write_report(report: dict, reports_dir: Path) -> Path:
    dest = reports_dir / f"{report['sha256']}.scan-{report['scan_id']}.json"
    fd, tmp = tempfile.mkstemp(dir=reports_dir, prefix=".report-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
            f.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return dest
