"""Detonation orchestration: library entry point shared by CLI and harnesses.

Scan, gate, detonate, combine static + behavioral findings, re-assess, persist.
No printing, no exit codes — callers decide presentation. Because the CLI calls
this too, an external benchmark measures production behaviour, not a copy.
"""
from __future__ import annotations

from ..detection.verdict import assess
from ..intelligence import database as db
from ..pipeline import scan_file
from ..reporting.json_report import write_report
from ..static_analysis import elf
from . import analyzer
from . import detonate as det

REFUSALS = ("not_elf", "no_golden_image")


def scan_and_detonate(path, cfg, timeout: int = 120):
    """Returns (report, status). Status is the behavioral status, or a refusal."""
    report, _ = scan_file(path, cfg)
    if report["mime_type"] not in elf.ELF_MIMES:
        return report, "not_elf"
    golden = cfg.data_dir / "vm" / "golden.qcow2"
    if not golden.exists():
        return report, "no_golden_image"

    workdir = cfg.data_dir / "vm" / "runs" / report["sha256"][:16]
    events, status = det.detonate(path, golden, workdir, timeout=timeout)
    bfindings = analyzer.analyze_events(events)
    combined = report["findings"] + bfindings

    conn = db.connect(cfg.db_path)
    try:
        db.insert_behavior_events(conn, report["scan_id"], events)
        db.insert_findings(conn, report["scan_id"], bfindings)
        db.set_behavioral_status(conn, report["scan_id"], status)
        analyst = db.latest_analyst_verdict(conn, report["sha256"])
        effective = report["analysis"]["static"]
        if status != "completed":
            effective = "partial"   # failed detonation = incomplete, fail-closed
        assessment = assess(combined, effective, analyst)
        db.update_scan_assessment(conn, report["scan_id"],
                                  assessment["verdict"], assessment["level"],
                                  assessment["score"])
        conn.commit()
    finally:
        conn.close()

    report["findings"] = combined
    report["analysis"]["behavioral"] = status
    report["analysis"]["behavior_events"] = len(events)
    report["risk"] = {"level": assessment["level"],
                      "score": assessment["score"],
                      "breakdown": assessment["breakdown"]}
    report["verdict"] = assessment["verdict"]
    report["verdict_reason"] = assessment["reason"]
    write_report(report, cfg.reports_dir)
    return report, status
