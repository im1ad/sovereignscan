from __future__ import annotations

import re

# C0/C1 controls AND Unicode bidi overrides/isolates (RTLO is a format char).
_UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def safe(text) -> str:
    return _UNSAFE.sub("\ufffd", str(text))


def print_scan(report: dict, report_path) -> None:
    print(f"SHA-256   : {report['sha256']}")
    print(f"Filename  : {safe(report['filename'])}")
    print(f"Type      : {safe(report['file_type'])}  [{report['identification_engine']}]")
    print(f"Size      : {report['metadata']['size_bytes']} bytes")
    print(f"Static    : {report['analysis']['static']}")
    print(f"Behavioral: {report['analysis']['behavioral']}")
    risk = report.get("risk", {})
    print(f"Risk      : {str(risk.get('level', '?')).upper()} (score {risk.get('score')}/100)")
    findings = report.get("findings", [])
    print(f"Findings  : {len(findings)}")
    for f in findings:
        print(f"  [{f['severity'].upper():<6}] {f['rule_id']} "
              f"({f['detector']}) - {safe(f['description'])}")
    print(f"Verdict   : {report['verdict'].upper()} — {report['verdict_reason']}")
    print(f"Report    : {report_path}")


def print_history(rows) -> None:
    if not rows:
        print("No scans recorded yet.")
        return
    print(f"{'ID':>4}  {'VERDICT':<8}  {'TYPE':<30}  FILENAME")
    for r in rows:
        print(f"{r['id']:>4}  {r['verdict']:<8}  "
              f"{safe(r['file_type'] or '?')[:30]:<30}  {safe(r['filename'])}")
