"""Evidence export: canonical assessment -> JSON or incident-report markdown.

Untrusted fields are sanitized at the render boundary: control/bidi chars
neutralized, HTML escaped (markdown can carry inline HTML), pipes escaped
so table cells can't break. This carries the audit's injection discipline.
"""
from __future__ import annotations

import html
import json

from . import terminal


def to_json(a) -> str:
    return json.dumps(a, indent=2, ensure_ascii=False)


def _md(text) -> str:
    s = terminal.safe(text)
    s = html.escape(s, quote=False)
    return s.replace("|", "\\|").replace("\n", " ")


def to_markdown(a) -> str:
    eff = a.get("effective_scan") or {}
    q = a.get("quarantine")
    filename = eff.get("filename") or (q.get("original_filename") if q else "?")
    verdict = (eff.get("verdict") or a.get("verdict") or "unknown").upper()
    score = eff.get("risk_score")
    if score is None:
        score = a.get("risk_score")
    score_disp = score if score is not None else "?"
    L = [f"# Evidence Report — {a['sha256']}", "", "## Summary"]
    L.append(f"- Filename: {_md(filename)}")
    L.append(f"- Type: {_md(eff.get('file_type') or '?')}")
    L.append(f"- Effective verdict: **{verdict}** (score {score_disp}/100)")
    L.append(f"- Quarantine: {q['status'] if q else 'not quarantined'}")
    av = a.get("analyst_verdict")
    if av:
        L.append(f"- Analyst verdict: {av['verdict']} ({av['created_at']}, rules {av['rules_version']})")
    L.append(f"- Scanner / rules: {eff.get('scanner_version', '?')} / {eff.get('rules_version', '?')}")
    L.append("")
    L.append(f"## Findings ({len(a['findings'])})")
    L.append("| Severity | Rule | Detector | Description |")
    L.append("|---|---|---|---|")
    for f in a["findings"]:
        L.append(f"| {_md(f['severity']).upper()} | {_md(f['rule_id'])} | "
                 f"{_md(f['detector'])} | {_md(f['description'])} |")
    L.append("")
    L.append("## Scan history")
    L.append("| id | scanned_at | verdict | score | static | behavioral |")
    L.append("|---|---|---|---|---|---|")
    for s in a["scan_history"]:
        L.append(f"| {s['id']} | {s['scanned_at']} | {s['verdict']} | {s['risk_score']} | "
                 f"{s['static_status']} | {s['behavioral_status']} |")
    L.append("")
    L.append("## Quarantine audit")
    if a["quarantine_audit"]:
        L.append("| when | action | detail |")
        L.append("|---|---|---|")
        for x in a["quarantine_audit"]:
            L.append(f"| {x['acted_at']} | {x['action']} | {_md(x['detail'] or '')} |")
    else:
        L.append("_No quarantine actions recorded._")
    L.append("")
    return "\n".join(L)
