"""Static HTML evidence report (closes audit #5: HTML injection).

Defenses, in layers:
  1. every untrusted value passes terminal.safe() (control/bidi neutralized),
     then html.escape(quote=True) — including attribute contexts
  2. no JavaScript, no external resources, no inline event handlers
  3. a restrictive CSP meta tag as defense-in-depth
Self-contained: open it in a browser or hand it to someone.
"""
from __future__ import annotations

import html

from . import terminal

_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
_CSS = ("body{font-family:system-ui,sans-serif;margin:2rem;max-width:60rem}"
        "table{border-collapse:collapse;width:100%;margin:1rem 0}"
        "th,td{border:1px solid #ccc;padding:.4rem .6rem;text-align:left;vertical-align:top}"
        "th{background:#f2f2f2}code{word-break:break-all}")


def _h(v):
    return html.escape(terminal.safe("" if v is None else str(v)), quote=True)


def _table(headers, rows):
    out = ["<table><thead><tr>"]
    out += [f"<th>{_h(h)}</th>" for h in headers]
    out.append("</tr></thead><tbody>")
    for r in rows:
        out.append("<tr>" + "".join(f"<td>{_h(c)}</td>" for c in r) + "</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def to_html(a) -> str:
    eff = a.get("effective_scan") or {}
    q = a.get("quarantine")
    filename = eff.get("filename") or (q.get("original_filename") if q else "?")
    verdict = (eff.get("verdict") or a.get("verdict") or "unknown").upper()
    score = eff.get("risk_score")
    if score is None:
        score = a.get("risk_score")
    score_disp = "?" if score is None else score

    p = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"]
    p.append('<meta http-equiv="Content-Security-Policy" content="' + _CSP + '">')
    p.append(f"<title>Evidence Report {_h(a['sha256'][:16])}</title>")
    p.append(f"<style>{_CSS}</style></head><body>")
    p.append(f"<h1>Evidence Report</h1><p><code>{_h(a['sha256'])}</code></p>")
    p.append("<h2>Summary</h2>")
    p.append(_table(["Field", "Value"], [
        ("Filename", filename),
        ("Type", eff.get("file_type") or "?"),
        ("Effective verdict", f"{verdict} (score {score_disp}/100)"),
        ("Quarantine", q["status"] if q else "not quarantined"),
        ("Scanner / rules",
         f"{eff.get('scanner_version', '?')} / {eff.get('rules_version', '?')}"),
    ]))
    av = a.get("analyst_verdict")
    if av:
        p.append("<h2>Analyst verdict</h2>")
        p.append(_table(["Verdict", "When", "Rules", "Note"],
                        [(av["verdict"], av["created_at"], av["rules_version"],
                          av.get("note") or "")]))
    p.append(f"<h2>Findings ({len(a['findings'])})</h2>")
    p.append(_table(["Severity", "Rule", "Detector", "Description"],
                    [(f["severity"], f["rule_id"], f["detector"], f["description"])
                     for f in a["findings"]]))
    p.append("<h2>Scan history</h2>")
    p.append(_table(["id", "scanned_at", "verdict", "score", "static", "behavioral"],
                    [(s["id"], s["scanned_at"], s["verdict"], s["risk_score"],
                      s["static_status"], s["behavioral_status"])
                     for s in a["scan_history"]]))
    p.append("<h2>Quarantine audit</h2>")
    if a["quarantine_audit"]:
        p.append(_table(["When", "Action", "Detail"],
                        [(x["acted_at"], x["action"], x["detail"] or "")
                         for x in a["quarantine_audit"]]))
    else:
        p.append("<p>No quarantine actions recorded.</p>")
    p.append("</body></html>")
    return "".join(p)
