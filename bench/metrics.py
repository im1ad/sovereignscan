"""Confusion / FPR metrics from per-sample results. No scanning here.

For a benign-only run we report FPR (strict: HIGH) and flag-rate (REVIEW+HIGH,
the analyst-workload cost), plus the inconclusive rate. UNKNOWN / partial /
error are NEVER counted as benign — they are reported separately.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path


def load_results(results_dir):
    return [json.loads(p.read_text()) for p in sorted(Path(results_dir).glob("*.json"))]


def _conclusive(r):
    return (r.get("static_status") == "completed"
            and r.get("verdict") not in ("unknown", None))


def _p95(xs):
    if not xs:
        return None
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(0.95 * len(xs)))]


def summarize(records):
    benign = [r for r in records if r["label"] == "benign"]
    mal = [r for r in records if r["label"] == "malicious"]
    bc = [r for r in benign if _conclusive(r)]
    bi = [r for r in benign if not _conclusive(r)]
    fp_strict = [r for r in bc if r["verdict"] == "high"]
    fp_flag = [r for r in bc if r["verdict"] in ("review", "high")]
    lat = [r["static_latency_s"] for r in records if r.get("static_latency_s") is not None]

    by_type = {}
    for r in bc:
        mt = (r.get("mime_type") or "?").split(";")[0]
        d = by_type.setdefault(mt, {"n": 0, "flagged": 0})
        d["n"] += 1
        if r["verdict"] in ("review", "high"):
            d["flagged"] += 1

    return {
        "n_benign": len(benign), "n_malicious": len(mal),
        "benign_conclusive": len(bc), "benign_inconclusive": len(bi),
        "inconclusive_rate": (len(bi) / len(benign)) if benign else None,
        "fpr_strict": (len(fp_strict) / len(bc)) if bc else None,
        "flag_rate": (len(fp_flag) / len(bc)) if bc else None,
        "top_fp_rules": Counter(rule for r in fp_flag for rule in r["findings"]).most_common(10),
        "by_type": by_type,
        "latency_mean_s": (sum(lat) / len(lat)) if lat else None,
        "latency_p95_s": _p95(lat),
        "tpr": None,   # requires malicious samples; added when corpus has them
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--workspace", default="~/sovereign-bench-data/.bench")
    ap.add_argument("--split", default="test")
    a = ap.parse_args()
    ws = Path(a.workspace).expanduser().resolve()
    results = ws / "results"
    if not results.is_dir():
        raise SystemExit(f"no results directory: {results} — run bench.runner first")
    records = [r for r in load_results(results) if r.get("split") == a.split]
    if not records:
        raise SystemExit(f"no results for split={a.split!r} in {results}")
    s = summarize(records)
    print(json.dumps(s, indent=2))
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "summary.json").write_text(json.dumps(s, indent=2))


if __name__ == "__main__":
    main()
