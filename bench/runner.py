"""Static-only benchmark runner. Calls the production scan_file() — no copy.

Scans into an isolated workspace (own DB + reports) so the benchmark never
pollutes the production intelligence store. Per-sample JSON is the source of
truth; re-runs resume by skipping existing results.
"""
from __future__ import annotations

import argparse
import os
import json
import time
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from scanner.config import ScannerConfig
from scanner.detection.verdict import POLICY_VERSION
from scanner.pipeline import RULES_VERSION, scan_file
from scanner.reporting import terminal

from . import dataset


def _scanner_version():
    try:
        return version("sovereignscan")
    except PackageNotFoundError:
        return "dev"



def _safe_name(name):
    """Basename FIRST, then sanitize.

    Order matters: replacing separators before taking the basename turns
    '../../etc/passwd' into one opaque component and defeats the traversal
    strip. Same class as checking is_symlink() before resolve().
    """
    raw = (name or "").replace("\\", "/")
    base = raw.rsplit("/", 1)[-1]
    base = terminal.safe(base)
    base = base.replace("/", "_").replace("\\", "_")
    return "" if base in ("", ".", "..") else base


def _cfg(workspace):
    workspace = Path(workspace).expanduser().resolve()
    (workspace / "reports").mkdir(parents=True, exist_ok=True)
    (workspace / "quarantine").mkdir(parents=True, exist_ok=True)
    return ScannerConfig(data_dir=workspace, reports_dir=workspace / "reports",
                         quarantine_dir=workspace / "quarantine",
                         db_path=workspace / "bench.db",
                         max_file_size=8 * 1024 * 1024, hash_chunk_size=65536,
                         log_level="WARNING")


def run(data_dir, workspace, split="test", label=None, limit=None, force=False):
    data_dir = Path(data_dir).expanduser().resolve()
    workspace = Path(workspace).expanduser().resolve()
    rows = dataset.load(data_dir / "ground_truth.csv")
    problems = dataset.verify_files(rows, data_dir)
    if problems:
        raise SystemExit(f"corpus invalid: {problems[:5]}")
    rows = [r for r in rows if r.split == split and (label is None or r.label == label)]
    if limit:
        rows = rows[:limit]

    cfg = _cfg(workspace)
    results = workspace / "results"
    results.mkdir(parents=True, exist_ok=True)
    sv = _scanner_version()
    done = skipped = errors = 0
    for i, row in enumerate(rows, 1):
        out = results / f"{row.sha256}.json"
        if out.exists() and not force:
            skipped += 1
            continue
        staging = workspace / "staging" / row.sha256
        staging.mkdir(parents=True, exist_ok=True)
        name = _safe_name(row.orig_name) or f"{row.sha256}.bin"
        sp = staging / name
        t0 = time.monotonic()
        try:
            if sp.exists() or sp.is_symlink():
                sp.unlink()
            os.link(row.path(data_dir), sp)
            report, _ = scan_file(sp, cfg)
            rec = {"sha256": row.sha256, "label": row.label, "split": row.split,
                   "source": row.source, "package": row.package,
                   "verdict": report["verdict"],
                   "risk_score": report["risk"]["score"],
                   "risk_level": report["risk"]["level"],
                   "findings": [f["rule_id"] for f in report["findings"]],
                   "static_status": report["analysis"]["static"],
                   "behavioral_status": report["analysis"].get("behavioral", "not_implemented"),
                   "file_type": report.get("file_type"),
                   "mime_type": report.get("mime_type"),
                   "scanner_version": sv, "rules_version": RULES_VERSION,
                   "policy_version": POLICY_VERSION,
                   "static_latency_s": round(time.monotonic() - t0, 4)}
        except Exception as e:                     # a crash is a result, not a stop
            errors += 1
            rec = {"sha256": row.sha256, "label": row.label, "split": row.split,
                   "source": row.source, "package": row.package,
                   "verdict": "unknown", "risk_score": None, "risk_level": "unknown",
                   "findings": [], "static_status": "error", "error": str(e)[:200],
                   "scanner_version": sv, "rules_version": RULES_VERSION,
                   "policy_version": POLICY_VERSION,
                   "static_latency_s": round(time.monotonic() - t0, 4)}
        finally:
            sp.unlink(missing_ok=True)
            try:
                staging.rmdir()
            except OSError:
                pass
        out.write_text(json.dumps(rec, indent=2))
        done += 1
        if i % 200 == 0:
            print(f"progress {i}/{len(rows)}", flush=True)
    print(f"done={done} skipped={skipped} errors={errors} total={len(rows)}")
    print("results:", results)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data-dir", default="~/sovereign-bench-data")
    ap.add_argument("--workspace", default="~/sovereign-bench-data/.bench")
    ap.add_argument("--split", default="test")
    ap.add_argument("--label", default=None)
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    run(a.data_dir, a.workspace, a.split, a.label, a.limit, a.force)


if __name__ == "__main__":
    main()
