"""Record a measured baseline with versions and caveats, so runs are diffable.

A benchmark without a recorded baseline is just a folder of results.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from scanner.detection.verdict import POLICY_VERSION
from scanner.pipeline import RULES_VERSION


def record(workspace, name, split, caveats):
    ws = Path(workspace).expanduser().resolve()
    summary = json.loads((ws / "summary.json").read_text())
    try:
        sv = version("sovereignscan")
    except PackageNotFoundError:
        sv = "dev"
    rec = {"name": name, "recorded_at": datetime.now(timezone.utc).isoformat(),
           "split": split, "scanner_version": sv, "rules_version": RULES_VERSION,
           "policy_version": POLICY_VERSION, "caveats": caveats, "metrics": summary}
    out = Path(__file__).parent / "baselines" / f"{name}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rec, indent=2))
    print("recorded:", out)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--workspace", default="~/sovereign-bench-data/.bench")
    ap.add_argument("--name", required=True)
    ap.add_argument("--split", default="test")
    ap.add_argument("--caveat", action="append", default=[])
    a = ap.parse_args()
    record(a.workspace, a.name, a.split, a.caveat)


if __name__ == "__main__":
    main()
