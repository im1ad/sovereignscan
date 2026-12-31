"""Add orig_name to the manifest by re-deriving basenames from dpkg lists.

Bytes stay content-addressed; the name is metadata the runner presents to the
scanner, so filename rules are measured on real names, not '<sha>.bin'.
"""
from __future__ import annotations

import argparse
import csv
from pathlib import Path

from scanner.collector.hashing import sha256_file
from scanner.reporting import terminal

from . import dataset
from .build_goodware import candidates


def enrich(data_dir, max_bytes=8 * 1024 * 1024):
    data_dir = Path(data_dir).expanduser().resolve()
    names = {}
    for _pkg, p, _size in candidates(max_bytes):
        try:
            sha = sha256_file(p)
        except OSError:
            continue
        names.setdefault(sha, p.name)
    csvp = data_dir / "ground_truth.csv"
    with open(csvp, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    with open(csvp, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=dataset.FIELDS)
        w.writeheader()
        for r in rows:
            r["orig_name"] = terminal.safe(names.get(r["sha256"], "")) or ""
            w.writerow({k: r.get(k, "") for k in dataset.FIELDS})
    print(f"enriched {len(rows)} rows; named {sum(1 for r in rows if r['orig_name'])}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data-dir", default="~/sovereign-bench-data")
    a = ap.parse_args()
    enrich(a.data_dir)


if __name__ == "__main__":
    main()
