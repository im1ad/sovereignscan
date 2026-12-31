"""Build a benign ELF corpus from dpkg-owned files on this system.

Guaranteed-benign, current, realistic. Reads /var/lib/dpkg/info/*.list directly
(no per-package subprocess), skips symlinks, dedups by SHA-256, stores every
file non-executable (0600) under a hash name. Nothing here is ever executed.

Files larger than the scanner's cap are excluded: they would be refused as
UNKNOWN and would inflate the inconclusive rate rather than measure FPR.
"""
from __future__ import annotations

import argparse
import csv
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path

from scanner.collector.hashing import sha256_file
from .dataset import FIELDS, split_for

DPKG_INFO = Path("/var/lib/dpkg/info")


def candidates(max_bytes):
    for lst in sorted(DPKG_INFO.glob("*.list")):
        pkg = lst.stem.split(":")[0]
        try:
            lines = lst.read_text(errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            p = Path(line)
            try:
                if p.is_symlink() or not p.is_file():
                    continue
                size = p.stat().st_size
                if size == 0 or size > max_bytes:
                    continue
                with open(p, "rb") as f:
                    if f.read(4) != b"\x7fELF":
                        continue
            except OSError:
                continue
            yield pkg, p, size


def build(dest, max_bytes, limit=None):
    dest = Path(dest).expanduser().resolve()
    benign = dest / "benign"
    benign.mkdir(parents=True, exist_ok=True)
    os.chmod(dest, 0o700)
    os.chmod(benign, 0o700)

    csv_path = dest / "ground_truth.csv"
    seen = set()
    if csv_path.exists():
        with open(csv_path, newline="", encoding="utf-8") as f:
            seen = {r["sha256"] for r in csv.DictReader(f)}
    new_file = not csv_path.exists() or csv_path.stat().st_size == 0
    today = datetime.now(timezone.utc).date().isoformat()

    added = dupes = unreadable = 0
    with open(csv_path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new_file:
            w.writeheader()
        for pkg, p, size in candidates(max_bytes):
            try:
                sha = sha256_file(p)
            except OSError:
                unreadable += 1
                continue
            if sha in seen:
                dupes += 1
                continue
            seen.add(sha)
            out = benign / f"{sha}.bin"
            shutil.copyfile(p, out)
            os.chmod(out, 0o600)
            w.writerow({"sha256": sha, "label": "benign", "split": split_for(sha),
                        "source": "dpkg", "package": pkg, "size": size,
                        "collection_date": today})
            added += 1
            if limit and added >= limit:
                break
    return added, dupes, unreadable


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dest", default="~/sovereign-bench-data")
    ap.add_argument("--max-bytes", type=int, default=8 * 1024 * 1024)
    ap.add_argument("--limit", type=int, default=None)
    a = ap.parse_args()
    added, dupes, unreadable = build(a.dest, a.max_bytes, a.limit)
    print(f"added={added} deduped={dupes} unreadable={unreadable}")
    print("manifest:", Path(a.dest).expanduser().resolve() / "ground_truth.csv")


if __name__ == "__main__":
    main()
