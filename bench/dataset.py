"""Ground-truth loading and validation. No scanning happens here.

Corpus is content-addressed: <data_dir>/<label>/<sha256>.bin. Filenames are
hashes, so hostile-name hazards (RTLO, control chars) cannot exist, and the
same bytes can never appear under two labels or two splits.
"""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from pathlib import Path

from scanner.collector.hashing import sha256_file

LABELS = {"benign", "malicious"}
SPLITS = {"train", "test", "challenge"}
FIELDS = ["sha256", "label", "split", "source", "package", "size", "collection_date", "orig_name"]


@dataclass(frozen=True)
class Row:
    sha256: str
    label: str
    split: str
    source: str = ""
    package: str = ""
    size: int = 0
    collection_date: str = ""
    orig_name: str = ""

    def path(self, data_dir) -> Path:
        return Path(data_dir) / self.label / f"{self.sha256}.bin"


def split_for(sha256: str) -> str:
    """Deterministic: the same hash always lands in the same split."""
    return "train" if int(sha256[:2], 16) % 100 < 50 else "test"


def load(csv_path) -> list[Row]:
    rows, seen = [], {}
    with open(csv_path, newline="", encoding="utf-8") as f:
        for i, r in enumerate(csv.DictReader(f), start=2):
            sha = (r.get("sha256") or "").strip().lower()
            if not re.fullmatch(r"[0-9a-f]{64}", sha):
                raise ValueError(f"line {i}: bad sha256 {sha!r}")
            if r.get("label") not in LABELS:
                raise ValueError(f"line {i}: bad label {r.get('label')!r}")
            if r.get("split") not in SPLITS:
                raise ValueError(f"line {i}: bad split {r.get('split')!r}")
            if sha in seen:
                if seen[sha].split != r["split"]:
                    raise ValueError(f"line {i}: SPLIT LEAKAGE for {sha[:16]}")
                raise ValueError(f"line {i}: duplicate sha256 {sha[:16]}")
            row = Row(sha, r["label"], r["split"], r.get("source") or "",
                      r.get("package") or "", int(r.get("size") or 0),
                      r.get("collection_date") or "", r.get("orig_name") or "")
            seen[sha] = row
            rows.append(row)
    return rows


def verify_files(rows, data_dir):
    """Returns [(sha, problem)] — missing files and hash mismatches."""
    problems = []
    for row in rows:
        p = row.path(data_dir)
        if not p.is_file():
            problems.append((row.sha256, "missing"))
            continue
        if sha256_file(p) != row.sha256:
            problems.append((row.sha256, "hash_mismatch"))
    return problems
