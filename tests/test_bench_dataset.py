import csv

import pytest

from bench import dataset
from scanner.collector.hashing import sha256_file


def _corpus(tmp_path, payload=b"\x7fELF benign"):
    sha = None
    d = tmp_path / "benign"
    d.mkdir(exist_ok=True)
    p = d / "tmp.bin"
    p.write_bytes(payload)
    sha = sha256_file(p)
    p.rename(d / f"{sha}.bin")
    return sha


def _write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=dataset.FIELDS)
        w.writeheader()
        for r in rows:
            w.writerow({"sha256": r[0], "label": r[1], "split": r[2],
                        "source": "test", "package": "p", "size": 1,
                        "collection_date": "2026-01-01"})


def test_load_valid_and_verify(tmp_path):
    sha = _corpus(tmp_path)
    csvp = tmp_path / "gt.csv"
    _write_csv(csvp, [(sha, "benign", "test")])
    rows = dataset.load(csvp)
    assert len(rows) == 1 and rows[0].label == "benign"
    assert dataset.verify_files(rows, tmp_path) == []


def test_rejects_bad_label(tmp_path):
    sha = _corpus(tmp_path)
    csvp = tmp_path / "gt.csv"
    _write_csv(csvp, [(sha, "clean", "test")])
    with pytest.raises(ValueError):
        dataset.load(csvp)


def test_rejects_split_leakage(tmp_path):
    sha = _corpus(tmp_path)
    csvp = tmp_path / "gt.csv"
    _write_csv(csvp, [(sha, "benign", "train"), (sha, "benign", "test")])
    with pytest.raises(ValueError, match="LEAKAGE"):
        dataset.load(csvp)


def test_verify_detects_missing_and_mismatch(tmp_path):
    sha = _corpus(tmp_path)
    csvp = tmp_path / "gt.csv"
    _write_csv(csvp, [(sha, "benign", "test")])
    rows = dataset.load(csvp)
    rows[0].path(tmp_path).write_bytes(b"tampered")
    assert dataset.verify_files(rows, tmp_path) == [(sha, "hash_mismatch")]
    rows[0].path(tmp_path).unlink()
    assert dataset.verify_files(rows, tmp_path) == [(sha, "missing")]


def test_split_is_deterministic():
    sha = "ab" * 32
    assert dataset.split_for(sha) == dataset.split_for(sha)
    assert dataset.split_for(sha) in {"train", "test"}
