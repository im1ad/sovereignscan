"""Core scan pipeline: library entry point, no CLI concerns.

Imported by the CLI and by any external harness, so both measure
the same code path.
"""
from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import re
import sqlite3
import shutil
import urllib.error
import urllib.parse
import sys
from pathlib import Path

from . import __version__
from .behavioral import analyzer, telemetry
from .behavioral import detonate as det
from . import quarantine as qmod
from .collector.hashing import FileTooLargeError, sha256_file
from .collector import download
from .collector.metadata import collect_metadata, utc_now
from .config import ScannerConfig
from .detection.verdict import POLICY_VERSION, assess
from .intelligence import database as db
from .intelligence import assessment as assessment_mod
from .reporting import terminal
from .reporting import export
from .reporting import html_report
from .reporting.json_report import build_report, write_report
from .static_analysis import archive, elf, pe, strings
from .static_analysis.filename import analyze_filename, check_type_mismatch
from .static_analysis.magic import identify

RULES_VERSION = "0.3.1"  # FILE/PE/ELF/ARC/STR/BEH rule sets
log = logging.getLogger("scanner")



def scan_file(path: Path, cfg: ScannerConfig, source_url=None) -> tuple[dict, Path]:
    path = path.expanduser()
    if not path.is_file():
        raise FileNotFoundError(f"Not a regular file: {path}")

    meta = collect_metadata(path)
    target = path.resolve()
    sha = sha256_file(target, cfg.hash_chunk_size, cfg.max_file_size)
    magic = identify(target)
    now = utc_now()

    findings = analyze_filename(meta.filename)
    findings += check_type_mismatch(meta.filename, magic)
    details = {"filename": "completed", "magic": magic.engine}

    mime = magic.mime_type
    if mime in pe.PE_MIMES:
        st, f = pe.analyze_pe(target)
        details["pe"], findings = st, findings + f
    if mime in elf.ELF_MIMES:
        st, f = elf.analyze_elf(target)
        details["elf"], findings = st, findings + f
    if mime in archive.ARCHIVE_MIMES:
        st, f = archive.analyze_archive(target)
        details["archive"], findings = st, findings + f
    st, f = strings.analyze_strings(target)
    details["strings"], findings = st, findings + f

    incomplete = any(v in ("error", "unavailable") for v in details.values())
    static_status = "partial" if incomplete else "completed"

    conn = db.connect(cfg.db_path)
    try:
        db.init_db(conn)
        prior = db.scan_count_for_hash(conn, sha)
        analyst = db.latest_analyst_verdict(conn, sha)
        assessment = assess(findings, static_status, analyst)

        db.upsert_file(conn, sha, meta.size_bytes, now)
        scan_id = db.insert_scan(
            conn, sha256=sha, filename=meta.filename, source_path=meta.source_path, source_url=source_url,
            file_type=magic.description, mime_type=magic.mime_type,
            magic_engine=magic.engine, scanner_version=__version__,
            rules_version=RULES_VERSION, scanned_at=now,
            static_status=static_status, behavioral_status="not_implemented",
            risk_level=assessment["level"], risk_score=assessment["score"],
            verdict=assessment["verdict"],
        )
        db.insert_findings(conn, scan_id, findings)
        report = build_report(
            sha256=sha, metadata=meta, magic=magic, scan_id=scan_id,
            scanner_version=__version__, rules_version=RULES_VERSION,
            static_status=static_status, behavioral_status="not_implemented",
            findings=findings, verdict=assessment["verdict"],
            verdict_reason=assessment["reason"],
            risk_level=assessment["level"], risk_score=assessment["score"],
            static_details=details, risk_breakdown=assessment["breakdown"],
            intelligence={"prior_scans": prior,
                          "latest_analyst_verdict": dict(analyst) if analyst else None},
            policy_version=POLICY_VERSION,
        )
        report_path = write_report(report, cfg.reports_dir)
        db.set_report_path(conn, scan_id, report_path)
        conn.commit()
    finally:
        conn.close()

    log.info("scan id=%s sha256=%s file=%r findings=%d verdict=%s",
             scan_id, sha, meta.filename, len(findings), assessment["verdict"])
    return report, report_path


