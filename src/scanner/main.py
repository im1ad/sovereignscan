"""SovereignScan CLI — M4 part 1: trusted telemetry calibration."""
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


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dsc",
        description="SovereignScan — local, evidence-based file inspection")
    p.add_argument("--config", type=Path, default=None)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="Analyze and record a file (never executes it)")
    s.add_argument("path", type=Path)
    s.add_argument("--json", action="store_true")

    o = sub.add_parser("observe",
        help="Run a TRUSTED allowlisted binary under strace (calibration only)")
    o.add_argument("path", type=Path)
    o.add_argument("args", nargs="*", default=[])

    d = sub.add_parser("detonate",
        help="Run an ELF sample inside the disposable offline VM")
    d.add_argument("path", type=Path)

    qp = sub.add_parser("quarantine", help="Move a file into the restricted quarantine store")
    qp.add_argument("path", type=Path)
    qp.add_argument("--reason", default="")
    sub.add_parser("quarantine-list", help="List held quarantine items")
    qv = sub.add_parser("quarantine-verify", help="Verify integrity of a quarantined file")
    qv.add_argument("sha256")

    qd = sub.add_parser("quarantine-discard", help="Discard a quarantined item (audited; for corrupt/unrecoverable entries)")
    qd.add_argument("sha256")
    qd.add_argument("--reason", default="")
    qd.add_argument("--force", action="store_true")

    fe = sub.add_parser("fetch", help="Stream-download a URL with hard size cap, scan, allow/quarantine")
    fe.add_argument("url")
    fe.add_argument("--dest", default=None)
    fe.add_argument("--max-bytes", type=int, default=None)
    fe.add_argument("--allow-private", action="store_true")

    rl = sub.add_parser("release", help="Release a quarantined file (verify-then-restore, audited)")
    rl.add_argument("sha256")
    rl.add_argument("--dest", type=Path, default=None)
    rl.add_argument("--reason", default="")
    rl.add_argument("--force", action="store_true")
    qr = sub.add_parser("quarantine-review", help="Consolidated review of a quarantined hash")
    qr.add_argument("sha256")

    h = sub.add_parser("history", help="Recent scans")
    h.add_argument("--limit", type=int, default=20)

    r = sub.add_parser("report", help="Evidence report for a SHA-256 (json|markdown)")
    r.add_argument("sha256")
    r.add_argument("--format", choices=["json", "markdown", "html"], default="json")

    v = sub.add_parser("verdict", help="Record a versioned analyst verdict")
    v.add_argument("sha256")
    v.add_argument("decision", choices=["malicious", "benign", "suspicious"])
    v.add_argument("--note", default="")
    v.add_argument("--analyst", default=getpass.getuser())

    sub.add_parser("stats", help="Local intelligence statistics")
    sub.add_parser("dashboard", help="Terminal overview: stats, recent scans, quarantine")
    ra = sub.add_parser("reassess", help="Re-analyze files assessed under older rules/versions")
    ra.add_argument("--dry-run", action="store_true")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    cfg = ScannerConfig.load(args.config)

    logging.basicConfig(level=cfg.log_level,
                        format="%(asctime)s %(levelname)s %(message)s")
    logfile = cfg.data_dir / "scanner.log"
    fh = logging.FileHandler(logfile, encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(fh)
    os.chmod(logfile, 0o600)

    if args.cmd == "scan":
        try:
            report, rp = scan_file(args.path, cfg)
        except FileTooLargeError as e:
            print(f"REFUSED (fail-closed): {e}", file=sys.stderr)
            return 1
        except OSError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            terminal.print_scan(report, rp)
        return 0

    if args.cmd == "observe":
        try:
            report, _ = scan_file(args.path, cfg)      # static first: always safe
            events = telemetry.run_traced(str(args.path), args.args)
        except FileTooLargeError as e:
            print(f"REFUSED (fail-closed): {e}", file=sys.stderr)
            return 1
        except (PermissionError, RuntimeError) as e:
            print(f"REFUSED: {e}", file=sys.stderr)
            return 1
        except OSError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 1
        bfindings = analyzer.analyze_events(events)
        conn = db.connect(cfg.db_path)
        try:
            db.insert_behavior_events(conn, report["scan_id"], events)
            db.set_behavioral_status(conn, report["scan_id"], "observed_trusted")
            conn.commit()
        finally:
            conn.close()
        print(f"Observed {len(events)} syscall events; "
              f"{len(bfindings)} behavioral finding(s).")
        for f in bfindings:
            print(f"  [{f['severity'].upper():<6}] {f['rule_id']} - {f['description']}")
        print("Behavioral evidence recorded; static verdict unchanged "
              "(M4 part 2 integration).")
        return 0

    if args.cmd == "detonate":
        try:
            report, _ = scan_file(args.path, cfg)
        except FileTooLargeError as e:
            print(f"REFUSED (fail-closed): {e}", file=sys.stderr)
            return 1
        except OSError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 1
        if report["mime_type"] not in elf.ELF_MIMES:
            print("REFUSED: the Linux guest detonates ELF only. "
                  "Windows PE needs a Windows guest (later milestone).")
            return 1
        golden = cfg.data_dir / "vm" / "golden.qcow2"
        if not golden.exists():
            print("No golden image. Run: python3 -m scanner.behavioral.vm_setup")
            return 1
        workdir = cfg.data_dir / "vm" / "runs" / report["sha256"][:16]
        print("detonating inside disposable VM (offline)...", flush=True)
        events, status = det.detonate(args.path, golden, workdir)
        bfindings = analyzer.analyze_events(events)
        combined = report["findings"] + bfindings
        conn = db.connect(cfg.db_path)
        try:
            db.insert_behavior_events(conn, report["scan_id"], events)
            db.insert_findings(conn, report["scan_id"], bfindings)
            db.set_behavioral_status(conn, report["scan_id"], status)
            analyst = db.latest_analyst_verdict(conn, report["sha256"])
            effective = report["analysis"]["static"]
            if status != "completed":
                effective = "partial"   # failed detonation = incomplete, fail-closed
            assessment = assess(combined, effective, analyst)
            db.update_scan_assessment(conn, report["scan_id"],
                                      assessment["verdict"], assessment["level"],
                                      assessment["score"])
            conn.commit()
        finally:
            conn.close()
        report["findings"] = combined
        report["analysis"]["behavioral"] = status
        report["risk"] = {"level": assessment["level"],
                          "score": assessment["score"],
                          "breakdown": assessment["breakdown"]}
        report["verdict"] = assessment["verdict"]
        report["verdict_reason"] = assessment["reason"]
        write_report(report, cfg.reports_dir)
        print("Detonation %s: %d events, %d behavioral finding(s)."
              % (status, len(events), len(bfindings)))
        for f in bfindings:
            print("  [%-6s] %s - %s"
                  % (f["severity"].upper(), f["rule_id"], f["description"]))
        print("Verdict   : %s - %s"
              % (assessment["verdict"].upper(), assessment["reason"]))
        if not events:
            print("No telemetry; see", workdir / "qemu.err")
        return 0

    if args.cmd == "quarantine":
        try:
            report, _ = scan_file(args.path, cfg)
            rec = qmod.store(args.path, report["sha256"], cfg, args.reason)
        except (qmod.ProtectedPathError, qmod.IntegrityError, ValueError, sqlite3.Error) as e:
            print(f"REFUSED: {e}", file=sys.stderr)
            return 1
        except OSError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 1
        print("Quarantined %s... -> %s" % (report["sha256"][:16], rec["stored_path"]))
        return 0

    if args.cmd == "quarantine-list":
        rows = qmod.list_held(cfg)
        if not rows:
            print("Quarantine is empty.")
        for r in rows:
            print("%s...  %s  %-7s  %s" % (r["sha256"][:16], r["quarantined_at"],
                                            r["integrity"], terminal.safe(r["original_filename"])))
        return 0

    if args.cmd == "quarantine-verify":
        sha = args.sha256.lower()
        st = qmod.verify_status(sha, cfg)
        label = {"ok": "OK", "missing": "MISSING (no stored file)",
                 "corrupt": "CORRUPT (hash mismatch)"}[st]
        print("integrity:", label)
        return 0 if st == "ok" else 1

    if args.cmd == "quarantine-discard":
        sha = args.sha256.lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            print("ERROR: expected a 64-character hex SHA-256", file=sys.stderr)
            return 2
        try:
            rec = qmod.discard(sha, cfg, reason=args.reason, force=args.force)
        except (qmod.IntegrityError, KeyError, ValueError, sqlite3.Error) as e:
            print(f"REFUSED: {e}", file=sys.stderr)
            return 1
        except OSError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 1
        print("Discarded %s... (integrity=%s)" % (sha[:16], rec["integrity"]))
        return 0

    if args.cmd == "fetch":
        staging = cfg.data_dir / "staging"
        maxb = args.max_bytes or cfg.max_file_size
        try:
            path, sha, size = download.fetch(args.url, staging, maxb,
                                       cfg.hash_chunk_size,
                                       allow_private=args.allow_private)
        except FileTooLargeError as e:
            print(f"REFUSED (fail-closed): {e}", file=sys.stderr)
            return 1
        except (OSError, urllib.error.URLError, ValueError) as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 1
        report, _ = scan_file(path, cfg, source_url=args.url)
        verdict = report["verdict"]
        if verdict == "low" and report["analysis"]["static"] == "completed":
            dest_dir = Path(args.dest) if args.dest else Path.home() / "Downloads"
            dest_dir.mkdir(parents=True, exist_ok=True)
            name = Path(urllib.parse.urlparse(args.url).path).name or f"{sha}.bin"
            dest = dest_dir / name
            if dest.exists():
                dest = dest_dir / f"{sha}.bin"
            shutil.move(str(path), str(dest))
            print("Allowed (low) %s... -> %s" % (sha[:16], dest))
        else:
            rec = qmod.store(path, sha, cfg, reason=f"fetch verdict={verdict}")
            print("Quarantined %s... (verdict=%s) -> %s"
                  % (sha[:16], verdict, rec["stored_path"]))
        return 0

    if args.cmd == "release":
        sha = args.sha256.lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            print("ERROR: expected a 64-character hex SHA-256", file=sys.stderr)
            return 2
        if not args.reason:
            print("ERROR: release requires --reason (audit trail).", file=sys.stderr)
            return 2
        try:
            rec = qmod.release(sha, cfg, dest=args.dest, reason=args.reason, force=args.force)
        except (qmod.IntegrityError, qmod.ProtectedPathError, KeyError, FileExistsError, sqlite3.Error) as e:
            print(f"REFUSED: {e}", file=sys.stderr)
            return 1
        except OSError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 1
        print("Released %s... -> %s" % (sha[:16], rec["released_to"]))
        return 0

    if args.cmd == "quarantine-review":
        sha = args.sha256.lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            print("ERROR: expected a 64-character hex SHA-256", file=sys.stderr)
            return 2
        rv = qmod.review(sha, cfg)
        scan = rv["scan"]
        if scan is None:
            print("No scan record for that hash.")
            return 1
        print("File      :", terminal.safe(scan["filename"]))
        print("Type      :", terminal.safe(scan["file_type"] or "?"))
        print("Verdict   : %s (score %s)" % (scan["verdict"].upper(), scan["risk_score"]))
        qrec = rv["quarantine"]
        print("Quarantine:", qrec["status"] if qrec else "not quarantined")
        print("Findings  : %d" % len(rv["findings"]))
        for f in rv["findings"]:
            print("  [%-6s] %s (%s) - %s"
                  % (f["severity"].upper(), f["rule_id"], f["detector"],
                     terminal.safe(f["description"])))
        print("Audit     :")
        for a in rv["audit"]:
            print("  %s  %s  %s" % (a["acted_at"], a["action"], terminal.safe(a["detail"] or "")))
        return 0

    conn = db.connect(cfg.db_path)
    db.init_db(conn)
    try:
        if args.cmd == "history":
            terminal.print_history(db.recent_scans(conn, args.limit))
        elif args.cmd == "report":
            sha = args.sha256.lower()
            if not re.fullmatch(r"[0-9a-f]{64}", sha):
                print("ERROR: expected a 64-character hex SHA-256", file=sys.stderr)
                return 2
            a = assessment_mod.assessment_for_hash(conn, sha)
            if a is None:
                print("No scan recorded for that hash.")
                return 1
            if args.format == "markdown":
                print(export.to_markdown(a))
            elif args.format == "html":
                dest = cfg.reports_dir / f"{sha}.html"
                dest.write_text(html_report.to_html(a), encoding="utf-8")
                os.chmod(dest, 0o600)
                print("HTML report:", dest)
            else:
                print(export.to_json(a))
        elif args.cmd == "verdict":
            sha = args.sha256.lower()
            if not re.fullmatch(r"[0-9a-f]{64}", sha):
                print("ERROR: expected a 64-character hex SHA-256", file=sys.stderr)
                return 2
            if not conn.execute("SELECT 1 FROM files WHERE sha256 = ?", (sha,)).fetchone():
                print("No record for that hash — scan the file first.")
                return 1
            db.insert_analyst_verdict(
                conn, sha256=sha, verdict=args.decision, analyst=args.analyst,
                note=args.note, created_at=utc_now(),
                scanner_version=__version__, rules_version=RULES_VERSION)
            conn.commit()
            print(f"Recorded analyst verdict '{args.decision}' for {sha[:16]}...")
            if args.decision == "benign":
                print("benign is not a permanent allow — future scans reassess "
                      "under current rules.")
        elif args.cmd == "reassess":
            candidates = assessment_mod.stale_files(conn, __version__, RULES_VERSION)
            if not candidates:
                print("Nothing stale: all assessments current.")
                return 0
            for c in candidates:
                src = c["stored_path"] if c["held"] and c["stored_path"] else c["source_path"]
                path = Path(src) if src else None
                if path is None or not path.is_file():
                    print("UNAVAILABLE %s...  %s  (source missing: %s)"
                          % (c["sha256"][:16], terminal.safe(c["filename"]), src))
                    continue
                if args.dry_run:
                    print("WOULD REASSESS %s...  %s  [%s]"
                          % (c["sha256"][:16], terminal.safe(c["filename"]),
                             ", ".join(c["reasons"])))
                    continue
                report, _ = scan_file(path, cfg)
                db.supersede_prior_static_scans(conn, report["sha256"], report["scan_id"])
                conn.commit()
                print("REASSESSED %s...  %s  %s -> %s (score %s)"
                      % (c["sha256"][:16], terminal.safe(c["filename"]),
                         c["verdict"].upper(), report["verdict"].upper(),
                         report["risk"]["score"]))
            return 0
        elif args.cmd == "stats":
            print(json.dumps(db.stats(conn), indent=2))
        elif args.cmd == "dashboard":
            s = db.stats(conn)
            files = assessment_mod.summarize_all(conn)
            counts = {}
            for f in files:
                counts[f["verdict"]] = counts.get(f["verdict"], 0) + 1
            print("=== SovereignScan dashboard ===")
            print("scan events: %d   unique files: %d"
                  % (s["total_scans"], s["unique_files"]))
            print("scan events by verdict:", ", ".join("%s=%d" % kv for kv in
                  sorted(s["scans_by_verdict"].items())) or "none")
            print("files by effective verdict:", ", ".join("%s=%d" % kv for kv in
                  sorted(counts.items())) or "none")
            print()
            attention = assessment_mod.attention(files)
            print("Files needing attention (UNKNOWN / HIGH / REVIEW): %d" % len(attention))
            for f in attention[:10]:
                score = "?" if f["risk_score"] is None else f["risk_score"]
                print("  %s...  %-7s %3s  %s"
                      % (f["sha256"][:16], f["verdict"].upper(), score,
                         terminal.safe(f["filename"])))
            print()
            print("Recent scan events (one row per analysis pass, NOT the file verdict):")
            terminal.print_history(db.recent_scans(conn, 10))
            print()
            held = qmod.list_held(cfg)
            print("Quarantine held: %d" % len(held))
            for r in held:
                print("  %s...  %-7s  %s" % (r["sha256"][:16], r["integrity"],
                                             terminal.safe(r["original_filename"])))
    finally:
        conn.close()
    return 0
