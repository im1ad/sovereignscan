import pytest

from scanner.behavioral import orchestrate
from scanner.intelligence import database as db


def _stub_report(sid, sha):
    return {"scan_id": sid, "sha256": sha, "filename": "x.elf",
            "mime_type": "application/x-executable",
            "findings": [{"detector": "strings", "rule_id": "STR-002",
                          "severity": "medium", "description": "d", "evidence": {}}],
            "analysis": {"static": "completed", "behavioral": "not_implemented"},
            "risk": {"level": "review", "score": 25, "breakdown": {}},
            "verdict": "review", "verdict_reason": "r"}


def _row(cfg, sid):
    """Fresh connection: never hold one open while orchestrate writes."""
    c = db.connect(cfg.db_path)
    try:
        return c.execute("SELECT verdict, risk_score FROM scans WHERE id = ?",
                         (sid,)).fetchone()
    finally:
        c.close()


@pytest.fixture
def wired(cfg, conn, scan_factory, monkeypatch, tmp_path):
    sha = "a" * 64
    sid = scan_factory(sha256=sha, verdict="review", risk_score=25)
    conn.commit()                      # release locks before orchestrate writes
    rep = _stub_report(sid, sha)
    monkeypatch.setattr(orchestrate, "scan_file",
                        lambda *a, **k: (rep, tmp_path / "r.json"))
    golden = cfg.data_dir / "vm" / "golden.qcow2"
    golden.parent.mkdir(parents=True, exist_ok=True)
    golden.write_bytes(b"stub")
    return sid, sha, rep


def test_combines_static_and_behavioral(wired, cfg, monkeypatch, tmp_path):
    sid, _, _ = wired
    events = [{"syscall": "openat", "paths": ["/etc/shadow"], "ips": [], "result": "3"}]
    monkeypatch.setattr(orchestrate.det, "detonate", lambda *a, **k: (events, "completed"))
    out, status = orchestrate.scan_and_detonate(tmp_path / "x.elf", cfg)
    assert status == "completed"
    assert out["risk"]["score"] == 95          # 25 + 60 + 10 corroboration
    assert out["verdict"] == "high"
    row = _row(cfg, sid)
    assert row["verdict"] == "high" and row["risk_score"] == 95


def test_failed_detonation_forces_unknown(wired, cfg, monkeypatch, tmp_path):
    monkeypatch.setattr(orchestrate.det, "detonate", lambda *a, **k: ([], "timeout"))
    out, status = orchestrate.scan_and_detonate(tmp_path / "x.elf", cfg)
    assert status == "timeout"
    assert out["verdict"] == "unknown"         # fail-closed guard survived extraction


def test_non_elf_refused_without_detonating(wired, cfg, monkeypatch, tmp_path):
    _, _, rep = wired
    rep["mime_type"] = "application/x-dosexec"
    called = []
    monkeypatch.setattr(orchestrate.det, "detonate",
                        lambda *a, **k: called.append(1) or ([], "completed"))
    _, status = orchestrate.scan_and_detonate(tmp_path / "x.exe", cfg)
    assert status == "not_elf" and not called
