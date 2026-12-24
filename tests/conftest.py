import pytest

from scanner.config import ScannerConfig
from scanner.intelligence import database as db


@pytest.fixture
def cfg(tmp_path):
    c = ScannerConfig(
        data_dir=tmp_path / "data",
        reports_dir=tmp_path / "data" / "reports",
        quarantine_dir=tmp_path / "quarantine",
        db_path=tmp_path / "data" / "scanner.db",
        max_file_size=8 * 1024 * 1024,
        hash_chunk_size=64 * 1024,
        log_level="INFO",
    )
    c.ensure_dirs()
    return c


@pytest.fixture
def conn(cfg):
    c = db.connect(cfg.db_path)
    db.init_db(c)
    yield c
    c.close()


@pytest.fixture
def scan_factory(conn):
    def make(**kw):
        defaults = dict(
            sha256="c" * 64, filename="f", source_path="/tmp/f", file_type="data",
            mime_type="application/octet-stream", magic_engine="builtin",
            scanner_version="0.1.0", rules_version="0", scanned_at="t",
            static_status="identification_only", behavioral_status="not_implemented",
            risk_level="unknown", risk_score=None, verdict="unknown",
        )
        defaults.update(kw)
        db.upsert_file(conn, defaults["sha256"], 1, "t")
        return db.insert_scan(conn, **defaults)
    return make
