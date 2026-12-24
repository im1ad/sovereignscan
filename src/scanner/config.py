from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import yaml

DEFAULT_CONFIG_PATH = Path("config/scanner.yaml")


@dataclass(frozen=True)
class ScannerConfig:
    data_dir: Path
    reports_dir: Path
    quarantine_dir: Path
    db_path: Path
    max_file_size: int
    hash_chunk_size: int
    log_level: str

    @classmethod
    def load(cls, path: Path | None = None) -> "ScannerConfig":
        path = path or DEFAULT_CONFIG_PATH
        raw, base = {}, Path.cwd()
        if path.is_file():
            raw = yaml.safe_load(path.read_text()) or {}
            base = path.resolve().parent.parent  # project root = parent of config/
        p = raw.get("paths", {})
        lim = raw.get("limits", {})
        log = raw.get("logging", {})

        def rp(key: str, default: str) -> Path:
            return (base / p.get(key, default)).resolve()

        cfg = cls(
            data_dir=rp("data_dir", "data"),
            reports_dir=rp("reports_dir", "data/reports"),
            quarantine_dir=rp("quarantine_dir", "quarantine"),
            db_path=rp("database", "data/scanner.db"),
            max_file_size=int(lim.get("max_file_size_mb", 256)) * 1024 * 1024,
            hash_chunk_size=int(lim.get("hash_chunk_kb", 1024)) * 1024,
            log_level=str(log.get("level", "INFO")),
        )
        cfg.ensure_dirs()
        return cfg

    def ensure_dirs(self) -> None:
        for d in (self.data_dir, self.reports_dir, self.quarantine_dir):
            d.mkdir(parents=True, exist_ok=True)
            # Explicit chmod: mkdir's mode is masked by umask.
            os.chmod(d, 0o700)
