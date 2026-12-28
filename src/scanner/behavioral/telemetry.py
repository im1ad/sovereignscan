"""strace telemetry — CALIBRATION ONLY on allowlisted system binaries.

Untrusted samples run in the disposable VM (detonate), never here.
Absence of observed behavior is never evidence of benignity.
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from .strace_parse import parse_strace  # single shared parser (re-exported)

TRUSTED_TARGETS = {
    "/usr/bin/ls", "/usr/bin/cat", "/usr/bin/echo", "/usr/bin/true",
    "/usr/bin/false", "/usr/bin/id", "/usr/bin/uname",
    "/bin/ls", "/bin/cat", "/bin/echo", "/bin/true",
}
MAX_LOG_BYTES = 2 * 1024 * 1024


def run_traced(target: str, args=(), timeout: int = 10) -> list[dict]:
    invoked = str(Path(target).expanduser().absolute())
    if invoked not in TRUSTED_TARGETS:
        raise PermissionError(
            f"{invoked} is not on the trusted allowlist. Untrusted execution "
            "requires the disposable-VM path.")
    if shutil.which("strace") is None:
        raise RuntimeError("strace not installed (sudo apt install strace)")
    with tempfile.NamedTemporaryFile(mode="r+", suffix=".strace") as log:
        cmd = ["strace", "-f", "-yy", "-e", "trace=%file,%process,%network",
               "-o", log.name, "--", invoked, *args]
        proc = None
        try:
            proc = subprocess.run(cmd, timeout=timeout, capture_output=True,
                                  text=True, check=False)
        except subprocess.TimeoutExpired:
            pass
        log.seek(0)
        text = log.read(MAX_LOG_BYTES)
    events = parse_strace(text)
    if not events:
        rc = proc.returncode if proc else "timeout"
        err = (proc.stderr if proc else "")[:500]
        raise RuntimeError(
            f"strace produced no parseable events (rc={rc}). "
            f"stderr={err!r} log_head={text[:200]!r}")
    return events
