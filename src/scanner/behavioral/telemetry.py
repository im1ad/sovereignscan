"""strace telemetry — CALIBRATION ONLY in M4 part 1.

Execution gate: only explicitly allowlisted system binaries may run.
Untrusted samples require the disposable-VM path (M4 part 2). bubblewrap
shares the host kernel and is not a boundary against weaponized code.

Absence of observed behavior is never evidence of benignity: malware can
detect ptrace, sleep past timeouts, or check for VM artifacts.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

TRUSTED_TARGETS = {
    "/usr/bin/ls", "/usr/bin/cat", "/usr/bin/echo", "/usr/bin/true",
    "/usr/bin/false", "/usr/bin/id", "/usr/bin/uname",
    "/bin/ls", "/bin/cat", "/bin/echo", "/bin/true",
}

_LINE = re.compile(
    r"^(?:(?:\[pid\s+(?P<pid_bracket>\d+)\]|(?P<pid_bare>\d+))\s+)?"
    r"(?P<call>\w+)\((?P<args>.*)\)"
    r"\s+=\s+(?P<ret>-?\d+|0x[0-9a-f]+|\?)(?P<tail>.*)$")
_PATH = re.compile(r'"([^"]+)"')
_IP = re.compile(r'inet_addr\("([^"]+)"\)')
MAX_LOG_BYTES = 2 * 1024 * 1024


def parse_strace(text: str) -> list[dict]:
    events = []
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        args = m.group("args")
        events.append({
            "pid": m.group("pid_bracket") or m.group("pid_bare"),
            "syscall": m.group("call"),
            "args_raw": args[:500],
            "result": m.group("ret"),
            "paths": _PATH.findall(args)[:10],
            "ips": _IP.findall(args),
        })
    return events


def run_traced(target: str, args=(), timeout: int = 10) -> list[dict]:
    invoked = str(Path(target).expanduser().absolute())
    if invoked not in TRUSTED_TARGETS:
        raise PermissionError(
            f"{invoked} is not on the trusted allowlist. Untrusted execution "
            "requires the disposable-VM path (M4 part 2).")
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
            pass  # partial telemetry is still evidence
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
