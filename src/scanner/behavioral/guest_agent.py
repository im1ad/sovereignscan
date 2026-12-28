#!/usr/bin/env python3
"""In-guest detonation agent — runs ONLY inside the disposable VM.

Uses the SAME parser as the host (shipped alongside on the ISO). Emits parsed
events, the raw strace text (bounded, for forensics), and a completion marker.
"""
import json
import os
import shutil
import subprocess
import time

try:
    from strace_parse import parse_strace      # in-guest: sibling file on the ISO
except ImportError:
    from .strace_parse import parse_strace     # host-side package import (tests)

TEL = "/dev/virtio-ports/telemetry"
SEED = "/mnt/seed"
MAX_RAW = 200000


def main():
    os.makedirs(SEED, exist_ok=True)
    subprocess.run(["mount", "/dev/disk/by-label/cidata", SEED], check=False)
    shutil.copy(f"{SEED}/sample.bin", "/tmp/sample.bin")
    os.chmod("/tmp/sample.bin", 0o755)
    try:
        p = subprocess.run(
            ["strace", "-f", "-yy", "-e", "trace=%file,%process,%network",
             "-o", "/tmp/trace.log", "--", "/tmp/sample.bin"],
            timeout=20, capture_output=True)
        rc = p.returncode
    except subprocess.TimeoutExpired:
        rc = "timeout"
    text = ""
    if os.path.exists("/tmp/trace.log"):
        text = open("/tmp/trace.log", errors="replace").read()
    with open(TEL, "w") as out:
        for e in parse_strace(text):
            out.write(json.dumps(e) + "\n")
        out.write(json.dumps({"type": "trace_raw", "text": text[:MAX_RAW]}) + "\n")
        out.write(json.dumps({"type": "done", "returncode": rc}) + "\n")
        out.flush()
    time.sleep(2)  # let QEMU drain the virtio-serial buffer
    subprocess.run(["poweroff", "-f"])


if __name__ == "__main__":
    main()
