#!/usr/bin/env python3
"""In-guest detonation agent — runs ONLY inside the disposable VM.

Reads the sample from the cidata ISO, executes it under strace, streams
JSON events out the virtio-serial port, then powers off. It never touches
the host; the only egress is the narrow telemetry byte stream.
"""
import json
import os
import re
import shutil
import subprocess
import time

TEL = "/dev/virtio-ports/telemetry"
SEED = "/mnt/seed"
_LINE = re.compile(
    r"^(?:(?:\[pid\s+(?P<pb>\d+)\]|(?P<pp>\d+))\s+)?"
    r"(?P<call>\w+)\((?P<args>.*)\)\s+=\s+(?P<ret>-?\d+|0x[0-9a-f]+|\?)(?P<tail>.*)$")
_PATH = re.compile(r'"([^"]+)"')


def parse(text):
    events = []
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        a = m.group("args")
        events.append({"syscall": m.group("call"),
                       "pid": m.group("pb") or m.group("pp"),
                       "paths": _PATH.findall(a)[:10],
                       "result": m.group("ret")})
    return events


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
        for e in parse(text):
            out.write(json.dumps(e) + "\n")
        out.write(json.dumps({"type": "done", "returncode": rc}) + "\n")
        out.flush()
    time.sleep(2)  # let QEMU drain the virtio-serial buffer
    subprocess.run(["poweroff", "-f"])


if __name__ == "__main__":
    main()
