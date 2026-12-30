"""Host-side detonation orchestration (M4 part 2).

Runs a sample INSIDE the disposable VM, never on the host. Telemetry returns
over a virtio-serial unix socket. The overlay is deleted after every run;
the golden backing image is never written.
"""
from __future__ import annotations

import json
import select
import shutil
import socket
import subprocess
import time
import uuid
from pathlib import Path

from . import vm

# A hostile guest can write to the virtio port directly, bypassing our
# agent's own cap. Bound the host reader (audit #6).
MAX_TELEMETRY_BYTES = 8 * 1024 * 1024

USER_DATA = """#cloud-config
runcmd:
  - [ sh, -c, "mkdir -p /mnt/seed && mount /dev/disk/by-label/cidata /mnt/seed && python3 /mnt/seed/agent.py" ]
"""


def _build_seed(workdir: Path, sample: Path, instance_id: str) -> Path:
    seed = workdir / "seed"
    seed.mkdir(parents=True, exist_ok=True)
    (seed / "user-data").write_text(USER_DATA)
    (seed / "meta-data").write_text(
        f"instance-id: {instance_id}\nlocal-hostname: dsc-detonate\n")
    shutil.copy(sample, seed / "sample.bin")
    shutil.copy(Path(__file__).parent / "guest_agent.py", seed / "agent.py")
    shutil.copy(Path(__file__).parent / "strace_parse.py", seed / "strace_parse.py")
    iso = workdir / "seed.iso"
    subprocess.run(["genisoimage", "-output", str(iso), "-volid", "cidata",
                    "-joliet", "-rock",
                    str(seed / "user-data"), str(seed / "meta-data"),
                    str(seed / "sample.bin"), str(seed / "agent.py"),
                    str(seed / "strace_parse.py")], check=True)
    return iso


def detonate(sample, golden, workdir, timeout: int = 120):
    sample, golden = Path(sample).resolve(), Path(golden).resolve()
    workdir = Path(workdir).resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    overlay, sock = workdir / "run.qcow2", workdir / "tel.sock"
    overlay.unlink(missing_ok=True)
    sock.unlink(missing_ok=True)

    subprocess.run(["qemu-img", "create", "-f", "qcow2", "-b", str(golden),
                    "-F", "qcow2", str(overlay)], check=True)
    iso = _build_seed(workdir, sample, f"dsc-{uuid.uuid4().hex[:12]}")
    argv = vm.build_qemu_argv(base_image=golden, overlay=overlay,
                              sample_iso=iso, telemetry_sock=sock)

    proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, text=True)
    events, status = [], "completed"
    try:
        deadline = time.time() + timeout
        # Retry connect: the socket file can exist before QEMU is accepting,
        # and QEMU may need a moment. Stop early if QEMU has exited.
        s = None
        while time.time() < deadline:
            if sock.exists():
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    s.connect(str(sock))
                    break
                except (ConnectionRefusedError, FileNotFoundError):
                    s.close()
                    s = None
            if proc.poll() is not None:
                break
            time.sleep(0.2)
        if s is None:
            status = "no_socket"
        else:
            s.setblocking(False)
            buf = b""
            while time.time() < deadline:
                r, _, _ = select.select([s], [], [], 0.5)
                if r:
                    chunk = s.recv(65536)
                    if not chunk:      # EOF: guest powered off, QEMU exited
                        break
                    buf += chunk
                    if len(buf) > MAX_TELEMETRY_BYTES:
                        status = "telemetry_overflow"
                        break
            s.close()
            if status == "telemetry_overflow":
                buf = b""      # never parse hostile overflow bytes
            for line in buf.decode(errors="replace").splitlines():
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if obj.get("type") == "trace_raw":
                    (workdir / "trace.log").write_text(obj.get("text", ""))
                    continue
                if "syscall" in obj:      # skip control messages (e.g. done)
                    events.append(obj)
            if not events and status != "telemetry_overflow":
                status = "no_events"
    finally:
        proc.terminate()
        try:
            _, err = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, err = proc.communicate()
        (workdir / "qemu.err").write_text(err or "")
        overlay.unlink(missing_ok=True)   # disposable: always deleted
    return events, status
