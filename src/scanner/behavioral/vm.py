"""Disposable-VM detonation harness — M4 part 2 foundation.

The boundary is structural and unit-tested:
  * offline:            -nic none
  * disposable disk:    qcow2 overlay over a read-only backing base
  * sample in:          read-only ISO (no host filesystem shared)
  * telemetry out:      virtio-serial unix socket (narrow, parsed as JSON)
  * bounded resources:  memory/CPU caps, hard wall-clock timeout
  * unprivileged:       KVM as the invoking user, never root

A compromised guest can reach only: its own disposable disk, the read-only
ISO, and the virtio-serial byte stream. None of those is a host filesystem.
"""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

DEFAULT_MEM_MB = 1536
MAX_MEM_MB = 2048
DEFAULT_CPUS = 2
MAX_CPUS = 2
QEMU = "qemu-system-x86_64"


def build_qemu_argv(*, base_image: Path, overlay: Path, sample_iso: Path,
                    telemetry_sock: Path, mem_mb: int = DEFAULT_MEM_MB,
                    cpus: int = DEFAULT_CPUS) -> list[str]:
    base_image, overlay = Path(base_image), Path(overlay)
    sample_iso, telemetry_sock = Path(sample_iso), Path(telemetry_sock)
    if overlay.resolve() == base_image.resolve():
        raise ValueError("overlay must differ from the read-only backing base")
    if not (0 < mem_mb <= MAX_MEM_MB):
        raise ValueError(f"mem_mb must be 1..{MAX_MEM_MB}")
    if not (0 < cpus <= MAX_CPUS):
        raise ValueError(f"cpus must be 1..{MAX_CPUS}")
    return [
        QEMU,
        "-enable-kvm",
        "-cpu", "host",
        "-m", str(mem_mb),
        "-smp", str(cpus),
        "-nic", "none",                                   # offline: structural
        "-drive", f"file={overlay},if=virtio,format=qcow2",
        "-drive", f"file={sample_iso},if=virtio,media=cdrom,readonly=on,format=raw",
        "-chardev", f"socket,id=tel,path={telemetry_sock},server=on,wait=off",
        "-device", "virtio-serial-pci",
        "-device", "virtserialport,chardev=tel,name=telemetry",
        "-serial", "null",
        "-display", "none",
        "-no-reboot",
    ]


def _in_kvm_group() -> bool:
    try:
        import grp
        kvm_gid = grp.getgrnam("kvm").gr_gid
        return kvm_gid in os.getgroups() or os.getgid() == kvm_gid
    except KeyError:
        return False


def preflight() -> dict:
    kvm = Path("/dev/kvm")
    checks = {
        "kvm_device": kvm.exists(),
        "kvm_writable": os.access(kvm, os.R_OK | os.W_OK) if kvm.exists() else False,
        "kvm_group": _in_kvm_group(),
        "qemu": shutil.which(QEMU) is not None,
        "qemu_img": shutil.which("qemu-img") is not None,
        "iso_tool": any(shutil.which(t) for t in ("genisoimage", "mkisofs", "xorriso")),
    }
    checks["ready"] = all(checks[k] for k in
                          ("kvm_device", "kvm_writable", "qemu", "qemu_img", "iso_tool"))
    return checks


if __name__ == "__main__":
    print(json.dumps(preflight(), indent=2))
