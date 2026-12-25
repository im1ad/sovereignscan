"""One-time golden-image provisioning (M4 part 2). FAIL-CLOSED.

Boots an Ubuntu cloud image WITH network to install strace, verifies the
guest actually ran strace, and only then flattens a self-contained
golden.qcow2. If provisioning cannot be proven, no golden image is produced.

NOTE: qcow2 resolves backing paths relative to the overlay's directory,
so every path handed to qemu-img/qemu must be ABSOLUTE.
"""
from __future__ import annotations

import subprocess
import sys
import urllib.request
from pathlib import Path

CLOUD_IMG_URL = ("https://cloud-images.ubuntu.com/noble/current/"
                 "noble-server-cloudimg-amd64.img")
VM_DIR = Path("data/vm")

USER_DATA = """#cloud-config
package_update: true
packages:
  - strace
runcmd:
  - [ sh, -c, "strace --version > /dev/console 2>&1" ]
  - [ poweroff, -f ]
"""
META_DATA = "instance-id: dsc-setup-001\nlocal-hostname: dsc-guest\n"


def _download(url: str, dest: Path) -> None:
    print(f"downloading {url}", flush=True)
    def hook(n, bs, total):
        if n % 200 == 0:
            print(f"  {n * bs / 1e6:.0f} MB", flush=True)
    urllib.request.urlretrieve(url, dest, reporthook=hook)
    print("download complete", flush=True)


def setup_golden(timeout: int = 600) -> Path:
    vm_dir = VM_DIR.resolve()
    vm_dir.mkdir(parents=True, exist_ok=True)
    base = vm_dir / "ubuntu-cloud.img"
    golden = vm_dir / "golden.qcow2"
    overlay = vm_dir / "setup-overlay.qcow2"
    seed = vm_dir / "setup-seed.iso"
    console = vm_dir / "setup-console.log"

    if golden.exists():
        print(f"golden image already present: {golden}")
        return golden
    if not base.exists():
        _download(CLOUD_IMG_URL, base)

    (vm_dir / "user-data").write_text(USER_DATA)
    (vm_dir / "meta-data").write_text(META_DATA)
    subprocess.run(["cloud-localds", str(seed),
                    str(vm_dir / "user-data"), str(vm_dir / "meta-data")], check=True)

    overlay.unlink(missing_ok=True)
    console.unlink(missing_ok=True)
    subprocess.run(["qemu-img", "create", "-f", "qcow2", "-b", str(base),
                    "-F", "qcow2", str(overlay)], check=True)

    argv = ["qemu-system-x86_64", "-enable-kvm", "-cpu", "host",
            "-m", "2048", "-smp", "2",
            "-drive", f"file={overlay},if=virtio,format=qcow2",
            "-drive", f"file={seed},media=cdrom,format=raw",
            "-nic", "user",                   # network ONLY for provisioning
            "-display", "none",
            "-serial", f"file:{console}"]
    print("booting guest to install strace (a few minutes)...", flush=True)
    try:
        proc = subprocess.run(argv, timeout=timeout,
                              capture_output=True, text=True)
    except subprocess.TimeoutExpired:
        raise RuntimeError("provisioning timed out; see setup-console.log")

    # FAIL CLOSED: success is proven by the guest console, not QEMU's exit
    # code; the guest powers off when done, which can surface as non-zero.
    if not console.exists():
        print(proc.stderr[-2000:], file=sys.stderr)
        raise RuntimeError("no serial console log; guest did not boot")
    log = console.read_text(errors="replace")
    if not ("strace -- version" in log or "Setting up strace" in log):
        print(log[-3000:], file=sys.stderr)
        raise RuntimeError("strace not confirmed in guest; no golden image produced")

    subprocess.run(["qemu-img", "convert", "-O", "qcow2",
                    str(overlay), str(golden)], check=True)
    overlay.unlink(missing_ok=True)
    print(f"golden image ready (strace verified): {golden}")
    return golden


if __name__ == "__main__":
    setup_golden()
