import pytest

from scanner.behavioral.vm import MAX_CPUS, MAX_MEM_MB, build_qemu_argv


def argv(tmp_path, **kw):
    base = tmp_path / "base.qcow2"
    base.write_bytes(b"x")
    defaults = dict(base_image=base, overlay=tmp_path / "run.qcow2",
                    sample_iso=tmp_path / "sample.iso",
                    telemetry_sock=tmp_path / "tel.sock")
    defaults.update(kw)
    return build_qemu_argv(**defaults)


def test_no_network(tmp_path):
    a = argv(tmp_path)
    assert "-nic" in a and a[a.index("-nic") + 1] == "none"


def test_memory_capped(tmp_path):
    with pytest.raises(ValueError):
        argv(tmp_path, mem_mb=MAX_MEM_MB + 1)


def test_cpus_capped(tmp_path):
    with pytest.raises(ValueError):
        argv(tmp_path, cpus=MAX_CPUS + 1)


def test_overlay_must_differ_from_base(tmp_path):
    base = tmp_path / "base.qcow2"
    base.write_bytes(b"x")
    with pytest.raises(ValueError):
        build_qemu_argv(base_image=base, overlay=base,
                        sample_iso=tmp_path / "s.iso", telemetry_sock=tmp_path / "t.sock")


def test_sample_iso_readonly(tmp_path):
    a = argv(tmp_path)
    drives = [a[i + 1] for i, x in enumerate(a) if x == "-drive"]
    assert any("media=cdrom" in d and "readonly=on" in d for d in drives)


def test_headless_and_no_reboot(tmp_path):
    a = argv(tmp_path)
    assert "-display" in a and a[a.index("-display") + 1] == "none"
    assert "-no-reboot" in a


def test_virtio_serial_bus_present(tmp_path):
    a = argv(tmp_path)
    devices = [a[i + 1] for i, x in enumerate(a) if x == "-device"]
    assert "virtio-serial-pci" in devices
    port = next(i for i, d in enumerate(devices) if d.startswith("virtserialport"))
    assert devices.index("virtio-serial-pci") < port
