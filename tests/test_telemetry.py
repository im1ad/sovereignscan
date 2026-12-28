import shutil

import pytest

from scanner.behavioral.telemetry import parse_strace, run_traced


def test_parse_openat():
    line = 'openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = -1 EACCES (Permission denied)'
    events = parse_strace(line)
    assert events[0]["syscall"] == "openat"
    assert "/etc/shadow" in events[0]["paths"]


def test_parse_connect():
    line = ('connect(3, {sa_family=AF_INET, sin_port=htons(80), '
            'sin_addr=inet_addr("93.184.216.34")}, 16) = -1 ENETUNREACH (Network is unreachable)')
    events = parse_strace(line)
    assert events[0]["syscall"] == "connect"
    assert "93.184.216.34" in events[0]["ips"]


def test_allowlist_refuses_untrusted(tmp_path):
    p = tmp_path / "evil"
    p.write_bytes(b"\x7fELF")
    with pytest.raises(PermissionError):
        run_traced(str(p))


@pytest.mark.skipif(shutil.which("strace") is None, reason="strace not installed")
def test_live_trusted_true():
    events = run_traced("/usr/bin/true")
    assert any(e["syscall"] == "execve" for e in events)


def test_parse_bare_pid_prefix():
    # strace -f emits a bare PID prefix, not [pid N]. Regression lock.
    line = '219080 execve("/usr/bin/true", ["/usr/bin/true"], 0x7ff /* 65 vars */) = 0'
    events = parse_strace(line)
    assert events[0]["syscall"] == "execve"
    assert events[0]["pid"] == "219080"


def test_guest_parser_extracts_ips():
    from scanner.behavioral.guest_agent import parse_strace as gp
    line = ('connect(3, {sa_family=AF_INET, sin_port=htons(80), '
            'sin_addr=inet_addr("93.184.216.34")}, 16) = -1 ENETUNREACH')
    assert gp(line)[0]["ips"] == ["93.184.216.34"]


def test_host_and_guest_parsers_agree():
    from scanner.behavioral.guest_agent import parse_strace as gp
    line = 'openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = -1 EACCES'
    assert parse_strace(line) == gp(line)   # no drift, ever


def test_parser_reassembles_unfinished_execve():
    text = ('1234  execve("/bin/sh", ["sh", "-c", "/bin/true"], 0x7ffd /* 20 vars */ <unfinished ...>\n'
            '1235  exit_group(0) = ?\n'
            '1234  <... execve resumed>) = 0\n')
    ex = [e for e in parse_strace(text) if e["syscall"] == "execve"]
    assert ex and "/bin/sh" in ex[0]["paths"]
    assert ex[0]["result"] == "0"
