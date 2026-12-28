from scanner.behavioral.analyzer import analyze_events


def ev(syscall, paths=(), ips=()):
    return {"syscall": syscall, "paths": list(paths), "ips": list(ips)}


def ids(findings):
    return {f["rule_id"] for f in findings}


def test_sensitive_access():
    assert "BEH-001" in ids(analyze_events([ev("openat", ["/etc/shadow"])]))


def test_network_attempt():
    assert "BEH-002" in ids(analyze_events([ev("connect", ips=["1.2.3.4"])]))


def test_shell_spawn():
    assert "BEH-003" in ids(analyze_events([ev("execve", ["/bin/sh"])]))


def test_benign_events():
    assert analyze_events([ev("openat", ["/etc/ld.so.cache"]), ev("close")]) == []


def test_ignores_control_messages():
    events = [{"type": "done", "returncode": 0},
              {"syscall": "openat", "paths": ["/etc/ld.so.cache"], "ips": []}]
    assert analyze_events(events) == []


def test_network_attempt_without_parsed_ip():
    # fail-closed: an unparsed address must not hide the attempt
    assert "BEH-002" in ids(analyze_events([ev("connect")]))


def test_shell_spawn_via_execveat_basename():
    assert "BEH-003" in ids(analyze_events([ev("execveat", ["/usr/bin/dash"])]))
