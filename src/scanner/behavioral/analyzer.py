"""Interpret behavioral events. Attempts matter more than appearance —
but these are indicators for correlation, never standalone proof."""
from __future__ import annotations

from ..evidence import make_finding

SENSITIVE_FRAGMENTS = ("/etc/shadow", "/etc/gshadow", "/etc/sudoers",
                       "/.ssh/", "/.aws/credentials")
SHELLS = {"/bin/sh", "/bin/bash", "/bin/dash",
          "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/dash"}
NET_SYSCALLS = {"connect", "sendto", "sendmsg"}
SHELL_BASENAMES = {"sh", "bash", "dash", "zsh", "ksh", "fish"}


def analyze_events(events: list[dict]) -> list[dict]:
    findings = []
    sensitive = sorted({p for e in events for p in e.get("paths", [])
                        if any(s in p for s in SENSITIVE_FRAGMENTS)})
    if sensitive:
        findings.append(make_finding(
            "behavior", "BEH-001", "high",
            "Attempted access to credential/privilege-sensitive paths",
            paths=sensitive[:20]))
    # A network syscall IS an attempt, even if address parsing failed.
    net = [e for e in events if e.get("syscall") in NET_SYSCALLS]
    if net:
        findings.append(make_finding(
            "behavior", "BEH-002", "medium",
            "Outbound network connection attempts",
            count=len(net),
            ips=sorted({ip for e in net for ip in (e.get("ips") or [])})[:20]))
    spawn = [e for e in events if e.get("syscall") in ("execve", "execveat")]
    shells = sorted({p for e in spawn for p in (e.get("paths") or [])
                     if p.rsplit("/", 1)[-1] in SHELL_BASENAMES})
    if shells:
        findings.append(make_finding(
            "behavior", "BEH-003", "high",
            "Spawned a shell process", shells=shells))
    return findings
