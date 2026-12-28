"""Single strace-output parser, shared by host telemetry and the guest agent.

Duplicated parsers drift: the guest copy once lacked inet_addr extraction, so
network attempts were captured but never classified. One parser, shipped into
the guest alongside the agent, removes that whole class of bug.
"""
from __future__ import annotations

import re

LINE = re.compile(
    r"^(?:(?:\[pid\s+(?P<pid_bracket>\d+)\]|(?P<pid_bare>\d+))\s+)?"
    r"(?P<call>\w+)\((?P<args>.*)\)"
    r"\s+=\s+(?P<ret>-?\d+|0x[0-9a-f]+|\?)(?P<tail>.*)$")
PATH = re.compile(r'"([^"]+)"')
IP = re.compile(r'inet_addr\("([^"]+)"\)')


def parse_strace(text: str) -> list[dict]:
    events = []
    for line in text.splitlines():
        m = LINE.match(line.strip())
        if not m:
            continue
        args = m.group("args")
        events.append({
            "pid": m.group("pid_bracket") or m.group("pid_bare"),
            "syscall": m.group("call"),
            "args_raw": args[:500],
            "result": m.group("ret"),
            "paths": PATH.findall(args)[:10],
            "ips": IP.findall(args),
        })
    return events
