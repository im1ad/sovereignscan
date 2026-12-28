"""Single strace-output parser, shared by host telemetry and the guest agent.

Reassembles syscalls that strace -f splits across '<unfinished ...>' and
'<... call resumed>' lines. Without this, child-process clone/execve events
(shell spawns) are silently lost while their other syscalls survive.
"""
from __future__ import annotations

import re

_PID = r"(?:(?:\[pid\s+(?P<pb>\d+)\]|(?P<pp>\d+))\s+)?"
LINE = re.compile(_PID + r"(?P<call>\w+)\((?P<args>.*)\)\s+=\s+"
                  r"(?P<ret>-?\d+|0x[0-9a-f]+|\?)(?P<tail>.*)$")
UNFINISHED = re.compile(_PID + r"(?P<call>\w+)\((?P<args>.*)<unfinished \.\.\.>$")
RESUMED = re.compile(_PID + r"<\.\.\. (?P<call>\w+) resumed>(?P<rest>.*)\)\s+=\s+"
                     r"(?P<ret>-?\d+|0x[0-9a-f]+|\?)(?P<tail>.*)$")
PATH = re.compile(r'"([^"]+)"')
IP = re.compile(r'inet_addr\("([^"]+)"\)')


def _event(pid, call, args, ret):
    return {"pid": pid, "syscall": call, "args_raw": args[:500],
            "result": ret, "paths": PATH.findall(args)[:10],
            "ips": IP.findall(args)}


def parse_strace(text: str) -> list[dict]:
    events, pending = [], {}
    for raw in text.splitlines():
        line = raw.strip()
        m = LINE.match(line)
        if m:
            events.append(_event(m.group("pb") or m.group("pp"),
                                 m.group("call"), m.group("args"), m.group("ret")))
            continue
        u = UNFINISHED.match(line)
        if u:
            pending[(u.group("pb") or u.group("pp"), u.group("call"))] = u.group("args")
            continue
        r = RESUMED.match(line)
        if r:
            pid, call = r.group("pb") or r.group("pp"), r.group("call")
            args = pending.pop((pid, call), "") + r.group("rest")
            events.append(_event(pid, call, args, r.group("ret")))
    for (pid, call), args in pending.items():   # truncated log: surface anyway
        events.append(_event(pid, call, args, "unfinished"))
    return events
