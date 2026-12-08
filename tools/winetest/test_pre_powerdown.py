#!/usr/bin/env python3
"""Hosted check of the pre-powerdown debug-shell command:
`python3 tools/winetest/test_pre_powerdown.py`."""
import importlib.util
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location("run", Path(__file__).with_name("run.py"))
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)


class Shell:
    """Fake serial: echoes each sent line, then emits `replies` one read at a time."""
    def __init__(self, replies):
        self.t, self.buf, self.sent, self.replies = 0.0, bytearray(), [], list(replies)
    def now(self):
        return self.t
    def send(self, line):
        self.sent.append(line)
        self.buf.extend(line + b"\r\n")
    def read(self):
        self.t += 0.5
        d = self.replies.pop(0) if self.replies else b""
        self.buf.extend(d)
        return d


# The echoed command line must not satisfy the marker; the shell's output does.
s = Shell([b"", b"input4 Power Button\r\n", b"PRE-POWERDOWN-DONE\r\n"])
assert run.pre_powerdown(s.read, s.send, s.buf, "cat /proc/interrupts", now=s.now)
assert run.PRE_POWERDOWN_DONE not in s.sent[0], s.sent
assert s.sent[0].startswith(b"cat /proc/interrupts; echo "), s.sent
assert b"Power Button" in s.buf
# A shell that never prints the marker ends at the timeout, echo included.
s = Shell([])
assert not run.pre_powerdown(s.read, s.send, s.buf, "true", now=s.now, timeout=5)
assert s.t <= 5.5, s.t
# No command: nothing is sent.
s = Shell([])
assert not run.pre_powerdown(s.read, s.send, s.buf, "", now=s.now)
assert not s.sent
print("pre-powerdown: ok")
sys.exit(0)
