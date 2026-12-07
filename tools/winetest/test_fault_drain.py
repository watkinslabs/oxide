#!/usr/bin/env python3
"""Hosted check that run.py keeps reading the fault dump after the token:
`python3 tools/winetest/test_fault_drain.py`."""
import importlib.util
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location("run", Path(__file__).with_name("run.py"))
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)

class Serial:
    """Fake clock + serial: each read advances 0.5 s; chunks arrive at the given reads."""
    def __init__(self, chunks):
        self.t, self.chunks, self.got = 0.0, list(chunks), bytearray()
    def now(self):
        return self.t
    def read(self):
        self.t += 0.5
        d = self.chunks.pop(0) if self.chunks else b""
        self.got.extend(d)
        return d

# The dump trickles in after the token with short gaps: all of it is read.
s = Serial([b" (#DE) err=0", b"", b" rip=ffffffff80123456", b"", b"", b"\\n[FAULT] rax=0\\n"])
run.drain_after_fault(s.read, now=s.now)
assert b"rip=ffffffff80123456" in s.got and b"rax=0" in s.got, s.got
# A silent line ends the drain after the quiet period.
s = Serial([])
run.drain_after_fault(s.read, now=s.now)
assert s.t <= run.FAULT_DRAIN_QUIET + 0.5, s.t
# A line that never goes quiet is cut at the cap.
s = Serial([b"x"] * 10000)
run.drain_after_fault(s.read, now=s.now)
assert s.t <= run.FAULT_DRAIN_CAP + 0.5, s.t
print("fault drain: ok")
sys.exit(0)
