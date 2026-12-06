#!/usr/bin/env python3
"""Hosted check for run.py's per-unit deadlines: `python3 tools/winetest/test_deadlines.py`."""
import importlib.util
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location("run", Path(__file__).with_name("run.py"))
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)

d = run.unit_deadlines("ntdll\tatom\t1\nuser32\tmsg\t74\nkernel32\tfile\t20\nbad\trow\n", floor=30, ceiling=120)
assert d[("ntdll", "atom")] == 30, d          # fast unit -> floor
assert d[("kernel32", "file")] == 80, d       # 3*20+20
assert d[("user32", "msg")] == 120, d         # capped at the ceiling
assert ("bad", "row") not in d, d             # malformed rows ignored
table = run.unit_deadlines(run.BASELINE_TIMES.read_text())
assert len(table) == 233 and all(run.DEADLINE_FLOOR <= v <= run.UNIT_TIMEOUT for v in table.values()), len(table)
print("deadlines: ok", sum(table.values()) // 60, "min worst case vs", 233 * run.UNIT_TIMEOUT // 60, "min before")
sys.exit(0)
