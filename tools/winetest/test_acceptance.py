#!/usr/bin/env python3
"""Run with python3 tools/winetest/test_acceptance.py."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import run

with TemporaryDirectory() as tmp:
    root = Path(tmp)
    run.BUILD = root
    for directory in ("dlls/ntoskrnl.exe", "dlls/user32", "programs/sc"):
        tests = root / directory / "tests"
        tests.mkdir(parents=True)
        (tests / "testlist.c").touch()
    assert run.built_modules(root) == ["ntoskrnl.exe", "user32", "sc.exe"]
    for module, directory in (("ntoskrnl.exe", "dlls/ntoskrnl.exe"), ("sc.exe", "programs/sc")):
        assert run.test_exe(module, "test.exe") == root / directory / "tests/x86_64-windows/test.exe"

    (root / "units.tsv").write_text("user32\tu.exe\tmsg\nsc.exe\ts.exe\tsc\n")
    results = root / "results.tsv"
    first, last = "user32\tmsg\t1\t2\n", "sc.exe\tsc\t0\t3\n"
    for invalid in ("", first, first + first, first + last + last, first + "bad\n",
                    first + last.replace("sc.exe", "unknown")):
        results.write_text(invalid)
        assert not run.results_complete(root)
    results.write_text(last + first)
    assert run.results_complete(root)  # A failed unit still counts as measured.

    # Simulate a fault after one result, before DONE. Preserve the unit and
    # report partial coverage even if the old result directory was complete.
    run.OUT = root
    run.MODULES = "user32"
    run.PROBES = []
    executable = run.test_exe("user32", "user32_test.exe")
    executable.parent.mkdir(parents=True)
    executable.touch()

    def fault(qemu, uart, log, share):
        (share / "out/results-user32.tsv").write_text(first)
        raise SystemExit(1)

    with patch.object(run, "drive", fault), patch.object(run, "xtask"), \
         patch.object(run.subprocess, "run", return_value=run.subprocess.CompletedProcess([], 0)), \
         patch.object(run.subprocess, "Popen") as launcher:
        launcher.return_value.poll.return_value = 1
        assert not run.oxide(root / "units.tsv")
    assert (root / "oxide/results.tsv").read_text() == first
    assert not run.results_complete(root / "oxide")

    # Acceptance runs the VM and host sequentially. Stale host results
    # cannot supply a comparison after a failed guest boot.
    run.ACCEPTANCE = True
    run.REPORT = root / "report.md"
    run.UNITS = ""
    (root / "baseline").mkdir()
    stale = root / "baseline/results.tsv"
    events = []

    def guest(units):
        assert not stale.exists()
        events.append("guest")
        return finished

    for finished in (False, True):
        stale.write_text(first)
        events.clear()
        with patch.object(run, "ENV", {}), patch.object(run, "build_wine"), patch.object(run, "xtask"), \
             patch.object(run, "oxide", guest), patch.object(run, "baseline", lambda units: events.append("host")):
            try:
                run.main()
            except SystemExit as error:
                assert error.code == 1  # No complete rows or active desktop.
            else:
                raise AssertionError("accepted incomplete run")
        assert events == (["guest", "host"] if finished else ["guest"])

print("acceptance inventory, coverage and fault recovery: ok")
