"""A focused comparison creates only selected prefixes and keeps the evidence."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import run


with TemporaryDirectory() as tmp:
    root = Path(tmp)
    run.OUT = run.BUILD = root
    run.MODULES = "ntdll,kernel32"
    run.PROBES = []
    run.ACCEPTANCE = False
    units = root / "units.tsv"
    units.write_text("ntdll\tntdll_test.exe\tfile\n")
    prefix = root / "baseline/prefixes/ntdll"
    commands = []

    def invoke(cmd, *, env, **kwargs):
        assert Path(env["WINEPREFIX"]) == prefix and prefix.is_dir()
        commands.append(cmd[-1])
        if cmd[0] == "timeout":
            kwargs["stdout"].write(b"unit log")
        return run.subprocess.CompletedProcess(cmd, 0)

    with patch.object(run.subprocess, "Popen"), patch.object(run.subprocess, "run", invoke):
        run.baseline(units)
        assert commands == ["-i", "-w", "file", "-k", "-w"]
        assert not prefix.exists()
        assert (root / "baseline/logs/ntdll/file.log").read_bytes() == b"unit log"
        assert run.results_complete(root / "baseline")
        with patch.object(run, "ENV", {"WINETEST_REUSE_BASELINE": "1"}):
            run.baseline(units)
        assert len(commands) == 5
