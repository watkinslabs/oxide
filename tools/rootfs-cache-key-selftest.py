#!/usr/bin/env python3
"""RED/GREEN control for finalized-root input fingerprints."""

import importlib.util
import os
from pathlib import Path
import re
import tempfile


SCRIPT = Path(__file__).with_name("rootfs-cache-key.py")
SPEC = importlib.util.spec_from_file_location("rootfs_cache_key", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def main():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for name in MODULE.INPUT_FILES:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name)
        for name in MODULE.INPUT_ROOTS:
            path = root / name / "input"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name)
        probes = root / MODULE.PROBE_WORKSPACE
        probes.parent.mkdir(parents=True, exist_ok=True)
        probes.write_text('[workspace]\nresolver = "2"\nmembers = ["probe"]\n')
        (probes.parent / "probe/src").mkdir(parents=True)
        (probes.parent / "probe/Cargo.toml").write_text('[package]\nname = "probe"\nversion = "0.1.0"\nedition = "2021"\n')
        (probes.parent / "probe/src/lib.rs").write_text("")
        source = root / "profile-x86_64-root.img"
        source.write_bytes(b"packed-root")
        memo = root / "memo"
        first = MODULE.fingerprint(root, source, "x86_64", memo)
        assert first == MODULE.fingerprint(root, source, "x86_64", memo)
        (root / MODULE.INPUT_FILES[0]).write_text("changed")
        assert first != MODULE.fingerprint(root, source, "x86_64", memo)
        old = os.environ.get("OXIDE_WAIT_DIFF_SYSLOG")
        os.environ["OXIDE_WAIT_DIFF_SYSLOG"] = "1"
        try:
            assert first != MODULE.fingerprint(root, source, "x86_64", memo)
        finally:
            if old is None: os.environ.pop("OXIDE_WAIT_DIFF_SYSLOG", None)
            else: os.environ["OXIDE_WAIT_DIFF_SYSLOG"] = old
    repo = SCRIPT.parent.parent
    sources = [repo / "tools/xtask/src/rootfs_glibc.rs", repo / "tools/xtask/src/rootfs_disks.rs"]
    sources.extend((repo / "tools/xtask/src/rootfs_disks").rglob("*.rs"))
    used = set()
    for source in sources:
        used.update(re.findall(r'std::env::var(?:_os)?\("(OXIDE_[A-Z0-9_]+)"', source.read_text()))
    test_only = {"OXIDE_ICON_PROBE_DIR", "OXIDE_ICON_PROBE_OUT", "OXIDE_WINE"}
    assert used - test_only <= set(MODULE.ROOTFS_ENV), sorted(used - test_only - set(MODULE.ROOTFS_ENV))
    print("rootfs-cache-key-selftest: PASS")


if __name__ == "__main__":
    main()
