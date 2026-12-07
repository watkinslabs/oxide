#!/usr/bin/env python3
"""Hosted check that the winetest root disk is reused only for unchanged
inputs (KI-2020): `python3 tools/winetest/test_rootfs_reuse.py`.

1. run.py never forces reuse of an existing namespace root image; staging
   always goes through xtask's content-keyed finalized-rootfs cache.
2. That cache key changes when a local crate the probe binaries link changes
   (the native-thread ABI version lives in one), and not for a dev-only one.
"""
import importlib.util
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


run = load("run", HERE / "run.py")
key = load("rootfs_cache_key", HERE.parents[1] / "tools/rootfs-cache-key.py")


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def crate(root, rel, deps="", dev=""):
    name = Path(rel).name
    write(root / rel / "Cargo.toml", f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n'
          f'[lib]\npath = "src/lib.rs"\n[dependencies]\n{deps}[dev-dependencies]\n{dev}')
    write(root / rel / "src/lib.rs", "")


# 1. The harness decision: with the namespace root image present, neither the
# harness nor an inherited variable makes xtask skip the keyed staging.
with tempfile.TemporaryDirectory() as directory:
    run.ROOT = Path(directory)
    write(run.ROOT / "target/builds" / run.BUILD_ID / "root-x86_64.img", "stale root")
    for environ in ({}, {"OXIDE_SKIP_ROOTFS": "1"}):
        env = run.image_env(environ)
        assert "OXIDE_SKIP_ROOTFS" not in env, env
        assert env["OXIDE_WINDOWS_NOTEPAD_SMOKE"] == "1" and env["OXIDE_WINE_PROFILE"] == "release", env

# 2. The cache key covers what the probes link, outside `userspace` too.
with tempfile.TemporaryDirectory() as directory:
    repo = Path(directory).resolve()
    for name in key.INPUT_FILES:
        write(repo / name, name)
    # The kernel workspace owns the linked crates, as in the tree.
    write(repo / "Cargo.toml", '[workspace]\nresolver = "2"\nmembers = ["crates/kernel/syscall", "crates/shared/fixture"]\n')
    write(repo / "tools/xtask/src/rootfs_disks/input", "disks")
    write(repo / "userspace/probes/Cargo.toml", '[workspace]\nresolver = "2"\nmembers = ["windows-runtime"]\n')
    crate(repo, "userspace/probes/windows-runtime", deps='syscall = { path = "../../../crates/kernel/syscall" }\n',
          dev='fixture = { path = "../../../crates/shared/fixture" }\n')
    crate(repo, "crates/kernel/syscall")
    crate(repo, "crates/shared/fixture")
    source = repo / "profile-x86_64-root.img"
    source.write_bytes(b"packed-root")
    memo = repo / "memo"
    first = key.fingerprint(repo, source, "x86_64", memo)
    assert first == key.fingerprint(repo, source, "x86_64", memo), "stable for unchanged inputs"
    write(repo / "crates/kernel/syscall/src/lib.rs", "pub const VERSION: u64 = 3;\n")
    second = key.fingerprint(repo, source, "x86_64", memo)
    assert second != first, "a linked kernel crate change must rebuild the root"
    write(repo / "crates/shared/fixture/src/lib.rs", "// test-only\n")
    assert key.fingerprint(repo, source, "x86_64", memo) == second, "a dev-only crate is not linked"

print("rootfs-reuse: ok")
sys.exit(0)
