#!/usr/bin/env python3
"""Fingerprint every input that changes a finalized rootfs image."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


ROOTFS_ENV = (
    "OXIDE_QUICKBOOT_PROFILE", "OXIDE_IMAGES_DIR", "OXIDE_WINDOWS_APPS_CACHE",
    "OXIDE_WINE_PROFILE", "OXIDE_DRM_RENDER_SMOKE", "OXIDE_AF_PACKET_DIFF_SMOKE",
    "OXIDE_WAIT_DIFF_SMOKE", "OXIDE_WAIT_DIFF_SYSLOG", "OXIDE_SOCKOPT_DIFF_SMOKE", "OXIDE_HARDWARE_AUDIT",
    "OXIDE_WINDOWS_NOTEPAD_SMOKE", "OXIDE_WINDOWS_UI_SMOKE", "OXIDE_WINDOWS_VULKAN_SMOKE",
    "OXIDE_VULKAN_VENUS_SMOKE", "OXIDE_REQUEST_KEY_SMOKE", "OXIDE_SWAPFILE_SMOKE",
    "OXIDE_IO_URING_EXT4_SMOKE", "OXIDE_EXT4_BIGALLOC_SMOKE",
    "OXIDE_FILESYSTEM_PUBLICATION_SMOKE", "OXIDE_ATA_IDENTITY_SMOKE", "OXIDE_ATA_SAT_SMOKE",
    "OXIDE_USB_SCSI_SMOKE", "OXIDE_V4L2_SMOKE", "OXIDE_LDT_SMOKE",
    "OXIDE_GNOME_INPUT_CLASSIFY_SMOKE", "OXIDE_VIRTIO_INPUT_REBIND_SMOKE",
    "OXIDE_INPUT_DELIVERY_SMOKE", "OXIDE_MUTTER_DEBUG", "OXIDE_CLUTTER_DEBUG",
    "OXIDE_MESA_LOADER_DRIVER_OVERRIDE",
)
INPUT_ROOTS = ("tools/xtask/src/rootfs_disks", "tools/xtask/src/windows_setup_image", "userspace")
# The probe binaries staged into the root (nt-host among them) also compile
# every local crate they link: the native-thread ABI version, for one, lives
# in a kernel crate outside `userspace`.
PROBE_WORKSPACE = "userspace/probes/Cargo.toml"
INPUT_FILES = (
    "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "tools/xtask/Cargo.toml",
    "tools/xtask/src/rootfs.rs", "tools/xtask/src/rootfs_disks.rs",
    "tools/xtask/src/rootfs_glibc.rs", "tools/xtask/src/windows_setup_image.rs",
)
VALUE_ENV = {"OXIDE_MUTTER_DEBUG", "OXIDE_CLUTTER_DEBUG", "OXIDE_MESA_LOADER_DRIVER_OVERRIDE"}


def add(hasher, label, data):
    encoded = data if isinstance(data, bytes) else str(data).encode()
    hasher.update(label.encode() + b"\0" + len(encoded).to_bytes(8, "little") + encoded)


def file_digest(path, memo):
    stat = path.stat()
    identity = f"{path.resolve()}\0{stat.st_dev}\0{stat.st_ino}\0{stat.st_size}\0{stat.st_mtime_ns}\0{stat.st_ctime_ns}"
    slot = memo / (hashlib.sha256(identity.encode()).hexdigest() + ".sha256")
    if slot.is_file():
        value = slot.read_text().strip()
        if len(value) == 64:
            return value
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(8 * 1024 * 1024):
            digest.update(chunk)
    value = digest.hexdigest()
    memo.mkdir(parents=True, exist_ok=True)
    temporary = slot.with_suffix(f".{os.getpid()}.tmp")
    temporary.write_text(value + "\n")
    try:
        temporary.replace(slot)
    except OSError:
        temporary.unlink(missing_ok=True)
    return value


def linked_local_crates(metadata):
    """Directories of local packages reachable from the workspace members
    through normal or build dependencies; dev-only edges are not linked."""
    local = {p["id"]: Path(p["manifest_path"]).parent for p in metadata["packages"] if p["source"] is None}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    seen, stack = set(), list(metadata["workspace_members"])
    while stack:
        package = stack.pop()
        if package in seen: continue
        seen.add(package)
        for dep in nodes[package]["deps"]:
            if any(kind["kind"] != "dev" for kind in dep["dep_kinds"]): stack.append(dep["pkg"])
    return sorted({local[package] for package in seen if package in local})


def probe_roots(repo):
    result = subprocess.run(["cargo", "metadata", "--format-version", "1", "--offline",
                             "--manifest-path", str(repo / PROBE_WORKSPACE)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    if result.returncode:
        raise ValueError(f"cargo metadata {PROBE_WORKSPACE} failed: {result.stderr.strip()}")
    return linked_local_crates(json.loads(result.stdout))


def input_files(repo):
    files = [repo / name for name in INPUT_FILES]
    for root in [repo / name for name in INPUT_ROOTS] + probe_roots(repo):
        files.extend(path for path in root.rglob("*")
            if path.is_file() and "target" not in path.relative_to(root).parts)
    return sorted(set(files))


def app_archives(repo):
    if "OXIDE_WINDOWS_NOTEPAD_SMOKE" not in os.environ:
        return []
    manifest = repo / "tools/xtask/src/rootfs_disks/windows_notepad/apps.manifest"
    cache = Path(os.environ.get("OXIDE_WINDOWS_APPS_CACHE", repo.parent / "windows-apps"))
    archives = []
    for line in manifest.read_text().splitlines():
        fields = line.split("|")
        if fields[0] == "app" and len(fields) == 9:
            archives.append((fields[1], fields[2], fields[6], fields[7], cache / f"{fields[1]}-{fields[3]}" / fields[6]))
    return archives


def fingerprint(repo, source, arch, memo):
    digest = hashlib.sha256()
    add(digest, "schema", "oxide-rootfs-cache-v2")
    add(digest, "arch", arch)
    add(digest, "source-name", source.name)
    add(digest, "source-sha256", file_digest(source, memo))
    for path in input_files(repo):
        add(digest, f"input:{path.relative_to(repo)}", file_digest(path, memo))
    for name in ROOTFS_ENV:
        if name == "OXIDE_QUICKBOOT_PROFILE": value = os.environ.get(name, "gnome")
        elif name == "OXIDE_WINE_PROFILE": value = os.environ.get(name, "release")
        elif name == "OXIDE_IMAGES_DIR": value = str(Path(os.environ.get(name, repo.parent / "images")).resolve())
        elif name == "OXIDE_WINDOWS_APPS_CACHE": value = str(Path(os.environ.get(name, repo.parent / "windows-apps")).resolve())
        elif name in VALUE_ENV: value = os.environ.get(name, "<unset>")
        else: value = "<set>" if name in os.environ else "<unset>"
        add(digest, f"env:{name}", value)
    for app_id, name, archive, expected, path in app_archives(repo):
        add(digest, f"app:{app_id}:contract", f"{name}\0{archive}\0{expected}")
        add(digest, f"app:{app_id}:present", path.is_file())
        if path.is_file():
            add(digest, f"app:{app_id}:sha256", file_digest(path, memo))
    for command in (("rustc", "-vV"), ("gcc", "--version"), ("debugfs", "-V"), ("mkfs.ext4", "-V")):
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
        add(digest, "tool:" + command[0], result.stdout)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--arch", required=True)
    parser.add_argument("--memo", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(fingerprint(args.repo.resolve(), args.source.resolve(), args.arch, args.memo.resolve()))
    except (OSError, ValueError) as error:
        print(f"rootfs-cache-key: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
