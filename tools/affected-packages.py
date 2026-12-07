#!/usr/bin/env python3
"""Select changed workspace packages and their reverse-dependency closure."""

import argparse
import json
from pathlib import Path
import sys


FULL_FILES = {"Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "rustfmt.toml"}
FULL_PREFIXES = (".cargo/", "targets/", "vendor/", "kernel/")
SOURCE_PREFIXES = ("crates/", "userspace/")


def package_rows(metadata):
    members = set(metadata["workspace_members"])
    return [package for package in metadata["packages"] if package["id"] in members]


def select(metadata, changed, root):
    packages = package_rows(metadata)
    ids = {package["id"] for package in packages}
    names = {package["id"]: package["name"] for package in packages}
    roots = sorted(
        ((Path(package["manifest_path"]).parent.resolve(), package["id"]) for package in packages),
        key=lambda row: len(row[0].parts), reverse=True,
    )
    all_ids = set(ids)
    selected = set()
    full = False
    for raw in changed:
        rel = raw.strip().removeprefix("./")
        if not rel:
            continue
        if rel in FULL_FILES or rel.startswith(FULL_PREFIXES):
            full = True
            break
        path = (root / rel).resolve()
        owner = next((pkg_id for pkg_root, pkg_id in roots if path == pkg_root or pkg_root in path.parents), None)
        if owner is not None:
            selected.add(owner)
        elif rel.startswith(SOURCE_PREFIXES):
            full = True
            break
    if full:
        selected = all_ids

    reverse = {pkg_id: set() for pkg_id in ids}
    resolve = metadata.get("resolve") or {}
    for node in resolve.get("nodes", []):
        if node["id"] not in ids:
            continue
        for dep in node.get("deps", []):
            dep_id = dep["pkg"]
            if dep_id in ids:
                reverse[dep_id].add(node["id"])
    pending = list(selected)
    while pending:
        pkg_id = pending.pop()
        for dependant in reverse[pkg_id] - selected:
            selected.add(dependant)
            pending.append(dependant)
    return sorted(names[pkg_id] for pkg_id in selected)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata", required=True, type=Path)
    parser.add_argument("--changed-file-list", required=True, type=Path)
    args = parser.parse_args()
    try:
        metadata = json.loads(args.metadata.read_text())
        changed = args.changed_file_list.read_text().splitlines()
        root = Path(metadata["workspace_root"]).resolve()
        packages = select(metadata, changed, root)
        sys.stdout.write("\n".join(packages) + ("\n" if packages else ""))
    except (OSError, KeyError, json.JSONDecodeError) as error:
        print(f"affected-packages: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
