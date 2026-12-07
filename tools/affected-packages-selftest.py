#!/usr/bin/env python3
"""RED/GREEN controls for affected-packages.py selection boundaries."""

import importlib.util
from pathlib import Path
import tempfile


SCRIPT = Path(__file__).with_name("affected-packages.py")
SPEC = importlib.util.spec_from_file_location("affected_packages", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def metadata(root):
    packages = [
        {"id": "a", "name": "a", "manifest_path": str(root / "crates/a/Cargo.toml")},
        {"id": "b", "name": "b", "manifest_path": str(root / "crates/b/Cargo.toml")},
        {"id": "c", "name": "c", "manifest_path": str(root / "tools/c/Cargo.toml")},
    ]
    nodes = [
        {"id": "a", "deps": []},
        {"id": "b", "deps": [{"pkg": "a"}]},
        {"id": "c", "deps": []},
    ]
    return {"workspace_root": str(root), "workspace_members": ["a", "b", "c"],
            "packages": packages, "resolve": {"nodes": nodes}}


def main():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        data = metadata(root)
        assert MODULE.select(data, ["crates/a/src/lib.rs"], root) == ["a", "b"]
        assert MODULE.select(data, ["crates/b/src/lib.rs"], root) == ["b"]
        assert MODULE.select(data, ["tools/unowned.sh"], root) == []
        assert MODULE.select(data, ["Cargo.lock"], root) == ["a", "b", "c"]
        assert MODULE.select(data, ["crates/deleted/src/lib.rs"], root) == ["a", "b", "c"]
    print("affected-packages-selftest: PASS")


if __name__ == "__main__":
    main()
