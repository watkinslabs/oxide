#!/usr/bin/env python3
"""Run the single cross-architecture filesystem-publication probe."""
import os
from pathlib import Path
import sys


root = Path(__file__).resolve().parents[2]
manifest = root / "userspace/probes/Cargo.toml"
os.execvp("cargo", ["cargo", "run", "--quiet", "--release", "--manifest-path", str(manifest),
                     "-p", "filesystem_publication", "--", *sys.argv[1:]])


if __name__ == "__main__":
    raise SystemExit(main())
