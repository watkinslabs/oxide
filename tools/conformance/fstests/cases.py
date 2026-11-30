"""Stage named tests and their golden outputs from the pinned upstream build."""
from pathlib import Path
import re
import shutil
import sys


DEFAULT_CASES = ("ext4/001", "generic/360", "generic/423")


def validate(names):
    if not names or len(names) != len(set(names)):
        raise ValueError("expected a nonempty list of distinct cases")
    for name in names:
        if not re.fullmatch(r"(ext4|generic)/[0-9]{3}", name):
            raise ValueError(f"expected a named ext4 or generic case, got {name!r}")
    return names


def stage(build, payload, names):
    helpers = payload / "src"
    helpers.mkdir(parents=True, exist_ok=True)
    # Common scripts invoke helpers indirectly. Stage the built runtime
    # inventory so test prerequisites do not depend on literal call sites.
    for binary in (build / "src").rglob("*"):
        if binary.is_file() and binary.stat().st_mode & 0o111:
            destination = helpers / binary.relative_to(build / "src")
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(binary, destination)
    for name in validate(names):
        test = build / "tests" / name
        if not test.is_file():
            raise ValueError(f"missing upstream case {name}")
        destination = payload / "tests" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(test, destination)
        shutil.copy2(test.parent / "group.list", destination.parent)
        for sidecar in test.parent.glob(test.name + ".*"):
            if sidecar.is_file():
                shutil.copy2(sidecar, destination.parent)
    (payload / "selected-cases").write_text("".join(name + "\n" for name in names))


if __name__ == "__main__":
    try:
        stage(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:] or DEFAULT_CASES)
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
