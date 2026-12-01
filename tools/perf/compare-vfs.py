#!/usr/bin/env python3
"""Compare the two serial logs from the matched 1/2/4-worker VFS run."""
import argparse
import itertools
import re
from pathlib import Path
from statistics import median

CASES = list(itertools.product(("open", "stat"), ("same", "private"), (1, 2, 4)))
TRIALS = 5
ITERATIONS = 10000
SAMPLE = re.compile(r"VFS workers=(\d+) layout=(same|private) op=(open|stat) "
                    r"iterations=(\d+) ops=(\d+) elapsed_ns=(\d+)")


def read_samples(path):
    samples = {case: {} for case in CASES}
    expected = None
    completed = False
    for line in path.read_text(errors="replace").splitlines():
        if line.startswith("BEGIN_FS "):
            _, op, layout, workers, trial = line.split()
            if expected or completed:
                raise ValueError(f"{path}: missing result or duplicate run before {line}")
            expected = ((op, layout, int(workers)), int(trial))
        elif line.startswith("VFS workers="):
            row = SAMPLE.fullmatch(line)
            if not row or not expected:
                raise ValueError(f"{path}: unexpected result {line}")
            workers, layout, op, count, total, ns = row.groups()
            case, trial = expected
            if (case != (op, layout, int(workers)) or case not in samples or
                    trial not in range(1, TRIALS + 1) or trial in samples[case] or
                    int(count) != ITERATIONS or int(total) != ITERATIONS * int(workers) or int(ns) <= 0):
                raise ValueError(f"{path}: mismatched or duplicate sample {line}")
            samples[case][trial] = 1e9 * int(total) / int(ns)
            expected = None
        elif line.startswith("OXIDE_FS_DONE"):
            if completed or line != "OXIDE_FS_DONE 0":
                raise ValueError(f"{path}: invalid completion {line}")
            completed = True
    if expected or not completed or any(len(v) != TRIALS for v in samples.values()):
        raise ValueError(f"{path}: incomplete workload")
    return samples


def rate(cases, key):
    values = cases[key].values()
    mid = median(values)
    return mid, f"{mid:,.0f} ({min(values):,.0f}–{max(values):,.0f})"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("linux", type=Path)
    parser.add_argument("oxide", type=Path)
    args = parser.parse_args()
    try:
        linux, oxide = read_samples(args.linux), read_samples(args.oxide)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print("| Operation | Files | Workers | Linux ops/s (range) | Oxide ops/s (range) | Linux / Oxide |")
    print("|---|---|---:|---:|---:|---:|")
    for case in CASES:
        lin, lin_text = rate(linux, case)
        ox, ox_text = rate(oxide, case)
        op, layout, workers = case
        print(f"| {op} | {layout} | {workers} | {lin_text} | {ox_text} | {lin / ox:.2f}× |")
