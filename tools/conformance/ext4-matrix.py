#!/usr/bin/env python3
"""Build the case matrix from pinned sources, hosted output, and paired guest reports."""
import argparse
import csv
import io
import re
import subprocess
import sys
import tarfile
from pathlib import Path

FSTESTS = "d07dca72d2455f4ba8c660ad4c008541ccccb707"


def hosted_tests(log):
    rows = []
    target = None
    summary = [0, 0, 0]
    for line in log.read_text().splitlines():
        start = re.match(r"\s*Running (?:unittests )?(\S+\.rs) \(", line)
        if start:
            target = start[1]
        case = re.fullmatch(r"test (\S+) \.\.\. (ok|FAILED|ignored)(?:, .*)?", line)
        if case:
            if target is None:
                raise ValueError("test output has no target")
            rows.append((target, case[1], {"ok": "pass", "FAILED": "fail", "ignored": "ignored"}[case[2]]))
        totals = re.match(r"test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored", line)
        if totals:
            summary = [old + int(new) for old, new in zip(summary, totals.groups())]
    if not rows or summary != [sum(r[2] == state for r in rows) for state in ("pass", "fail", "ignored")]:
        raise ValueError("incomplete hosted test output")
    return rows


def paired_results(paths):
    results = {}
    for path in paths:
        for line in path.read_text().splitlines():
            found = re.fullmatch(r"(linux|oxide) ((?:generic|ext4)/[0-9]{3}) (PASS|FAIL|SKIP|ERROR|PARTIAL)(?::.*)?", line)
            if not found:
                raise ValueError(f"{path}: unrecognized guest outcome {line!r}")
            guest, name, result = found.groups()
            key = guest, name
            if key in results:
                raise ValueError(f"duplicate measurement {key}")
            results[key] = result.lower()
    return results


def guest_cases(checkout):
    """Read test declarations from the pinned tree, including a dirty checkout."""
    archive = subprocess.check_output([
        "git", "-C", str(checkout), "archive", "--format=tar", FSTESTS, "tests/ext4", "tests/generic",
    ])
    with tarfile.open(fileobj=io.BytesIO(archive)) as tree:
        for member in tree:
            if not re.fullmatch(r"tests/(?:ext4|generic)/[0-9]{3}", member.name):
                continue
            script = tree.extractfile(member).read().decode("utf-8").replace(chr(92) + "\n", " ")
            groups = re.findall(r"^_begin_fstest[ \t]+([\w \t-]+)$", script, re.MULTILINE)
            if len(groups) != 1:
                raise ValueError(f"unrecognized groups in {member.name}")
            checks = re.findall(r"^[ \t]*(_(?:require|supported|exclude)_[a-zA-Z0-9_]+)\b", script, re.MULTILINE)
            yield member.name.removeprefix("tests/"), " ".join(groups[0].split()), " ".join(sorted(set(checks)))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("linux_ext4", type=Path)
    ap.add_argument("fstests", type=Path)
    ap.add_argument("hosted_log", type=Path)
    ap.add_argument("guest_reports", type=Path, nargs="+")
    ap.add_argument("--additional-hosted", type=Path, action="append", default=[],
                    help="named hosted run covering new cases since the full-suite log")
    ap.add_argument("--paired-retest", action="append", nargs=3, default=[],
                    metavar=("BUILD", "LINUX_REPORT", "OXIDE_REPORT"),
                    help="update paired outcomes at a named build and retain preceding results")
    args = ap.parse_args()
    hosted = hosted_tests(args.hosted_log)
    base_count = len(hosted)
    seen = {(target, name) for target, name, _ in hosted}
    for log in args.additional_hosted:
        for target, name, outcome in hosted_tests(log):
            if (target, name) in seen:
                raise ValueError(f"duplicate hosted evidence: {target} {name}")
            seen.add((target, name))
            hosted.append((target, name, outcome))
    measured = paired_results(args.guest_reports)
    history = {}
    for build, linux, oxide in args.paired_retest:
        retest = paired_results([Path(linux), Path(oxide)])
        names = {name for _, name in retest}
        if not names:
            raise ValueError(f"{build}: empty retest")
        for name in sorted(names):
            pair = [(guest, name) for guest in ("linux", "oxide")]
            if any(key not in measured or key not in retest for key in pair):
                raise ValueError(f"{build}: missing previous or current paired result for {name}")
            if name not in history:
                history[name] = ["initial " + "/".join(measured[k] for k in pair)]
            history[name].append(build + " " + "/".join(retest[k] for k in pair))
        measured.update(retest)
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["suite", "area_or_target", "case", "parameters", "coverage", "linux_result", "oxide_result", "oxide_test", "upstream_groups", "declared_checks", "paired_history_linux_oxide"])
    inventory = Path(__file__).with_name("ext4-kunit-inventory.py")
    output = subprocess.check_output([sys.executable, str(inventory), str(args.linux_ext4)], text=True)
    for row in csv.DictReader(io.StringIO(output), delimiter="\t"):
        matches = []
        for test in filter(None, row["oxide_test"].split("; ")):
            values = [result for _, name, result in hosted if name.split("::")[-1] == test]
            if len(values) != 1:
                raise ValueError(f"unresolved or ambiguous hosted mapping: {test}")
            matches.extend(values)
        outcome = "not mapped" if not matches else "pass" if all(v == "pass" for v in matches) else "/".join(matches)
        writer.writerow(["ext4 KUnit", row["area"], row["case"], row["parameters"], row["status"], "source reference only", outcome, row["oxide_test"], "", "", ""])
    for name, groups, checks in guest_cases(args.fstests):
        outcomes = [measured.pop((guest, name), "not run") for guest in ("linux", "oxide")]
        coverage = "paired" if "not run" not in outcomes else "applicability unassessed" if outcomes == ["not run"] * 2 else "one kernel measured"
        writer.writerow(["fstests", name.split("/")[0], name, "", coverage, *outcomes, "unchanged upstream script" if coverage == "paired" else "", groups, checks, "; ".join(history.get(name, []))])
    if measured:
        raise ValueError(f"cases absent from pinned fstests source: {sorted(measured)}")
    for i, (target, name, outcome) in enumerate(hosted):
        coverage = "native" if i < base_count else "additional named run"
        writer.writerow(["Oxide hosted", target, name, "", coverage, "not applicable", outcome, "", "", "", ""])


if __name__ == "__main__":
    main()
