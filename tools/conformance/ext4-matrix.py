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

EXT4_BATCHES = {
    "feature-specific": frozenset({
        "003", "024", "025", "030", "031", "032", "033", "035", "047",
        "053", "056", "059", "060", "061", "062", "063", "306",
    }),
    "journal and recovery": frozenset({
        "006", "007", "008", "009", "010", "011", "012", "013", "014",
        "015", "016", "017", "018", "019", "021", "036", "037", "038",
        "039", "050", "051", "054", "271",
    }),
    "namespace and metadata": frozenset({
        "004", "005", "022", "023", "026", "027", "028", "029", "034",
        "042", "043", "044", "045", "048", "049", "052", "055", "057",
        "058", "305",
    }),
    "data and mapping": frozenset({
        "001", "020", "040", "041", "046", "301", "302", "303", "304",
        "307", "308",
    }),
}

EXT4_PREREQUISITES = {
    "004": "guest dump/restore tools",
    "006": "guest e2fuzz and population tools",
    "020": "MOVE_EXT helpers",
    "029": "separate external-journal device",
    "030": "DAX-capable paired scratch device",
    "031": "DAX-capable paired scratch device",
    "032": "loop device and backing store",
    "033": "device-mapper sparse device with at least 4 GiB backing",
    "034": "guest quota tools",
    "045": "geometry for more than 65,000 subdirectories",
    "046": "scratch device larger than 5 GiB",
    "047": "DAX-capable paired scratch device",
    "048": "1 GiB scratch geometry",
    "052": "loop device and 20 GiB sparse backing",
    "053": "loop external journal and guest quota tools",
    "055": "guest quota tools and fsgqa accounts",
    "056": "2 GiB scratch geometry",
    "059": "1 GiB scratch geometry",
    "060": "9 GiB scratch geometry",
    "061": "atomic-write device and atomic-capable fio/libaio",
    "062": "atomic-write device and atomic-capable fio/libaio",
    "063": "multi-block atomic-write device and xfs_io support",
    "301": "MOVE_EXT helpers and fio/libaio",
    "302": "MOVE_EXT helpers and fio/libaio",
    "303": "MOVE_EXT helpers and fio/libaio",
    "304": "MOVE_EXT helpers and fio/libaio",
    "306": "1 GiB growth geometry",
    "307": "MOVE_EXT helpers",
    "308": "MOVE_EXT helpers",
}

GENERIC_CASES = frozenset(f"generic/{case:03}" for case in range(1, 810))
GENERIC_EXT4_EXCLUDED = frozenset({"generic/740"})
DEVICE_CHECK_MARKERS = (
    "atomic_write", "block_device", "dax", "debugfs", "dm", "hugepage",
    "large_scratch", "local_device", "logdev", "loop", "scsi", "scratch_16",
    "scratch_size", "thp", "zloop", "zoned_device",
)
TOOL_CHECK_MARKERS = (
    "aiodio", "btrfs_command", "command", "fio", "fssum", "group", "log_writes",
    "math", "nobody", "populate_commands", "quota_foreign", "runas", "test_program",
    "user", "xfs_io_command",
)


def ext4_inventory(names):
    names = list(names)
    expected = set().union(*EXT4_BATCHES.values())
    actual = {name.removeprefix("ext4/") for name in names}
    duplicate = len(names) != len(actual)
    overlap = sum(len(cases) for cases in EXT4_BATCHES.values()) != len(expected)
    if duplicate or overlap or actual != expected:
        raise ValueError(f"ext4 classification mismatch: missing={sorted(expected - actual)} extra={sorted(actual - expected)} duplicate={duplicate} overlap={overlap}")


def ext4_classification(name):
    case = name.removeprefix("ext4/")
    batches = [batch for batch, cases in EXT4_BATCHES.items() if case in cases]
    if len(batches) != 1:
        raise ValueError(f"unclassified ext4 case {name}")
    prerequisite = EXT4_PREREQUISITES.get(case, "no additional paired-harness prerequisite recorded")
    return f"classified applicable: {batches[0]}; exact workload unrun", prerequisite


def generic_inventory(cases):
    cases = list(cases)
    names = {name for name, _ in cases}
    excluded = {name for name, ext4_excluded in cases if ext4_excluded}
    duplicate = len(cases) != len(names)
    if duplicate or names != GENERIC_CASES or excluded != GENERIC_EXT4_EXCLUDED:
        raise ValueError(f"generic classification mismatch: missing={sorted(GENERIC_CASES - names)} extra={sorted(names - GENERIC_CASES)} duplicate={duplicate} excluded={sorted(excluded)}")


def prerequisite_classes(checks):
    classes = set()
    for check in checks.split():
        if check.startswith("_exclude"):
            classes.add("filesystem selection")
        elif any(marker in check for marker in DEVICE_CHECK_MARKERS):
            classes.add("device or geometry")
        elif any(marker in check for marker in TOOL_CHECK_MARKERS):
            classes.add("guest tool or account")
        else:
            classes.add("filesystem or VFS capability")
    return ", ".join(sorted(classes)) if classes else "no declared runtime prerequisite"


def generic_classification(name, checks):
    if name in GENERIC_EXT4_EXCLUDED:
        return "classified inapplicable: pinned script excludes ext4", "explicit _exclude_fs ext4"
    return "classified applicable subject to prerequisites; exact workload unrun", f"prerequisite classes: {prerequisite_classes(checks)}"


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
            ext4_excluded = any("ext4" in line.split()[1:] for line in re.findall(r"^[ \t]*_exclude_fs[^\n]*", script, re.MULTILINE))
            yield member.name.removeprefix("tests/"), " ".join(groups[0].split()), " ".join(sorted(set(checks))), ext4_excluded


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
    guests = list(guest_cases(args.fstests))
    ext4_inventory(name for name, _, _, _ in guests if name.startswith("ext4/"))
    generic_inventory((name, excluded) for name, _, _, excluded in guests if name.startswith("generic/"))
    for name, groups, checks, _ in guests:
        outcomes = [measured.pop((guest, name), "not run") for guest in ("linux", "oxide")]
        coverage = "paired" if "not run" not in outcomes else "applicability unassessed" if outcomes == ["not run"] * 2 else "one kernel measured"
        evidence = "unchanged upstream script" if coverage == "paired" else ""
        if name.startswith("ext4/") and outcomes == ["not run"] * 2:
            coverage, evidence = ext4_classification(name)
        elif name.startswith("generic/") and outcomes == ["not run"] * 2:
            coverage, evidence = generic_classification(name, checks)
        writer.writerow(["fstests", name.split("/")[0], name, "", coverage, *outcomes, evidence, groups, checks, "; ".join(history.get(name, []))])
    if measured:
        raise ValueError(f"cases absent from pinned fstests source: {sorted(measured)}")
    for i, (target, name, outcome) in enumerate(hosted):
        coverage = "native" if i < base_count else "additional named run"
        writer.writerow(["Oxide hosted", target, name, "", coverage, "not applicable", outcome, "", "", "", ""])


if __name__ == "__main__":
    main()
