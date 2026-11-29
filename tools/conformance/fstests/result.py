"""Check every requested test's upstream xUnit outcome and the guest exit marker."""
import pathlib
import sys
import xml.etree.ElementTree as ET


def report(guest, output):
    result_dir = output / "results"
    document = ET.parse(result_dir / "result.xml")
    expected = {"ext4/001", "generic/360", "generic/423"}
    seen = set()
    passed = True
    for case in document.findall(".//testcase"):
        name = case.get("name")
        if name not in expected or name in seen:
            raise ValueError(f"unexpected or duplicate testcase {name}")
        seen.add(name)
        outcome = "PASS"
        for tag, status in (("failure", "FAIL"), ("error", "ERROR"), ("skipped", "SKIP")):
            child = case.find(tag)
            if child is not None:
                outcome = status
                print(f"{guest} {name} {outcome}: {child.get('message', '')}")
                break
        else:
            print(f"{guest} {name} {outcome}")
        passed &= outcome == "PASS"
    if seen != expected:
        raise ValueError(f"missing testcases: {sorted(expected - seen)}")
    code = int((result_dir / "check.exit").read_text())
    markers = [line for line in (output / "serial.log").read_text(errors="replace").splitlines()
               if line.startswith("FSTESTS_DONE ")]
    return passed and code == 0 and markers == ["FSTESTS_DONE 0"]


if __name__ == "__main__":
    try:
        success = report(sys.argv[1], pathlib.Path(sys.argv[2]))
    except (OSError, ValueError, ET.ParseError) as exc:
        sys.exit(f"{sys.argv[1]} harness error: {exc}")
    sys.exit(0 if success else 1)
