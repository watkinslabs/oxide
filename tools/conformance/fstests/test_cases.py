"""Local control for the named-case fixture and its guest result."""
import contextlib
import io
from pathlib import Path
import shutil
import tempfile
import unittest
import xml.etree.ElementTree as ET

from cases import stage
from result import report


class SelectedCases(unittest.TestCase):
    def test_helpers_invoked_by_common_scripts_are_staged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build = root / "build"
            group = build / "tests/generic"
            group.mkdir(parents=True)
            (group / "023").write_text(". ./common/renameat2\n")
            (group / "023.out").write_text("expected\n")
            (group / "group.list").write_text("023 auto quick\n")
            helper = build / "src/renameat2"
            helper.parent.mkdir()
            helper.write_text("runtime helper")
            helper.chmod(0o755)
            (build / "src/renameat2.c").write_text("source")
            payload = root / "payload"
            stage(build, payload, ["generic/023"])
            self.assertEqual((payload / "src/renameat2").read_bytes(), helper.read_bytes())
            self.assertFalse((payload / "src/renameat2.c").exists())

    def test_named_case_must_be_present_once_and_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory)
            build = run / "build"
            group = build / "tests/generic"
            group.mkdir(parents=True)
            for name in ("009", "009.out", "group.list"):
                (group / name).write_text(name)
            payload = run / "payload"
            stage(build, payload, ["generic/009"])
            self.assertEqual((payload / "tests/generic/009.out").read_text(), "009.out")
            with self.assertRaises(ValueError):
                stage(build, payload, ["ext4/999"])
            with self.assertRaises(ValueError):
                stage(build, payload, ["generic/009", "generic/009"])

            output = run / "oxide"
            results = output / "results"
            results.mkdir(parents=True)
            for manifest in (run, results):
                shutil.copy2(payload / "selected-cases", manifest)
            (results / "check.exit").write_text("0\n")
            (output / "serial.log").write_text("FSTESTS_DONE 0\n")

            def outcome(*cases):
                suite = ET.Element("testsuite")
                for name, status in cases:
                    case = ET.SubElement(suite, "testcase", name=name)
                    if status:
                        ET.SubElement(case, status)
                ET.ElementTree(suite).write(results / "result.xml")
                with contextlib.redirect_stdout(io.StringIO()):
                    return report("oxide", output)

            passed = ("generic/009", "")
            self.assertTrue(outcome(passed))
            for status in ("skipped", "failure", "error"):
                self.assertFalse(outcome(("generic/009", status)))
            for incorrect in ((), (passed, passed), (("generic/360", ""),)):
                with self.assertRaises(ValueError):
                    outcome(*incorrect)
            (results / "selected-cases").unlink()
            with self.assertRaises(FileNotFoundError):
                outcome(passed)


if __name__ == "__main__":
    unittest.main()
