"""KI-2055: the bridge's journal reaches the UART log once at the end of every
run, passed or failed, before the guest is powered down."""
import importlib.util
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import notepad_session_service as service  # noqa: E402


class _uart:
    def __init__(self, reader): self.sent, self.reader = [], reader
    def sendall(self, data):
        self.sent.append(data)
        # The guest echoes the command, then answers it.
        self.reader.data += data.decode() + "[BRIDGE-JOURNAL] present op=map\n" + service.JOURNAL_END + "7\r\n"


class _reader:
    def __init__(self): self.data = ""
    def text(self): return self.data


class BridgeJournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="notepad-journal-")
        self.addCleanup(self.tmp.cleanup)
        spec = importlib.util.spec_from_file_location("acceptance_journal", TOOLS / "windows-notepad-acceptance.py")
        self.runner = importlib.util.module_from_spec(spec)
        with patch("atexit.register"), patch.dict("os.environ", {"OXIDE_NOTEPAD_ACCEPTANCE_DIR": self.tmp.name}):
            spec.loader.exec_module(self.runner)

    def test_echoed_command_is_not_the_answer(self):
        self.assertIsNone(service.journal_lines(service.journal_dump().decode()))
        self.assertEqual(service.journal_lines(service.JOURNAL_END + "12\r\n"), 12)

    def run_checks(self, outcome):
        reader = _reader()
        uart = _uart(reader)
        order = []
        def drive(*_):
            order.append("checks")
            if outcome: self.runner.die(outcome)
        with patch.object(self.runner, "drive_desktop_checks", side_effect=drive), \
                patch.object(self.runner, "qmp", side_effect=lambda *_: order.append("powerdown")), \
                patch("sys.stderr", new=io.StringIO()), patch("sys.stdout", new=io.StringIO()):
            try:
                self.runner.run_desktop_checks(uart, reader, None, 0)
            except SystemExit:
                order.append("failed")
        dumps = [data for data in uart.sent if data == service.journal_dump()]
        return order, len(dumps)

    def test_passing_run_dumps_before_powerdown(self):
        self.assertEqual(self.run_checks(None), (["checks", "powerdown"], 1))

    def test_failed_run_still_dumps(self):
        self.assertEqual(self.run_checks("A3 failed"), (["checks", "failed"], 1))


if __name__ == "__main__":
    unittest.main()
