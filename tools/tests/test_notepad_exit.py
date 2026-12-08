"""Notepad exit marker parsing and the late-exit process capture (KI-2120)."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import notepad_exit_diagnostics as diagnostics

# The console echo of the launch command, as two recorded runs printed it.
ECHO = ('sh -c \'/windows/c/windows/system32/notepad.exe; echo "[WINDOWS-NOTEPAD] runtime-exit status=$?"\' & '
        'else echo "[WINDOWS-NOTEPAD] runtime-exit status=11 desktop-session-ambiguous"; fi\r\n')


def load_runner():
    spec = importlib.util.spec_from_file_location("notepad_exit_runner", TOOLS / "windows-notepad-acceptance.py")
    runner = importlib.util.module_from_spec(spec)
    with tempfile.TemporaryDirectory() as tmp, patch.dict("os.environ", {"OXIDE_NOTEPAD_ACCEPTANCE_DIR": tmp}), \
         patch("atexit.register"):
        spec.loader.exec_module(runner)
    return runner


class ExitStatusTests(unittest.TestCase):
    def test_echoed_launch_command_is_not_an_exit(self):
        runner = load_runner()
        self.assertIsNone(runner.exit_status(ECHO))

    def test_printed_status_after_echo(self):
        runner = load_runner()
        self.assertEqual(runner.exit_status(ECHO + "[WINDOWS-NOTEPAD] runtime-exit status=0\r\n"), 0)
        self.assertEqual(runner.exit_status(ECHO + "sh-5.2# [WINDOWS-NOTEPAD] runtime-exit status=11 desktop\r\n"), 11)

    def test_late_exit_captures_once_then_waits_to_deadline(self):
        runner = load_runner()
        now = [0.0]
        text = [ECHO]
        uart = Mock()
        def sleep(seconds):
            now[0] += 1.0
            if now[0] == diagnostics.CAPTURE_AFTER_SECONDS + 5:
                text.append("[WINDOWS-NOTEPAD] runtime-exit status=0\n")
        reader = Mock(text=lambda: "".join(text))
        with patch.object(runner.time, "monotonic", lambda: now[0]), patch.object(runner.time, "sleep", sleep):
            self.assertEqual(runner.wait_exit(uart, reader, 900), 0)
        uart.sendall.assert_called_once_with(diagnostics.command())

    def test_prompt_exit_sends_no_capture(self):
        runner = load_runner()
        uart = Mock()
        reader = Mock(text=lambda: ECHO + "[WINDOWS-NOTEPAD] runtime-exit status=0\n")
        self.assertEqual(runner.wait_exit(uart, reader, 10**9), 0)
        uart.sendall.assert_not_called()


class CaptureTests(unittest.TestCase):
    def test_capture_reports_every_exe_task_twice(self):
        with tempfile.TemporaryDirectory(prefix="exit capture ") as tmp:
            root = Path(tmp)
            for pid, comm in (("5211", "notepad.exe"), ("5227", "explorer.exe"), ("400", "gnome-shell")):
                task = root / pid / "task" / pid
                task.mkdir(parents=True)
                (root / pid / "comm").write_text(comm + "\n")
                (task / "comm").write_text(comm + "\n")
                (task / "stat").write_text(f"{pid} ({comm}) S 1\n")
                (task / "syscall").write_text("232 0x4 0x0\n")
                (task / "wchan").write_text("crates/kernel/x.rs:7")
            out = subprocess.run(["sh"], input=diagnostics.command(root, gap=0), capture_output=True, timeout=30)
            text = out.stdout.decode()
            self.assertIn(diagnostics.BEGIN, text)
            self.assertIn(diagnostics.END, text)
            for sample in ("1", "2"):
                self.assertIn(f"SAMPLE={sample} PROCESS=5211 COMM=notepad.exe", text)
                self.assertIn(f"SAMPLE={sample} PROCESS=5227 COMM=explorer.exe", text)
            self.assertNotIn("gnome-shell", text)
            self.assertIn("crates/kernel/x.rs:7", text)
            self.assertIn("task/5211/stack", text)
            self.assertIn("READ-STATUS=1", text)


if __name__ == "__main__":
    unittest.main()
