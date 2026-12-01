import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("gnome_verifier",
    Path(__file__).resolve().parents[2] / "scratch/verify-gnome-candidate.py")
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


class FrameWaitTests(unittest.TestCase):
    def test_delayed_render_is_not_an_early_failure(self):
        runner = Mock()
        runner.screenshot.side_effect = [("frame", "console")] * 4 + [("frame", "desktop")]
        runner.overview_on_screen.return_value = True
        with patch.object(verifier.time, "monotonic", return_value=0), patch.object(verifier.time, "sleep") as sleep:
            result = verifier.wait_changed_frame(runner, None, None,
                                                  "console", 100, "response", True)
        self.assertEqual(result, ("frame", "desktop"))
        self.assertEqual(sleep.call_count, 4)
        self.assertEqual(runner.guest_output.call_count, 5)
        runner.die.assert_not_called()

    def test_clock_change_alone_does_not_prove_input(self):
        runner = Mock()
        runner.screenshot.side_effect = [("clock", "new-clock"), ("overview", "overview-frame")]
        runner.overview_on_screen.side_effect = [False, True]
        with patch.object(verifier.time, "monotonic", return_value=0), patch.object(verifier.time, "sleep"):
            result = verifier.wait_changed_frame(runner, None, None, "desktop", 100, "toggle", True)
        self.assertEqual(result, ("overview", "overview-frame"))

    def test_deadline_without_change_fails(self):
        runner = Mock()
        runner.die.side_effect = SystemExit(1)
        with patch.object(verifier.time, "monotonic", return_value=100):
            with self.assertRaises(SystemExit):
                verifier.wait_changed_frame(runner, None, None,
                                              "console", 100, "response", True)
        runner.screenshot.assert_not_called()


if __name__ == "__main__":
    unittest.main()
