"""The acceptance QEMU never takes host input unless a visible run is asked for (KI-2042)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from notepad_display import qemu_env, HEADLESS, VISIBLE


def test_headless_by_default():
    env = qemu_env({"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":99"})
    assert env[HEADLESS] == "1"


def test_visible_only_on_request():
    assert HEADLESS not in qemu_env({VISIBLE: "1", HEADLESS: "1"})


def test_caller_env_untouched():
    caller = {"PATH": "/bin"}
    qemu_env(caller)
    assert caller == {"PATH": "/bin"}
