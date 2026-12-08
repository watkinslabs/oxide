"""Where the acceptance guest's display goes.

Evidence must hold only the harness's own input. A QEMU GTK window takes the
host's pointer and keyboard, and GTK opens it on the host's Wayland session
even under an Xvfb `DISPLAY` (it finds the session socket by its default
name), so a window started "headless" under Xvfb still lands on the desktop
in use (KI-2042: clicks nobody scripted, in three B4049 run3 presses of
human length with no motion). The run is headless unless a visible window is
asked for, for a recording made with nobody touching the machine.
"""

VISIBLE = "OXIDE_NOTEPAD_VISIBLE"
HEADLESS = "OXIDE_QEMU_HEADLESS"


def qemu_env(env):
    """`env` with the QEMU display decided: `-display none` (screendumps and
    QMP input still work) unless `OXIDE_NOTEPAD_VISIBLE=1`."""
    out = dict(env)
    if out.get(VISIBLE) == "1":
        out.pop(HEADLESS, None)
    else:
        out[HEADLESS] = "1"
    return out


def describe(env):
    return "visible" if env.get(VISIBLE) == "1" else "headless"
