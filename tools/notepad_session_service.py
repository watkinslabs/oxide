"""Compositor settings for the session desktop's user service (KI-2043).

The Windows desktop bridge is spawned by the `oxide-windows-desktop` user
service when the graphical session starts, not by the application, so a
variable on the application's command line never reaches it and its stderr
goes to the journal. The harness instead sets the variables in the session
user's service-manager environment and restarts the unit; `systemctl restart`
on a `Type=notify` unit returns only once the new bridge has bound the
display, so the marker printed after it is the readiness signal. A root
journal follower copies the unit's lines to the acceptance UART.
"""
import re

UNIT = "oxide-windows-desktop.service"
MARKER = "[WINDOWS-NOTEPAD] desktop-service status="
READY = MARKER + "0\n"
STATUS = re.compile(re.escape(MARKER) + r"(\d+)\r?\n")


def settings(readback=False, trace=False):
    """`NAME=VALUE` entries the bridge reads at spawn."""
    out = []
    if readback:
        out.append(b"OXIDE_COMPOSITOR_READBACK=1")
    if trace:
        out.append(b"OXIDE_COMPOSITOR_TRACE=1")
    return out


def command(entries):
    """Root-shell command: follow the unit's journal onto the console, then
    restart the unit as the session user with `entries` in its environment.
    `None` when there is nothing to apply."""
    if not entries:
        return None
    return (b'set -- $(pgrep -x gnome-shell); if [ "$#" -eq 1 ]; then '
            b'journalctl -b -f -o cat _SYSTEMD_USER_UNIT=' + UNIT.encode() + b' & '
            b'uid=$(stat -c %u /proc/"$1"); gid=$(stat -c %g /proc/"$1"); '
            b'nsenter --target "$1" --env --setuid "$uid" --setgid "$gid" '
            b'sh -c \'systemctl --user set-environment ' + b' '.join(entries) + b' && '
            b'systemctl --user restart ' + UNIT.encode() + b'; echo "' + MARKER.encode() + b'$?"\'; '
            b'else echo "' + MARKER.encode() + b'11"; fi\n')


def status(text):
    """Exit status the guest reported for the apply, or `None` before it has.
    The console echoes the typed command, whose `$?` never matches."""
    found = STATUS.search(text)
    return None if found is None else int(found.group(1))
