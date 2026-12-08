"""Capture where the Windows processes stand when Notepad's exit marker is late (KI-2120).

Every task of every process whose comm ends in `.exe` reports its state,
syscall, park site and kernel stack, sampled twice so a spinning task (CPU
time moving) is told from a parked one.
"""
import shlex

# Notepad's exit after Alt+F4 normally completes within seconds; the capture
# is evidence only and never changes the run's verdict or deadline.
CAPTURE_AFTER_SECONDS = 60
CAPTURE_TIMEOUT_SECONDS = 20
SAMPLE_GAP_SECONDS = 2
BEGIN = "[NOTEPAD-EXIT-DIAGNOSTICS] begin"
END = "[NOTEPAD-EXIT-DIAGNOSTICS] complete"
SCRIPT = r'''
root=$1 gap=$2
printf '\n%s\n' "$3"
for sample in 1 2; do
    [ "$sample" = 2 ] && sleep "$gap"
    for process in "$root"/[0-9]*; do
        [ -f "$process/comm" ] || continue
        IFS= read -r name < "$process/comm"
        case "$name" in *.exe) ;; *) continue ;; esac
        printf '\nSAMPLE=%s PROCESS=%s COMM=%s\n' "$sample" "${process##*/}" "$name"
        for task in "$process"/task/*; do
            for file in comm stat syscall wchan stack; do
                printf 'FILE=%s ' "$task/$file"
                cat "$task/$file" 2>&1
                printf ' READ-STATUS=%s\n' "$?"
            done
        done
    done
done
printf '\n%s\n' "$4"
'''


def command(proc_root="/proc", gap=SAMPLE_GAP_SECONDS):
    """Root-shell command running the capture with a bounded lifetime."""
    return (f"timeout {CAPTURE_TIMEOUT_SECONDS}s sh -c {shlex.quote(SCRIPT)} capture "
            f"{shlex.quote(str(proc_root))} {int(gap)} {shlex.quote(BEGIN)} {shlex.quote(END)}; "
            "printf '\\n[NOTEPAD-EXIT-DIAGNOSTICS] exit=%s\\n' \"$?\"\n").encode()
