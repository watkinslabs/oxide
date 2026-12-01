#!/usr/bin/env bash
# Boot-smoke gate. Boots the kernel under qemu headless and waits
# for `oxide login:` on serial within $SMOKE_TIMEOUT seconds. Image
# preparation is intentionally outside that runtime deadline. Exit 0 on
# success, 1 on guest failure, 2 on argument / image-build error.
#
# Usage:
#   tools/boot-smoke.sh x86            # default 600s timeout
#   tools/boot-smoke.sh arm 1200       # explicit timeout
#   SMOKE_TIMEOUT=1200 tools/boot-smoke.sh x86
#
# CI uses this as the PR-time gate; local devs can run it the same
# way. `make qemu-arm` exiting at login on a dev box (~30s) takes
# ~10-15min under TCG on a hosted runner — pick the timeout
# accordingly.
set -uo pipefail

# This harness drives the guest through systemd's root debug shell over the
# serial FIFO: it types a command and waits for the output. The boot line's
# default puts that shell on a VT and a LOGIN on the serial line, which would
# swallow every command as a username, so ask for the serial control plane —
# the boot-line builder moves the shell and masks the login together.
export OXIDE_SERIAL_SHELL="${OXIDE_SERIAL_SHELL:-1}"

usage() {
    cat >&2 <<EOF
usage: $0 <x86|arm> [timeout_seconds]
       SMOKE_TIMEOUT env var also accepted (defaults to 600).
EOF
    exit 2
}

ARCH="${1:-}"
case "$ARCH" in
    x86)  IMAGE_TARGET=qemu-x86-image; RUN_TARGET=qemu-x86-existing; QEMU_ARCH=x86_64 ;;
    arm)  IMAGE_TARGET=qemu-arm-image; RUN_TARGET=qemu-arm-existing; QEMU_ARCH=aarch64 ;;
    *)    usage ;;
esac
TIMEOUT="${2:-${SMOKE_TIMEOUT:-600}}"
MAKE_BIN="${SMOKE_MAKE:-make}"

# Vendor preflight, shared with every other harness that boots a guest so the
# fix cannot go missing from one entry point (`tools/vendor-preflight.sh`).
SMOKE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QEMU_PIDFILE="${SMOKE_QEMU_PIDFILE:-$SMOKE_ROOT/target/builds/default/qemu-${QEMU_ARCH}.pid}"
. "$SMOKE_ROOT/tools/vendor-preflight.sh"
vendor_preflight || exit 2

# Serial marker signalling success. The quick-boot root is now a glibc
# systemd image (images repo), which logs to serial (journald
# forward_to_console) and boots to gdm on the framebuffer — it does NOT
# print a serial `oxide login:`. `Reached target basic.target` proves the
# glibc userspace + systemd came up (sysinit/sockets/timers done, before
# any greeter), which is what this gate exists to catch (ABI/syscall-table/
# arch-routing breaks fault long before basic.target). Override e.g.
# SMOKE_MARKER='oxide login:' for a serial-getty profile, or 'MB2' for a
# GRUB bring-up milestone.
MARKER="${SMOKE_MARKER:-Reached target basic.target}"
# Optional ordered acceptance milestones. The value is a `|`-separated list
# of literal substrings; all must be present before the passive marker or
# userspace probe can admit the workload.
REQUIRED_MARKERS="${SMOKE_REQUIRED_MARKERS:-}"
required_markers_present() {
    [ -z "$REQUIRED_MARKERS" ] && return 0
    local marker
    while IFS= read -r marker; do
        [ -z "$marker" ] && continue
        grep -qF "$marker" "$LOG" 2>/dev/null || return 1
    done < <(printf '%s\n' "$REQUIRED_MARKERS" | tr '|' '\n')
    return 0
}

# ...but the passive marker CANNOT be the only proof, because whether it is
# printed at all is the IMAGE's decision, not the kernel's. Measured on a
# healthy boot: systemd's status messages reach the serial line until journald
# starts at t=6.4s, and after `Received client request to flush runtime
# journal.` the serial console is SILENT for the next 547 seconds while the
# guest boots all the way to a GNOME session. `basic.target` is activated in
# that silent window, so the marker never appears and the gate times out on a
# kernel that is completely healthy. Enabling `debug-boot` does not change it
# (measured): the missing line is userspace's, not klog's.
#
# So the gate ALSO asks the guest a question and waits for its answer. The
# serial line already has a writable FIFO ($SYSRQ_WFD, used for the sysrq RX
# probe below). The boot line puts `systemd.debug_shell=` on that same UART.
# Once the shell prints its prompt, one typed command asks PID 1's private
# systemd manager for its version before emitting the marker. This prevents a
# debug shell from falsely proving a boot whose init is wedged; it also proves
# fork/exec and that the tty carries bytes in BOTH directions.
#
# Either proof passes the attempt. Set SMOKE_ALIVE_PROBE='' to require the
# passive marker alone (a profile with no debug shell), or override the
# command with SMOKE_ALIVE_CMD.
ALIVE_PROBE="${SMOKE_ALIVE_PROBE-1}"
# The nonce is SPLIT BY QUOTES in the command and whole only in the OUTPUT, so
# the guest's echo of what we typed can never match it — only a shell that
# actually evaluated the line can produce it. That makes the probe proof of
# evaluation rather than of byte-mirroring, and it removes the need for a `^`
# anchor: the reply carries a bracketed-paste escape prefix, so an anchored
# match silently never fires (measured — the first version of this probe was
# answered correctly and still failed to match).
# The serial echo path is known to duplicate a character occasionally; a
# corrupted typing simply fails to match and the next cycle retypes it.
ALIVE_NONCE="OXIDE-ALIVE-OK"
ALIVE_CMD="${SMOKE_ALIVE_CMD:-systemctl --no-pager show --property=Version --value >/dev/null && echo OXIDE-AL\"IVE\"-OK}"
ALIVE_MARKER="${SMOKE_ALIVE_MARKER:-$ALIVE_NONCE}"
# The image's journal does not forward unit-completion messages after it takes
# over the serial log. The prompt is emitted only after the configured shell
# has opened the serial TTY and entered its input loop, making it a stronger
# admission condition than a unit status line.
ALIVE_READY_MARKER="${SMOKE_ALIVE_READY_MARKER:-sh-5.2#}"

# Failure marker: an unrecoverable kernel fault OR a dead init. The serial
# debug shell can answer briefly before PID 1's later crash reaches the log;
# that is not a usable boot. Fail immediately rather than accepting one shell
# reply while the process that owns every desktop service is gone. Override or
# disable only for a deliberately crash-testing profile.
# Markers that mean "this boot is dead, stop waiting". Extended-regex,
# matched with grep -aE so binary serial bytes cannot silence it:
#   [PANIC] halted   panic handler reached its terminal loop
#   [FAULT]    unrecoverable fault oops
#   [BADSTACK] exception entry with SP outside the current kernel stack; the
#              handler PARKS that CPU, so without this the run burns the whole
#              timeout with a wedged guest instead of failing in seconds
#   [BUG]      scheduling while atomic (sched refused to switch)
#   INFO: task ... blocked for more than
#              the hung-task detector found a task in an uninterruptible sleep
#              across its whole window with no context switch. During a boot
#              that is never acceptable, and the report names the sleep site
#              (`wchan=<file>:<line>`), so failing here hands over the
#              diagnosis rather than a timeout. Nothing else emits this line.
FAIL_MARKER="${SMOKE_FAIL_MARKER-\[PANIC\] halted|\[FAULT\]|\[BADSTACK\]|\[BUG\]|segfault at|bus error|systemd\[1\]: segfault|Attempted to kill init|INFO: task .* blocked for more than}"
# A milestone printed by the guest is not sufficient when the process that
# printed it can fault on the next return-to-user transition. Profiles that
# launch a workload may raise this, but every profile gets a short default
# post-marker survival check.
STABILITY_SECONDS="${SMOKE_STABILITY_SECONDS:-5}"

# Bounded retry. SMP=2 boot has a known intermittent late-boot timing
# race (~25%: reaches deep into rcS but the getty/login prompt doesn't
# land within the timeout) that always clears on a clean re-boot. Retry
# tolerates it WITHOUT hiding real regressions: a deterministic break
# (ABI/syscall-table/arch-routing — what this gate exists to catch)
# fails EVERY attempt, while the flake passes on a retry. Each attempt's
# outcome is logged so a worsening flake stays visible. Override count
# with OXIDE_SMOKE_ATTEMPTS (default 3).
ATTEMPTS="${OXIDE_SMOKE_ATTEMPTS:-3}"

# How long an orderly guest shutdown gets before the harness gives up and
# kills QEMU. A killed guest leaves the root image in whatever state the last
# in-flight write left it, which is how this harness used to hand the next run
# a damaged filesystem; the fallback exists only so a wedged guest cannot hang
# a run forever, and every fallback is reported as a KILL, never as a shutdown.
SHUTDOWN_TIMEOUT="${SMOKE_SHUTDOWN_TIMEOUT:-45}"
# A guest that already failed (fault, or a timeout with no marker) has proven
# it will not run its shutdown path, so it gets a token wait rather than the
# full budget three times over.
SHUTDOWN_TIMEOUT_WEDGED="${SMOKE_SHUTDOWN_TIMEOUT_WEDGED:-8}"
# A guest that is going to shut down starts saying so within seconds. One that
# never handled the power button at all says nothing, and waiting out the full
# budget for it costs every run of this gate that time for no information.
# After this grace we require EVIDENCE the shutdown began; without it the guest
# is killed immediately and reported as having ignored the request -- which is a
# different fact from "too slow", and both are different from a shutdown.
SHUTDOWN_GRACE="${SMOKE_SHUTDOWN_GRACE:-10}"
# Serial evidence that the guest acted on the power button. Any one of these
# means the shutdown path is running and deserves the full budget.
SHUTDOWN_MARKER="${SMOKE_SHUTDOWN_MARKER-Powering off|Power-Off|systemd-shutdown|Unmounting |Deactivated successfully.*shutdown|reboot: Power down|Stopping .*target}"
# Set by stop_boot: powered-off | killed | already-exited | no-guest.
SHUTDOWN_OUTCOME="no-guest"
QMP_SOCK=""

LOG=""
PIDFILE="$(mktemp /tmp/oxide-boot-smoke-${ARCH}-XXXXXX.pid)"
kill_boot() {
    if [ -s "$PIDFILE" ]; then
        local pid
        pid="$(cat "$PIDFILE" 2>/dev/null || true)"
        # `setsid` made the child a new process-group leader, so
        # `kill -- -PID` sends to the whole group (make → xtask →
        # qemu-system-*). Without the leading `-` we'd kill bash
        # but leave qemu running.
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill -TERM "-$pid" 2>/dev/null || true
            sleep 1
            kill -KILL "-$pid" 2>/dev/null || true
        fi
        : > "$PIDFILE"
    fi
    [ -n "${QMP_SOCK:-}" ] && rm -f "$QMP_SOCK" 2>/dev/null || true
    QMP_SOCK=""
}

# End the guest the way a power button does: ask QEMU to raise the machine's
# power-button event (QMP `system_powerdown`), which systemd turns into an
# orderly shutdown that unmounts the root filesystem, and wait for the QEMU
# process to exit on its own. Only when it does not exit within $1 seconds do
# we fall back to kill_boot -- that fallback means the image was left unclean,
# so it is recorded and printed as a kill, never as a shutdown.
stop_boot() {
    local budget="${1:-$SHUTDOWN_TIMEOUT}" qemu_pid deadline started
    qemu_pid="$(cat "$QEMU_PIDFILE" 2>/dev/null || true)"
    if [ -z "$qemu_pid" ] || ! kill -0 "$qemu_pid" 2>/dev/null; then
        SHUTDOWN_OUTCOME="already-exited"
        kill_boot
        return 0
    fi
    if [ -z "$QMP_SOCK" ] || [ ! -S "$QMP_SOCK" ]; then
        echo "boot-smoke: shutdown=killed (no QMP endpoint to request a power-off on)" >&2
        SHUTDOWN_OUTCOME="killed"
        kill_boot
        return 0
    fi
    if ! python3 "$SMOKE_ROOT/tools/guest_powerdown.py" "$QMP_SOCK" 5 >/dev/null 2>&1; then
        echo "boot-smoke: shutdown=killed (QEMU refused the power-off request)" >&2
        SHUTDOWN_OUTCOME="killed"
        kill_boot
        return 0
    fi
    started="$(date +%s)"
    deadline=$(( started + budget ))
    local acting=0
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if ! kill -0 "$qemu_pid" 2>/dev/null; then
            echo "boot-smoke: shutdown=powered-off — guest powered itself off in $(( $(date +%s) - started ))s"
            SHUTDOWN_OUTCOME="powered-off"
            kill_boot
            return 0
        fi
        if [ "$acting" -eq 0 ] && [ -n "$SHUTDOWN_MARKER" ] && [ -n "$LOG" ] \
           && grep -qaE "$SHUTDOWN_MARKER" "$LOG" 2>/dev/null; then
            acting=1
        fi
        if [ "$acting" -eq 0 ] && [ $(( $(date +%s) - started )) -ge "$SHUTDOWN_GRACE" ]; then
            echo "boot-smoke: shutdown=killed — guest IGNORED the power button (no shutdown activity on serial in ${SHUTDOWN_GRACE}s); KILLING it. The root image is left unclean." >&2
            SHUTDOWN_OUTCOME="killed"
            kill_boot
            return 0
        fi
        sleep 1
    done
    echo "boot-smoke: shutdown=killed — guest began shutting down but did not finish within ${budget}s; KILLING it. The root image is left unclean." >&2
    SHUTDOWN_OUTCOME="killed"
    kill_boot
    return 0
}
# SMOKE_KEEP_LOG=<path>: copy the last attempt's serial log there
# before cleanup so a failed boot can be inspected (the temp log is
# otherwise removed on exit).
# SMOKE_KEEP_LOG_DIR=<dir>: copy every attempt's serial log into this
# directory as <arch>-attempt-<n>-<status>.log.
keep_log_copy() {
    local attempt="$1"
    local status="$2"
    [ -f "$LOG" ] || return 0
    if [ -n "${SMOKE_KEEP_LOG:-}" ]; then
        cp "$LOG" "$SMOKE_KEEP_LOG" 2>/dev/null || true
    fi
    if [ -n "${SMOKE_KEEP_LOG_DIR:-}" ]; then
        mkdir -p "$SMOKE_KEEP_LOG_DIR" 2>/dev/null || true
        cp "$LOG" "$SMOKE_KEEP_LOG_DIR/${ARCH}-attempt-${attempt}-${status}.log" 2>/dev/null || true
    fi
}

cleanup() {
    stop_boot "$SHUTDOWN_TIMEOUT_WEDGED"
    [ -n "$LOG" ] && keep_log_copy "cleanup" "last"
    rm -f "$LOG" "$PIDFILE"
}
trap cleanup EXIT

# QEMU image the boot will open, per architecture. Globbed over the build
# namespaces because this run does not choose which one `make` will use.
case "$ARCH" in
    arm) IMG_GLOB="$SMOKE_ROOT/target/builds/"'*'"/root-aarch64.img" ;;
    *)   IMG_GLOB="$SMOKE_ROOT/target/builds/"'*'"/root-x86_64.img" ;;
esac

# Reap a QEMU left holding THIS TREE'"'"'S boot image.
#
# A killed smoke can leave QEMU holding the image. The next launch would then
# produce no kernel output and look like a boot failure. The namespace pidfile
# is the exact owner record; a missing or stale file deliberately does nothing
# rather than searching or touching unrelated host processes.
reap_stale_image_holders() {
    # `xtask` records the QEMU PID for this exact build namespace.  Scanning
    # every host FD to rediscover it can delay smoke startup indefinitely.
    [ -s "$QEMU_PIDFILE" ] || return 0
    local pid exe img fd holds=0
    pid="$(cat "$QEMU_PIDFILE" 2>/dev/null || true)"
    case "$pid" in ''|*[!0-9]*) return 0 ;; esac
    kill -0 "$pid" 2>/dev/null || return 0
    exe="$(basename "$(readlink -f "/proc/$pid/exe" 2>/dev/null)" 2>/dev/null || true)"
    case "$exe" in qemu-system-*) ;; *) return 0 ;; esac
    for img in $IMG_GLOB; do
        [ -e "$img" ] || continue
        for fd in /proc/"$pid"/fd/*; do
            [ -e "$fd" ] || continue
            if [ "$(readlink -f "$fd" 2>/dev/null)" = "$img" ]; then holds=1; break 2; fi
        done
    done
    [ "$holds" -eq 1 ] || return 0
    echo "boot-smoke: reaping stale $exe pid=$pid holding this namespace image" >&2
    kill -TERM "$pid" 2>/dev/null || true
    sleep 2
    kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
}

# Headless + no-stdin: feed /dev/null so qemu's stdio chardev
# doesn't try to read from CI's missing TTY.
#
# Both arches default to SMP=2. The old arm SMP=1 default was there for a
# data-abort ~11s into an SMP=2 boot; that is fixed and three consecutive arm
# SMP=2 boots now reach basic.target in 68-88s with real work on both CPUs.
# Gating arm at one CPU is worse than the boot cost: an SMP defect cannot
# reproduce in a uniprocessor gate, which is exactly how the secondary CPU
# came to run nothing but its idle task for an entire release. Override with
# OXIDE_SMP=N.
OXIDE_SMP="${OXIDE_SMP:-2}"


# On timeout, ask the wedged kernel to self-report before we kill it:
# feed the serial-sysrq sequence (`<NUL> t` = task dump, `<NUL> w` = the
# blocked tasks, `<NUL> p` = per-CPU heartbeat) into qemu's stdin FIFO.
#
# NOT `<NUL> c`. That was here when the serial path had a private key table in
# which `c` printed per-CPU state; the table is now the reference's, where `c`
# CRASHES THE MACHINE ON PURPOSE. It stayed harmless only because the composed
# image's own sysctl refused every key, so the whole sequence answered
# `disabled by kernel.sysrq` and did nothing. The moment the boot line carried
# `sysrq_always_enabled` (B2244) the timeout handler panicked the guest it was
# sent to diagnose, one line after the task dump it had just produced. The
# per-CPU key is `p`.
# UART RX is interrupt-driven and a parked late-boot wedge still takes
# interrupts, so the drv-serial
# prefilter fires and the (default-on) `debug-watchdog` dump lands in the
# log — turning an opaque "did not reach login" into a task-state dump
# (who's Runnable/Sleeping, last syscall) for the SMP late-boot race.
inject_sysrq() {
    [ -n "${SYSRQ_WFD:-}" ] || return 0
    echo "boot-smoke: timeout — injecting serial-sysrq task/CPU dump (<NUL>t,<NUL>w,<NUL>p,<NUL>l)" >&2
    printf '\000t' >&"$SYSRQ_WFD" 2>/dev/null || true
    sleep 3
    printf '\000w' >&"$SYSRQ_WFD" 2>/dev/null || true
    sleep 2
    printf '\000p' >&"$SYSRQ_WFD" 2>/dev/null || true
    sleep 2
    # `l` pokes every CPU with an NMI/FIQ and each prints its own instruction
    # pointer. The task dump names WHICH task a wedged CPU is running; only
    # this names WHERE in the kernel it is, which is the difference between
    # "systemd is stuck in writev" and a call site to read.
    printf '\000l' >&"$SYSRQ_WFD" 2>/dev/null || true
    sleep 2
    # A second round, so a spin shows as the same address twice and a slow
    # advance shows as two different ones. One sample cannot tell them apart.
    printf '\000l' >&"$SYSRQ_WFD" 2>/dev/null || true
    sleep 2
    printf '\000p' >&"$SYSRQ_WFD" 2>/dev/null || true
    sleep 2
}

# Serial RX gate. Booting proves the console TX path; it proves nothing about
# RX, and an unreachable RX path is invisible to every other marker in this
# script — an interrupt that never reaches the dispatcher looks exactly like a
# quiet console. It stayed broken on one arch for months precisely because
# nothing typed at it.
#
# The probe is the serial-sysrq unknown-key sequence (<NUL> then '?'), because
# it exercises the whole RX chain — UART FIFO, interrupt delivery, driver
# drain, the drv-serial prefilter — inside the kernel, with no getty, shell, or
# userspace of any kind involved. The kernel answers with its sysrq key list.
# Set SMOKE_RX_MARKER='' to skip (e.g. a profile built without the diag).
RX_MARKER="${SMOKE_RX_MARKER-\[sysrq\] keys:}"
# The probe's budget is what remains of THIS ATTEMPT's runtime deadline, not a
# second deadline of its own. It used to be a fixed 30s, and that was a
# duplicated statement of how long a guest is allowed to be slow — a run given
# 300s answered the probe at t=58s on an idle box and had 242s of its stated
# allowance left, while the probe judged it against 30 of its own. On a box
# with several build lanes live the same guest reaches its shell later and
# answers slower, so the fixed window expired on a guest the run had already
# decided to wait for, three attempts running. SMOKE_RX_TIMEOUT still pins an
# explicit budget; the floor keeps a probe entered near the deadline from
# getting no window at all.
RX_TIMEOUT="${SMOKE_RX_TIMEOUT:-}"
RX_TIMEOUT_FLOOR="${SMOKE_RX_TIMEOUT_FLOOR:-30}"

# $1: the attempt's absolute runtime deadline (epoch seconds).
check_serial_rx() {
    [ -n "$RX_MARKER" ] || return 0
    if [ -z "${SYSRQ_WFD:-}" ]; then
        echo "boot-smoke: no writable serial FIFO — cannot verify serial RX" >&2
        return 1
    fi
    local budget
    if [ -n "$RX_TIMEOUT" ]; then
        budget="$RX_TIMEOUT"
    else
        budget=$(( ${1:-0} - $(date +%s) ))
        [ "$budget" -lt "$RX_TIMEOUT_FLOOR" ] && budget="$RX_TIMEOUT_FLOOR"
    fi
    echo "boot-smoke: probing serial RX (<NUL>? -> '$RX_MARKER') budget=${budget}s"
    local rx_deadline
    rx_deadline=$(( $(date +%s) + budget ))
    while [ "$(date +%s)" -lt "$rx_deadline" ]; do
        printf '\000?' >&"$SYSRQ_WFD" 2>/dev/null || true
        sleep 2
        if grep -qaE "$RX_MARKER" "$LOG" 2>/dev/null; then
            echo "boot-smoke: serial RX OK — guest answered the typed sysrq probe"
            return 0
        fi
    done
    # What was measured is "no answer inside the window". Whether the bytes
    # reached the kernel is NOT measured, and the old wording asserted it —
    # which sent one investigation looking for a console regression that did
    # not exist. State the observation; name the other explanation.
    echo "boot-smoke: FAIL — $ARCH answered nothing to the typed sysrq probe in ${budget}s" >&2
    echo "boot-smoke: (nothing matched '$RX_MARKER'; this is 'no answer in the window', NOT" >&2
    echo "boot-smoke:  proof the bytes never reached the kernel — check host load and" >&2
    echo "boot-smoke:  concurrent boots before reading it as a serial-RX regression)" >&2
    return 1
}

# Type exactly one command after the serial debug-shell prompt, then report
# whether its evaluated output came back. Waiting for the prompt makes the
# write a transaction with a known reader, rather
# than repeatedly injecting bytes into a UART before an interactive endpoint
# exists. # Returns 0 once the guest has answered.
ALIVE_SENT=""
probe_userspace_alive() {
    [ -n "$ALIVE_PROBE" ] || return 1
    [ -n "${SYSRQ_WFD:-}" ] || return 1
    grep -qaF "$ALIVE_READY_MARKER" "$LOG" 2>/dev/null || return 1
    if [ -z "$ALIVE_SENT" ]; then
        printf '%s\n' "$ALIVE_CMD" >&"$SYSRQ_WFD" 2>/dev/null || return 1
        ALIVE_SENT=1
    fi
    grep -qaE "$ALIVE_MARKER" "$LOG" 2>/dev/null
}

# Build the image once before any runtime clock starts. This is deliberately
# separate from attempt_boot: feature-enabled kernel builds can take longer
# than a healthy guest's runtime budget, and must never be reported as a boot
# timeout. The same log-retention contract applies to this failure path.
prepare_image() {
    LOG="$(mktemp /tmp/oxide-boot-smoke-${ARCH}-XXXXXX.log)"
    echo "boot-smoke: arch=$ARCH preparing image target=$IMAGE_TARGET log=$LOG"
    if ! "$MAKE_BIN" "$IMAGE_TARGET" >"$LOG" 2>&1; then
        echo "boot-smoke: FAIL — image preparation failed before QEMU started" >&2
        echo "------ last 60 lines of image-build log ------" >&2
        tail -n 60 "$LOG" >&2
        keep_log_copy "prepare" "build-failed"
        return 1
    fi
    echo "boot-smoke: image preparation complete; runtime deadline begins when QEMU launches"
    rm -f "$LOG"
    LOG=""
}

# Run one prebuilt-image boot; return 0 if the guest proves itself alive
# within TIMEOUT. The deadline starts only after the QEMU launcher exists.
attempt_boot() {
    # Before anything opens the image: release it if a killed predecessor is
    # still holding it, or this attempt fails with no kernel output at all.
    reap_stale_image_holders
    LOG="$(mktemp /tmp/oxide-boot-smoke-${ARCH}-XXXXXX.log)"
    rm -f "$QEMU_PIDFILE"
    ALIVE_SENT=""
    echo "boot-smoke: arch=$ARCH attempt=$1/$ATTEMPTS runtime_timeout=${TIMEOUT}s log=$LOG"
    # Writable stdin: a FIFO held open by our own RDWR fd ($SYSRQ_WFD) so
    # it never EOFs and we can inject sysrq on timeout. Equivalent to the
    # old `< /dev/null` for a clean boot (no bytes sent until timeout).
    SYSRQ_FIFO="$(mktemp -u /tmp/oxide-smoke-sysrq-${ARCH}-XXXXXX.fifo)"
    mkfifo "$SYSRQ_FIFO" 2>/dev/null || SYSRQ_FIFO=""
    # QMP endpoint for the orderly stop (stop_boot). Short /tmp path: a unix
    # socket pathname is capped well below a worktree path plus build id.
    QMP_SOCK="$(mktemp -u /tmp/oxide-smoke-qmp-${ARCH}-XXXXXX.sock)"
    rm -f "$QMP_SOCK"
    SHUTDOWN_OUTCOME="no-guest"
    if [ -n "$SYSRQ_FIFO" ]; then
        exec {SYSRQ_WFD}<>"$SYSRQ_FIFO"
        # The launcher also keeps a serial log by default. Point it at this
        # attempt's log so the markers below inspect the guest stream, not
        # merely `make`/xtask narration. This also makes SMOKE_KEEP_LOG retain
        # the actual boot evidence on both success and failure.
        qemu_env=(OXIDE_QEMU_HEADLESS=1 OXIDE_SERIAL_LOG="$LOG" OXIDE_QEMU_QMP_SOCK="$QMP_SOCK")
        for qemu_var in OXIDE_QEMU_DINT OXIDE_QEMU_DFLAGS OXIDE_QEMU_GDB OXIDE_QEMU_GDB_PORT; do
            if [ -n "${!qemu_var:-}" ]; then qemu_env+=("$qemu_var=${!qemu_var}"); fi
        done
        setsid env "${qemu_env[@]}" "$MAKE_BIN" SMP="$OXIDE_SMP" "$RUN_TARGET" <"$SYSRQ_FIFO" >"$LOG" 2>&1 &
    else
        SYSRQ_WFD=""
        qemu_env=(OXIDE_QEMU_HEADLESS=1 OXIDE_SERIAL_LOG="$LOG" OXIDE_QEMU_QMP_SOCK="$QMP_SOCK")
        for qemu_var in OXIDE_QEMU_DINT OXIDE_QEMU_DFLAGS OXIDE_QEMU_GDB OXIDE_QEMU_GDB_PORT; do
            if [ -n "${!qemu_var:-}" ]; then qemu_env+=("$qemu_var=${!qemu_var}"); fi
        done
        setsid env "${qemu_env[@]}" "$MAKE_BIN" SMP="$OXIDE_SMP" "$RUN_TARGET" </dev/null >"$LOG" 2>&1 &
    fi
    echo $! > "$PIDFILE"
    local deadline qemu_pid
    # xtask gives QEMU its own PID file. Do not start the guest budget merely
    # because the launcher shell exists: setup failures must be early exits,
    # while a successfully spawned QEMU gets the full runtime allowance.
    while :; do
        qemu_pid="$(cat "$QEMU_PIDFILE" 2>/dev/null || true)"
        if [ -n "$qemu_pid" ] && kill -0 "$qemu_pid" 2>/dev/null; then break; fi
        local pid
        pid="$(cat "$PIDFILE" 2>/dev/null || true)"
        if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
            echo "boot-smoke: attempt $1 — qemu exited before it started" >&2
            echo "------ last 60 lines of log ------" >&2
            tail -n 60 "$LOG" >&2
            keep_log_copy "$1" "qemu-exited"
            close_sysrq
            return 1
        fi
        sleep 1
    done
    echo "boot-smoke: QEMU pid=$qemu_pid started; runtime deadline=${TIMEOUT}s"
    deadline=$(( $(date +%s) + TIMEOUT ))
    local started_at last_progress=0
    started_at="$(date +%s)"
    while [ "$(date +%s)" -lt "$deadline" ]; do
        local pid
        pid="$(cat "$PIDFILE" 2>/dev/null || true)"
        if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
            echo "boot-smoke: attempt $1 — qemu exited before login marker" >&2
            echo "------ last 60 lines of log ------" >&2
            tail -n 60 "$LOG" >&2
            keep_log_copy "$1" "qemu-exited"
            close_sysrq
            return 1
        fi
        if [ -n "$FAIL_MARKER" ] && grep -qaE "$FAIL_MARKER" "$LOG" 2>/dev/null; then
            local elapsed=$(( $(date +%s) - (deadline - TIMEOUT) ))
            echo "boot-smoke: attempt $1 — KERNEL FAULT after ${elapsed}s ('$FAIL_MARKER'); boot is dead, not waiting out the timeout" >&2
            echo "------ fault + 20 lines of context ------" >&2
            grep -aE -B12 -A8 "$FAIL_MARKER" "$LOG" 2>/dev/null | head -n 40 >&2
            keep_log_copy "$1" "fault"
            close_sysrq
            return 1
        fi
        # Ask the guest whether its userspace is alive, once the kernel has
        # printed enough that init could plausibly have run. Typing costs
        # nothing on a boot that is going to print the passive marker anyway.
        local proof=""
        if required_markers_present && grep -qF "$MARKER" "$LOG" 2>/dev/null; then
            proof="marker '$MARKER'"
        elif required_markers_present && probe_userspace_alive; then
            proof="userspace answered '$ALIVE_CMD' on serial"
        fi
        if [ -n "$proof" ]; then
            local stable_deadline=$(( $(date +%s) + STABILITY_SECONDS ))
            while [ "$(date +%s)" -lt "$stable_deadline" ]; do
                if [ -n "$FAIL_MARKER" ] && grep -qaE "$FAIL_MARKER" "$LOG" 2>/dev/null; then
                    echo "boot-smoke: attempt $1 — failure after milestone during ${STABILITY_SECONDS}s stability window" >&2
                    grep -aE -B12 -A8 "$FAIL_MARKER" "$LOG" 2>/dev/null | head -n 40 >&2
                    keep_log_copy "$1" "post-fail"
                    close_sysrq
                    return 1
                fi
                local stable_pid
                stable_pid="$(cat "$PIDFILE" 2>/dev/null || true)"
                if [ -n "$stable_pid" ] && ! kill -0 "$stable_pid" 2>/dev/null; then
                    echo "boot-smoke: attempt $1 — guest exited during ${STABILITY_SECONDS}s stability window" >&2
                    keep_log_copy "$1" "post-exit"
                    close_sysrq
                    return 1
                fi
                sleep 1
            done
            # The final sleep can carry us past the deadline without another
            # scan. Check once more so a late fault cannot become a false PASS.
            if [ -n "$FAIL_MARKER" ] && grep -qaE "$FAIL_MARKER" "$LOG" 2>/dev/null; then
                echo "boot-smoke: attempt $1 — failure at end of ${STABILITY_SECONDS}s stability window" >&2
                grep -aE -B12 -A8 "$FAIL_MARKER" "$LOG" 2>/dev/null | head -n 40 >&2
                keep_log_copy "$1" "post-fail"
                close_sysrq
                return 1
            fi
            local elapsed=$(( $(date +%s) - (deadline - TIMEOUT) ))
            echo "boot-smoke: $ARCH proved alive by $proof in ${elapsed}s (attempt $1)"
            if ! check_serial_rx "$deadline"; then
                keep_log_copy "$1" "no-serial-rx"
                close_sysrq
                return 1
            fi
            echo "boot-smoke: PASS — $ARCH proved alive by $proof in ${elapsed}s (attempt $1)"
            keep_log_copy "$1" "pass"
            # A passing run is the one that MUST end cleanly: it is the run
            # whose image the next boot inherits.
            stop_boot "$SHUTDOWN_TIMEOUT"
            close_sysrq
            return 0
        fi
        # ARM's early userspace handoff can leave the serial stream quiet for
        # tens of seconds on a healthy boot. Narrate that expected wait so a
        # live guest is not mistaken for a dead kernel while the next marker
        # is pending. Keep it periodic and stderr-only; the serial evidence
        # file must remain an exact guest log.
        if [ "$ARCH" = arm ]; then
            local elapsed=$(( $(date +%s) - started_at ))
            if [ "$elapsed" -ge 15 ] && [ $(( elapsed - last_progress )) -ge 15 ]; then
                echo "boot-smoke: arm still waiting for guest output after ${elapsed}s (quiet userspace handoff is expected)" >&2
                last_progress="$elapsed"
            fi
        fi
        sleep 2
    done
    echo "boot-smoke: attempt $1 — timeout after ${TIMEOUT}s without login marker" >&2
    inject_sysrq
    echo "------ last 80 lines of log (incl. sysrq dump if it landed) ------" >&2
    tail -n 80 "$LOG" >&2
    keep_log_copy "$1" "timeout"
    close_sysrq
    return 1
}

# Close + remove the sysrq FIFO between attempts.
close_sysrq() {
    if [ -n "${SYSRQ_WFD:-}" ]; then exec {SYSRQ_WFD}>&- 2>/dev/null || true; SYSRQ_WFD=""; fi
    [ -n "${SYSRQ_FIFO:-}" ] && rm -f "$SYSRQ_FIFO" 2>/dev/null || true
    SYSRQ_FIFO=""
}

# A failed attempt whose log holds NO kernel output never booted, so it says
# nothing about the kernel. Name that out loud: the two logs look identical
# otherwise, and reading one as a boot failure is how this cost a retraction.
diagnose_empty_log() {
    local lines
    lines="$(grep -c '"'"'^\[[0-9]'"'"' "$LOG" 2>/dev/null || echo 0)"
    [ "$lines" -gt 0 ] && return 0
    echo "boot-smoke: attempt $1 produced ZERO kernel output lines — the kernel never ran." >&2
    echo "boot-smoke:   This is a harness/build/image-lock failure, NOT a kernel failure." >&2
    echo "boot-smoke:   Check the log for an image lock, a build error, or a GRUB stall." >&2
}

if ! prepare_image; then
    exit 2
fi

a=1
while [ "$a" -le "$ATTEMPTS" ]; do
    if attempt_boot "$a"; then
        [ "$a" -gt 1 ] && echo "boot-smoke: NOTE — passed on retry $a (SMP late-boot flake; see tools/boot-smoke.sh)" >&2
        exit 0
    fi
    stop_boot "$SHUTDOWN_TIMEOUT_WEDGED"
    diagnose_empty_log "$a"
    keep_log_copy "$a" "post-fail"
    rm -f "$LOG"
    a=$(( a + 1 ))
done

echo "boot-smoke: FAIL — $ARCH did not reach login in $ATTEMPTS attempts" >&2
exit 1
