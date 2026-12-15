#!/bin/sh
# Guest side of `make winetest-x86`: run every unit of one conformance module
# serially. Invoked by guest-run.sh as `guest-module.sh <module>`.
# Each unit: own deadline, own log, one results row (module unit rc seconds).
# A crash or hang costs only that unit; stragglers are killed before the next.
#
# A PE started directly from a Unix shell gets no standard handles bound to
# the shell's descriptors (KI-1419), so a Unix redirect captures nothing. The
# unit runs under wtrun.exe, which hands it a log file as standard output and
# error through the parent-supplied process parameters and enforces the
# deadline itself; coreutils timeout is only the backstop.
m="$1"
. /mnt/wt/guest-env.sh
mkdir -p "$W/logs/$m" "$O/logs/$m"
chmod 0777 "$W/logs" "$W/logs/$m"
rm -f "$W/results-$m.tsv"
snapshot() {
    for d in /proc/[0-9]*; do
        { tr '\0' ' ' < "$d/cmdline"; cat "$d/comm"; } 2>/dev/null | grep -qi '\.exe' || continue
        echo "== pid ${d#/proc/} $(tr '\0' ' ' < "$d/cmdline" 2>/dev/null)"
        grep -E '^(VmPeak|VmRSS|RssAnon|RssFile|RssShmem):' "$d/status" 2>/dev/null | sed 's/^/  /'
        for t in "$d"/task/*; do
            echo "  tid ${t##*/} $(cut -d' ' -f3 "$t/stat" 2>/dev/null) wchan=$(cat "$t/wchan" 2>/dev/null) syscall=$(cat "$t/syscall" 2>/dev/null)"
            echo "    stack $(head -12 "$t/stack" 2>/dev/null | sed 's/^\[<0>\] //' | tr '\n' ' ')"
            # Signal state: a kill that is pending, blocked or never arrived.
            echo "    $(grep -E '^(SigPnd|ShdPnd|SigBlk)' "$t/status" 2>/dev/null | tr '\n\t' '  ')"
        done
        # The address space, to place each thread's saved stack pointer.
        sed 's/^/  map /' "$d/maps" 2>/dev/null
    done
    # A process whose first thread has exited is not listed, though its
    # other threads live on: probe the thread ids past the first listed one.
    listed=" $(ls /proc | grep -E '^[0-9]+$' | tr '\n' ' ') "
    lo=$(echo $listed | tr ' ' '\n' | sort -n | awk '$1 > 1000 {print; exit}')
    hi=$(echo $listed | tr ' ' '\n' | sort -n | tail -1)
    [ -n "$lo" ] && for tid in $(seq "$lo" $((hi + 500))); do
        [ -d "/proc/$tid" ] || continue
        case "$listed" in *" $tid "*) continue ;; esac
        tg=$(awk '/^Tgid:/ {print $2}' /proc/$tid/status 2>/dev/null)
        case "$listed" in *" $tg "*) continue ;; esac
        echo "== hidden tid $tid tgid=$tg $(cut -d' ' -f2,3 /proc/$tid/stat 2>/dev/null) wchan=$(cat /proc/$tid/wchan 2>/dev/null) syscall=$(cat /proc/$tid/syscall 2>/dev/null)"
    done
    # Hung-task and lock reports the kernel printed meanwhile.
    dmesg 2>/dev/null | tail -150 | sed 's/^/  dmesg /'
}
rss_sample() {
    for d in /proc/[0-9]*; do
        { tr '\0' ' ' < "$d/cmdline"; cat "$d/comm"; } 2>/dev/null | grep -qi '\.exe' || continue
        printf 'pid=%s cmd=%s ' "${d#/proc/}" "$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null)"
        grep -E '^(VmPeak|VmRSS|RssAnon|RssFile|RssShmem):' "$d/status" 2>/dev/null | tr '\n' ' '
        echo
    done
}
rm -f "$O/logs/$m"/*.snap "$O/logs/$m"/*.snap2 "$O/logs/$m"/*.progress "$O/logs/$m"/*.survivor
grep "^$m	" "$S/units.tsv" | while IFS='	' read -r mod exe unit; do
    t0=$(date +%s)
    # Per-unit deadline from stock-Wine timing (run.py writes deadlines.tsv); $T otherwise.
    tu=$(awk -F'\t' -v m="$m" -v u="$unit" '$1==m && $2==u {print $3}' "$S/deadlines.tsv" 2>/dev/null)
    [ -n "$tu" ] || tu=$T
    case ",$R," in *",$m:$unit,"*) rs=1 ;; *) rs=0 ;; esac
    log="$W/logs/$m/$unit.log"
    rm -f "$log"
    # Hang snapshot: just before the deadline, record every Windows-image
    # task's state, park site and saved syscall, so a timeout names where
    # each process is blocked instead of only that it was.
    # A second record after both kills shows whether the unit is wedged where
    # the first one found it. Both go straight to the share: a unit that never
    # ends never reaches the copy below.
    ( sleep $((tu > 3 ? tu - 2 : 1)); snapshot > "$O/logs/$m/$unit.snap" 2>&1
      sleep 40; snapshot > "$O/logs/$m/$unit.snap2" 2>&1 ) &
    snap=$!
    # Progress: seconds, log lines and last line every 5 s, so a timeout
    # separates a unit still advancing (slow) from one that stopped (hang).
    ( while sleep 5; do
        echo "$(( $(date +%s) - t0 )) $(wc -l < "$log" 2>/dev/null) $(tail -n 1 "$log" 2>/dev/null | cut -c1-160)"
        rss_sample >> "$O/logs/$m/$unit.rss"
      done ) > "$O/logs/$m/$unit.progress" 2>&1 &
    progress=$!
    $RUNAS sh -c "cd '$W' && WINEDEBUG=$D WINETEST_INTERACTIVE=0 WINETEST_REPORT_SUCCESS=$rs timeout --verbose -k 5 $((tu + 20)) ./wtrun.exe 'C:\\winetest\\logs\\$m\\$unit.log' $((tu * 1000)) 'C:\\winetest\\$exe' '$unit'" > "$W/logs/$m/$unit.host" 2>&1 < /dev/null
    rc=$?
    kill "$snap" "$progress" 2>/dev/null; wait "$snap" "$progress" 2>/dev/null
    pkill -KILL -f "$exe" 2>/dev/null
    # A unit process that outlives SIGKILL is a kernel defect (KI-2095), and
    # it shares the machine with every later unit: record it.
    sleep 2
    pgrep -f "$exe" > /dev/null 2>&1 && snapshot > "$O/logs/$m/$unit.survivor" 2>&1
    [ -f "$log" ] || : > "$log"
    cat "$W/logs/$m/$unit.host" >> "$log"
    cp "$log" "$O/logs/$m/$unit.log"
    printf '%s\t%s\t%s\t%s\n' "$m" "$unit" "$rc" "$(( $(date +%s) - t0 ))" >> "$W/results-$m.tsv"
    cp "$W/results-$m.tsv" "$O/results-$m.tsv"
done
echo done > "$O/done-$m"
