#!/bin/sh
# Guest side of `make winetest-x86`: run every unit of one conformance module
# serially. Invoked by guest-run.sh as `guest-module.sh <module>`.
# Each unit: own deadline, own log, one results row (module unit rc seconds).
# A crash or hang costs only that unit; stragglers are killed before the next.
m="$1"
. /mnt/wt/guest-env.sh
mkdir -p "$W/logs/$m" "$O/logs/$m"
grep "^$m	" "$S/units.tsv" | while IFS='	' read -r mod exe unit; do
    t0=$(date +%s)
    log="$W/logs/$m/$unit.log"
    $RUNAS sh -c "cd '$W' && WINEDEBUG=-all WINETEST_INTERACTIVE=0 timeout -k 5 $T './$exe' '$unit'" > "$log" 2>&1 < /dev/null
    rc=$?
    pkill -KILL -f "$exe" 2>/dev/null
    cp "$log" "$O/logs/$m/$unit.log"
    printf '%s\t%s\t%s\t%s\n' "$m" "$unit" "$rc" "$(( $(date +%s) - t0 ))" >> "$W/results-$m.tsv"
    cp "$W/results-$m.tsv" "$O/results-$m.tsv"
done
echo done > "$O/done-$m"
