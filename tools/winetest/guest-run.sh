#!/bin/sh
# Guest side of `make winetest-x86`, started from the serial debug shell after
# the host share is mounted at /mnt/wt. Copies the test executables onto the
# system drive, adopts the graphical session (user32/gdi32 units need its
# display) when one comes up and its Windows desktop is bound, then runs the
# modules $P at a time.
S=/mnt/wt
W=/windows/c/winetest
O=$S/out
mkdir -p "$W" "$O"
# Keep each exec argument list bounded even with hundreds of Wine modules.
printf '%s\0' "$S"/bin/*.exe | xargs -0 -n 12 cp -t "$W" -- ||
    { echo copy-failed > "$O/ERROR"; exit 1; }
# Side-by-side store as machine setup left it: the common-controls 6.0
# manifest and assembly directory decide whether v6 binds at run time.
ls -laR /windows/c/windows/winsxs > "$O/winsxs.txt" 2>&1
. "$S/guest-config.sh"
i=0
while [ "$i" -lt "$SESSION_WAIT" ]; do
    set -- $(pgrep -x gnome-shell)
    [ "$#" -eq 1 ] && break
    sleep 2; i=$((i + 2))
done
if [ "$#" -eq 1 ]; then
    uid=$(stat -c %u /proc/"$1"); gid=$(stat -c %g /proc/"$1")
    # The session's full credentials, supplementary groups included: the NT
    # token is derived from them (a wheel member holds Administrators), so
    # dropping them would run every unit as a standard user the session is
    # not. nsenter --setgid clears the supplementary groups; setpriv sets them.
    groups=$(awk '/^Groups:/ { $1 = ""; sub(/^ /, ""); gsub(/ /, ","); print }' /proc/"$1"/status)
    if [ -n "$groups" ]; then grp="--groups $groups"; else grp="--clear-groups"; fi
    RUNAS="nsenter --target $1 --env setpriv --reuid $uid --regid $gid $grp --"
    chown -R "$uid:$gid" "$W"
    # The session process exists long before the Windows desktop has a
    # display: a unit started before its owner binds finds none (no display
    # DC, no monitor). The owner's unit is Type=notify and active once bound.
    while [ "$i" -lt "$SESSION_WAIT" ]; do
        $RUNAS systemctl --user is-active --quiet oxide-windows-desktop.service && break
        sleep 2; i=$((i + 2))
    done
    display=$($RUNAS systemctl --user is-active oxide-windows-desktop.service 2>&1)
    echo "session gnome-shell pid=$1 uid=$uid gid=$gid groups=$groups display=$display after=${i}s" > "$O/session.txt"
else
    RUNAS=""
    echo "session none (root, no display)" > "$O/session.txt"
fi
chmod -R a+rwX "$W"
cat > "$S/guest-env.sh" <<EOF
S=$S
W=$W
O=$O
T=$T
R="${R:-}"
D="${D:--all}"
RUNAS="$RUNAS"
EOF
cut -f1 "$S/units.tsv" | uniq | xargs -P "$P" -n 1 sh "$S/guest-module.sh"
echo done > "$O/DONE"
sync
