#!/bin/sh
# Guest side of `make winetest-x86`, started from the serial debug shell after
# the host share is mounted at /mnt/wt. Copies the test executables onto the
# system drive, adopts the graphical session (user32/gdi32 units need its
# display) when one comes up, then runs the modules $P at a time.
S=/mnt/wt
W=/windows/c/winetest
O=$S/out
mkdir -p "$W" "$O"
cp "$S"/bin/*.exe "$W"/ || { echo copy-failed > "$O/ERROR"; exit 1; }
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
    echo "session gnome-shell pid=$1 uid=$uid gid=$gid groups=$groups" > "$O/session.txt"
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
RUNAS="$RUNAS"
EOF
cut -f1 "$S/units.tsv" | uniq | xargs -P "$P" -n 1 sh "$S/guest-module.sh"
echo done > "$O/DONE"
sync
