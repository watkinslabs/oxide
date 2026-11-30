#!/usr/bin/bash
# Controlled userspace entry points for service loading and filesystem sync.
[[ $$ = 1 ]] || exit 2
export PATH=/usr/bin:/usr/sbin HOME=/root LC_ALL=C SYSTEMD_COLORS=0
mount -t devtmpfs devtmpfs /dev 2>/dev/null || :
exec </dev/console >/dev/console 2>&1
set -eu
phase=setup
work=
finish() {
    result=$?
    trap - EXIT
    if [[ -n $work ]]; then rm -rf -- "$work" || result=1; fi
    sync || result=1
    echo "SERVICE_PROBE_RESULT $result $phase"
    while :; do sleep 60; done
}
trap finish EXIT
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp
phase=service_elf
/usr/lib/systemd/systemd-resolved --version
/usr/bin/dbus-broker-launch --version
sha256sum /usr/lib/systemd/systemd-resolved /usr/bin/dbus-broker-launch
phase=process_creation
for ((i=0; i<100; i++)); do /usr/bin/bash -c '/usr/bin/true'; done
phase=namespace_process
unshare --mount --net --fork /usr/lib/systemd/systemd-resolved --version
phase=filesystem_mutations
work=$(mktemp -d /var/tmp/oxide-service-probe.XXXXXX)
for ((i=0; i<100; i++)); do
    printf 'entry %s\n' "$i" >"$work/$i"
    ln "$work/$i" "$work/link-$i"
    mv "$work/$i" "$work/moved-$i"
    cmp "$work/link-$i" "$work/moved-$i"
done
sync -f "$work"
phase=complete
