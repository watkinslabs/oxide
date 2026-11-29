#!/usr/bin/bash
# PID 1 for the two disposable QEMU guests.
[[ $$ = 1 ]] || exit 2
export PATH=/usr/local/bin:/usr/bin:/usr/sbin HOME=/root LC_ALL=C
mount -t devtmpfs devtmpfs /dev 2>/dev/null || :
exec </dev/ttyS0 >/dev/ttyS0 2>&1
finish() {
    echo "FSTESTS_DONE $1"
    exec sleep infinity
}
set -e
trap 'finish 2' ERR
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /run
mkdir -p /run/fstests /run/test /run/scratch /run/results
[[ $(cat /proc/cmdline) == *' oxide.fstests=1'* ]]
for disk in vdb vdc vdd; do [[ -b /dev/$disk ]]; done
tar -xzf /usr/local/fstests.tar.gz -C /run/fstests
cd /run/fstests
export PATH="$PWD/bin:$PATH"
export LD_LIBRARY_PATH="$PWD/lib"
export FSTYP=ext4 TEST_DEV=/dev/vdb SCRATCH_DEV=/dev/vdc
export TEST_DIR=/run/test SCRATCH_MNT=/run/scratch RESULT_BASE=/run/results
export USER=root LOGNAME=root
uname -a
mapfile -t cases < selected-cases
(( ${#cases[@]} > 0 ))
sha256sum check "${cases[@]/#/tests/}"
cp selected-cases /run/results/selected-cases
# The upstream runner expects the test filesystem to be mounted.
mount -t ext4 "$TEST_DEV" "$TEST_DIR"
cat /proc/self/mountinfo > /run/results/mountinfo
findmnt -rn -o SOURCE,TARGET,FSTYPE > /run/results/findmnt || :
df -TP > /run/results/df || :
rc=0
# Capture shell setup failures even when the upstream runner exits before writing xUnit.
BASH_XTRACEFD=3 bash -x ./check -R xunit "${cases[@]}" \
    3>/run/results/check.trace >/run/results/console 2>&1 || rc=$?
cat /run/results/console
echo "$rc" > /run/results/check.exit
tar -czf /dev/vdd -C /run/results .
sync
finish "$rc"
