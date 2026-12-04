#!/bin/sh
set -eu

image=/var/tmp/oxide-ext4-bigalloc-smoke.img
mountpoint=/run/oxide-ext4-bigalloc-smoke
loop=
mounted=0

cleanup() {
    set +e
    if [ "$mounted" -eq 1 ]; then umount "$mountpoint"; fi
    if [ -n "$loop" ]; then losetup -d "$loop"; fi
    rm -f "$image"
    rmdir "$mountpoint" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

truncate -s 64M "$image"
mke2fs -q -F -t ext4 -b 4096 -C 16384 -g 4096 -N 256 -I 256 -m 0 \
    -O none,extent,64bit,filetype,bigalloc,metadata_csum,has_journal "$image"
loop=$(losetup --find --show "$image")
mkdir -p "$mountpoint"
mount -t ext4 "$loop" "$mountpoint"
mounted=1

dd if=/dev/zero of="$mountpoint/data" bs=4096 count=12 conv=fsync status=none
if fallocate --collapse-range --offset 4096 --length 4096 "$mountpoint/data" 2>/dev/null; then
    echo "EXT4_BIGALLOC_GUEST_FAIL accepted-cluster-misaligned-collapse"
    exit 1
fi
fallocate --collapse-range --offset 16384 --length 16384 "$mountpoint/data"
test "$(stat -c %s "$mountpoint/data")" -eq 32768
fallocate --insert-range --offset 16384 --length 16384 "$mountpoint/data"
test "$(stat -c %s "$mountpoint/data")" -eq 49152
sync
umount "$mountpoint"
mounted=0
e2fsck -f -n "$loop"
echo "EXT4_BIGALLOC_GUEST_PASS arch=$(uname -m)"
