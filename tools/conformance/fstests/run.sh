#!/usr/bin/env bash
# Run either side of a prepared pair. Each run gets fresh filesystem copies.
set -euo pipefail
if [[ $# != 2 || ( $2 != linux && $2 != oxide ) ]]; then
    echo "usage: $0 PREPARED_RUN_DIRECTORY linux|oxide" >&2
    exit 2
fi
run=$(realpath "$1")
guest=$2
here=$(cd "$(dirname "$0")" && pwd)
args=$(cat "$run/cmdline")
linux_img=$run/linux.bzImage
out="$run/$guest"
mkdir "$out" "$out/results"
cp "$run/inputs.sha256" "$run/upstream-revision" "$run/selected-cases" "$out/"
cp --sparse=always --reflink=auto "$run/base.img" "$out/root.img"
cp --sparse=always --reflink=auto "$run/test-template.img" "$out/test.img"
truncate -s 512M "$out/scratch.img"
truncate -s 64M "$out/evidence.img"
if [[ $guest = linux ]]; then boot=(-kernel "$linux_img" -append "$args"); else boot=(-cdrom "$run/oxide.iso" -boot d); fi
disks=()
for disk in root test scratch evidence; do
    disks+=(-drive "if=none,id=$disk,file=$out/$disk.img,format=raw"
            -device "virtio-blk-pci,drive=$disk,serial=fstests-$disk,bus=pcie.0,disable-legacy=on")
done
# The `-cpu` model is xtask's single policy (honours OXIDE_QEMU_CPU).
cpu=$(cd "$here/../../.." && cargo run -q -p xtask -- qemu-cpu --accel kvm)
qemu-system-x86_64 -machine q35 -accel kvm -cpu "$cpu" -smp 2 -m 4G -no-reboot -display none \
    -qmp "unix:$out/qmp.sock,server=on,wait=off" \
    -device virtio-rng-pci,bus=pcie.0,disable-legacy=on -nic none -monitor none -serial "file:$out/serial.log" "${disks[@]}" "${boot[@]}" >"$out/qemu.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || :; wait "$pid" || :' EXIT
deadline=$((SECONDS + ${FSTESTS_TIMEOUT:-900}))
until grep -Eq '^FSTESTS_DONE [0-9]+[[:space:]]*$' "$out/serial.log" 2>/dev/null; do
    if grep -Eq '^\[PANIC\] halted|Kernel panic - not syncing' "$out/serial.log" 2>/dev/null; then break; fi
    if ! kill -0 "$pid" 2>/dev/null || (( SECONDS >= deadline )); then break; fi
    sleep 1
done
kill "$pid" 2>/dev/null || :
wait "$pid" || :
trap - EXIT
if ! tar -xzf "$out/evidence.img" -C "$out/results"; then
    echo "$guest: missing guest evidence; see $out/serial.log" >&2
    exit 1
fi
python3 -B "$here/result.py" "$guest" "$out"
