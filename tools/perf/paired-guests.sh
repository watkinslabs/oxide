#!/usr/bin/env bash
# Run from the kernel checkout with a Fedora ext4 template and x86 GRUB stage.
set -euo pipefail
if [[ $# != 3 ]]; then
    echo "usage: $0 NEW_RUN_DIRECTORY VMLINUZ XVFB" >&2
    echo "       OXIDE_KERNEL=ELF $0 --oxide-only PREVIOUS_PAIRED_RUN NEW_RUN_DIRECTORY" >&2
    exit 2
fi
affinity=()
if [[ -n ${HOST_CPUS:-} ]]; then affinity=(taskset -c "$HOST_CPUS"); fi
guests=(oxide linux)
previous=
if [[ $1 = --oxide-only ]]; then
    previous=$(realpath "$2")
    run=$(realpath -m "$3")
    : "${OXIDE_KERNEL:?choose the Oxide ELF to verify}"
    guests=(oxide)
else
    run=$(realpath -m "$1")
    kernel=$(realpath "$2")
    xvfb=$(realpath "$3")
fi
[[ ! -e "$run" ]] || { echo 'choose a new run directory' >&2; exit 2; }
mkdir -p "$run"
if [[ -n $previous ]]; then
    cp --sparse=always --reflink=auto "$previous/base.img" "$run/base.img"
    hash=$(awk '$0 ~ /\/base\.img$/ {print $1}' "$previous/inputs.sha256")
    printf '%s  %s\n' "$hash" "$run/base.img" | sha256sum --check
    cp "$previous/linux.serial" "$run/linux.serial"
    cp -a "$previous/grub-stage" "$run/grub-stage"
    sha256sum "$run/linux.serial" > "$run/inputs.sha256"
else
    build=${BUILD_OUTPUT:-target/builds/default}
    init=$(realpath tools/perf/guest-bench-init.sh)
    gcc -O2 -Wall -Wextra -Werror -s -o "$run/oxide-vfs-workers" tools/perf/vfs-workers.c
    cp --sparse=always --reflink=auto "$build/root-x86_64.img" "$run/base.img"
    cp -a "$build/grub-stage-x86_64" "$run/grub-stage"
    sed -i 's@root=/dev/vda rw@root=/dev/vda rw init=/usr/local/bin/oxide-perf-init oxide.perf_evidence=vdb@' "$run/grub-stage/boot/grub/grub.cfg"
    {
        echo "write \"$init\" /usr/local/bin/oxide-perf-init"
        echo "write \"$run/oxide-vfs-workers\" /usr/local/bin/oxide-vfs-workers"
        echo "write \"$(realpath tools/perf/terminal-trace.sh)\" /usr/local/bin/oxide-terminal-trace"
        echo "write \"$xvfb\" /usr/local/bin/Xvfb"
    } | debugfs -w -f - "$run/base.img"
    for name in oxide-perf-init oxide-vfs-workers oxide-terminal-trace Xvfb; do
        debugfs -R "stat /usr/local/bin/$name" "$run/base.img" 2>/dev/null | grep 'Mode:  0755'
    done
    sha256sum "$kernel" "$run/oxide-vfs-workers" > "$run/inputs.sha256"
fi
if [[ -n ${OXIDE_KERNEL:-} ]]; then cp "$OXIDE_KERNEL" "$run/grub-stage/boot/oxide-x86_64"; fi
grub2-file --is-x86-multiboot2 "$run/grub-stage/boot/oxide-x86_64"
grep -q 'init=/usr/local/bin/oxide-perf-init' "$run/grub-stage/boot/grub/grub.cfg"
grub2-mkrescue -o "$run/oxide.iso" "$run/grub-stage"
e2fsck -fn "$run/base.img"
sha256sum "$run/grub-stage/boot/oxide-x86_64" "$run/base.img" >> "$run/inputs.sha256"
# Both guests run the one `-cpu` policy (xtask; honours OXIDE_QEMU_CPU).
cpu=$(cargo run -q -p xtask -- qemu-cpu --accel kvm)
rc=0
for guest in "${guests[@]}"; do
  cp --sparse=always --reflink=auto "$run/base.img" "$run/$guest.img"
  truncate -s 256M "$run/$guest-evidence.img"
  common=(-machine q35 -accel kvm -cpu "$cpu" -smp 4 -m 4G -display none -no-reboot -monitor none
          -chardev "socket,id=uart,path=$run/$guest.uart,server=on,wait=off,logfile=$run/$guest.serial" -serial chardev:uart
          -qmp "unix:$run/$guest.qmp,server=on,wait=off" -nic none
          -drive "format=raw,if=none,id=root,file=$run/$guest.img" -device virtio-blk-pci,drive=root,bus=pcie.0,serial=oxide-root,disable-legacy=on,num-queues=2
          -device virtio-rng-pci,bus=pcie.0,disable-legacy=on -drive "if=none,id=results,format=raw,file=$run/$guest-evidence.img"
          -device virtio-blk-pci,drive=results,bus=pcie.0,serial=oxide-evidence,disable-legacy=on,num-queues=2)
  if [[ $guest = linux ]]; then
    boot=(-kernel "$kernel" -append 'root=/dev/vda rw rootwait console=ttyS0,115200 enforcing=0 init=/usr/local/bin/oxide-perf-init oxide.perf_evidence=vdb')
  else
    boot=(-cdrom "$run/oxide.iso" -boot d)
  fi
  "${affinity[@]}" qemu-system-x86_64 "${common[@]}" "${boot[@]}" >"$run/$guest.qemu-log" 2>&1 &
  child=$!
  trap 'kill -TERM "$child" 2>/dev/null || true; wait "$child" || true' EXIT
  deadline=$((SECONDS + 1200))
  until grep -q '^OXIDE_PERF_DONE ' "$run/$guest.serial" 2>/dev/null; do
    if grep -qF '[PANIC] halted' "$run/$guest.serial" 2>/dev/null; then rc=1; break; fi
    ((SECONDS < deadline)) || { echo "$guest timed out before end marker" >&2; rc=1; break; }
    kill -0 "$child" 2>/dev/null || { echo "$guest exited before end marker" >&2; rc=1; break; }
    sleep 1
  done
  kill -TERM "$child" 2>/dev/null || true
  wait "$child" || true
  trap - EXIT
  # Replay a disposable copy so fsck can check the final metadata and the raw image survives.
  cp --sparse=always --reflink=auto "$run/$guest.img" "$run/$guest-fsck.img"
  e2fsck -p -E journal_only "$run/$guest-fsck.img" > "$run/$guest-replay.log" 2>&1 || [[ $? = 1 ]] || rc=1
  e2fsck -fn "$run/$guest-fsck.img" > "$run/$guest-fsck.log" 2>&1 || rc=1
  mkdir "$run/$guest-evidence"
  tar -xzf "$run/$guest-evidence.img" -C "$run/$guest-evidence" || rc=1
  grep '^OXIDE_.*_DONE' "$run/$guest.serial" || rc=1
  grep -Eq '^OXIDE_PERF_DONE 0[[:space:]]*$' "$run/$guest.serial" || rc=1
done
python3 tools/perf/compare-vfs.py "$run/linux.serial" "$run/oxide.serial" || rc=1
exit "$rc"
