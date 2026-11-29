#!/usr/bin/env bash
# Compare unchanged upstream filesystem tests on identical disposable ext4 devices.
set -euo pipefail
if [[ $# != 5 ]]; then
    echo "usage: $0 FSTESTS_GIT ROOT_EXT4_IMAGE LINUX_BZIMAGE OXIDE_MULTIBOOT_ELF NEW_RUN_DIRECTORY" >&2
    exit 2
fi
source_dir=$(realpath "$1")
root_img=$(realpath "$2")
linux_img=$(realpath "$3")
oxide_elf=$(realpath "$4")
run=$(realpath -m "$5")
here=$(cd "$(dirname "$0")" && pwd)
revision=d07dca72d2455f4ba8c660ad4c008541ccccb707
mkdir "$run"
mkdir -p "$run"/{build,payload,iso/boot/grub}
git -C "$source_dir" archive "$revision" | tar -xC "$run/build"
make -C "$run/build" -j"${JOBS:-4}" >"$run/build.log" 2>&1
# Common setup needs the genuine upstream fsx and fsstress helpers.
(
    cd "$run/build"
    cp -a common check tools randomize.awk "$run/payload/"
    for group in generic ext4; do mkdir -p "$run/payload/tests/$group"; done
    cp tests/ext4/{001,001.*,group.list} "$run/payload/tests/ext4/"
    cp tests/generic/{360,360.out,423,423.out,group.list} "$run/payload/tests/generic/"
    mkdir -p "$run/payload"/{ltp,src,bin,lib}
    cp ltp/{fsx,fsstress} "$run/payload/ltp/"
    cp src/{af_unix,feature,getpagesize,lstat64,stat_test,soak_duration.awk} "$run/payload/src/"
)
for program in bc xfs_io; do
    binary=$(command -v "$program")
    cp -L "$binary" "$run/payload/bin/"
done
# Upstream helpers may link against libhandle even for an ext4-only run.
for binary in "$run"/payload/bin/* "$run"/payload/ltp/* "$run"/payload/src/*; do
    [[ "$binary" != *.awk ]] || continue
    while read -r lib; do
        case "${lib##*/}" in libc.so.*|libm.so.*|libpthread.so.*) continue;; esac
        cp -L "$lib" "$run/payload/lib/"
    done < <(ldd "$binary" | awk '$2 == "=>" && $3 ~ /^\// { print $3 }')
done
tar -czf "$run/fstests.tar.gz" -C "$run/payload" .
cp --sparse=always --reflink=auto "$root_img" "$run/base.img"
debugfs -w -R "write \"$run/fstests.tar.gz\" /usr/local/fstests.tar.gz" "$run/base.img"
debugfs -w -R "write \"$here/guest-init.sh\" /usr/local/bin/oxide-fstests" "$run/base.img"
debugfs -R 'stat /usr/local/bin/oxide-fstests' "$run/base.img" 2>/dev/null | grep -q 'Mode:  0755'
e2fsck -fn "$run/base.img" > "$run/base.fsck" 2>&1
cp "$oxide_elf" "$run/iso/boot/oxide"
grub2-file --is-x86-multiboot2 "$run/iso/boot/oxide"
cp "$linux_img" "$run/linux.bzImage"
args='root=/dev/vda rw rootwait console=ttyS0,115200 enforcing=0 init=/usr/local/bin/oxide-fstests oxide.fstests=1'
printf '%s\n' "$args" > "$run/cmdline"
printf 'set timeout=0\nmenuentry oxide {\nmultiboot2 /boot/oxide %s\nboot\n}\n' "$args" > "$run/iso/boot/grub/grub.cfg"
grub2-mkrescue -o "$run/oxide.iso" "$run/iso" > "$run/iso.log" 2>&1
truncate -s 512M "$run/test-template.img"
mkfs.ext4 -q -F "$run/test-template.img"
printf '%s\n' "$revision" > "$run/upstream-revision"
sha256sum "$run/linux.bzImage" "$run/iso/boot/oxide" "$run/"{fstests.tar.gz,base.img,test-template.img} > "$run/inputs.sha256"
