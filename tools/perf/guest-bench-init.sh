#!/usr/bin/bash
# PID 1 on the disposable benchmark guest. vdb is the runner's evidence disk.
[[ $$ = 1 ]] || { echo "run only as guest init" >&2; exit 2; }
export PATH=/usr/local/bin:/usr/bin:/usr/sbin
mount -t devtmpfs devtmpfs /dev 2>/dev/null || :
exec </dev/ttyS0 >/dev/ttyS0 2>&1
echo OXIDE_PERF_BOOT
mount -t proc proc /proc 2>/dev/null || :
mount -t sysfs sysfs /sys 2>/dev/null || :
mkdir -p /dev/pts /dev/shm
mount -t devpts devpts /dev/pts 2>/dev/null || :
mount -t tmpfs tmpfs /dev/shm 2>/dev/null || :
mount -t tmpfs tmpfs /run 2>/dev/null || :
mkdir -p /run/user/0 /tmp/.X11-unix
chmod 700 /run/user/0
chmod 1777 /tmp /tmp/.X11-unix /dev/shm
export HOME=/root USER=root LOGNAME=root LC_ALL=C XDG_RUNTIME_DIR=/run/user/0
uname -a
cat /proc/cmdline
echo "BENCH_CPUS_AVAILABLE $(nproc)"
echo "BENCH_CPUS_ONLINE $(cat /sys/devices/system/cpu/online)"
findmnt -T /var/tmp
findmnt -T /dev/shm
sha256sum /usr/local/bin/oxide-vfs-workers /usr/local/bin/oxide-terminal-trace
fsrc=0
for op in open stat; do
  for layout in same private; do
    for w in 1 2 4; do
      for trial in 1 2 3 4 5; do
        echo BEGIN_FS "$op" "$layout" "$w" "$trial"
        /usr/local/bin/oxide-vfs-workers /var/tmp "$w" 10000 "$layout" "$op" || fsrc=1
      done
    done
  done
done
echo OXIDE_FS_DONE "$fsrc"
export DISPLAY=:83 GDK_BACKEND=x11
unset WAYLAND_DISPLAY
/usr/local/bin/Xvfb "$DISPLAY" -ac -screen 0 1024x768x24 -nolisten tcp >/dev/shm/Xvfb.log 2>&1 &
xpid=$!
for i in {1..100}; do
  [[ -S /tmp/.X11-unix/X83 ]] && break
  kill -0 "$xpid" 2>/dev/null || break
  sleep .1
done
cat /dev/shm/Xvfb.log
rc=$fsrc
for r in 1 2 3; do
  for mode in gnome pty; do
    echo BEGIN_TERMINAL "$mode" "$r"
    timeout -k 3 135 /usr/local/bin/oxide-terminal-trace "$mode" "/dev/shm/trace-$mode-$r"
    t=$?
    echo TERMINAL_EXIT "$mode" "$r" "$t"
    [[ $t = 0 ]] || rc=1
  done
done
cd /dev/shm
if [[ $(cat /proc/cmdline) == *' oxide.perf_evidence=vdb'* && -b /dev/vdb ]]; then
  tar -czf /dev/vdb Xvfb.log trace-* || rc=1
else
  echo 'missing benchmark evidence device'
  rc=1
fi
kill "$xpid" 2>/dev/null || :
wait "$xpid" 2>/dev/null || :
sync
mount -o remount,ro / || rc=1
echo OXIDE_PERF_DONE "$rc"
exec sleep infinity
