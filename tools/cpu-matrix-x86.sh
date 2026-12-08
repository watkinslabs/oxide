#!/usr/bin/env bash
# x86 CPU-model boot matrix (`20§2.4`): `tools/boot-smoke.sh x86` once per
# case, each case a QEMU `-cpu` model × vCPU count × accelerator, then one
# summary table. One attempt per case (no retry), so an intermittent failure
# shows as a FAIL row instead of being absorbed.
#
# Usage:
#   tools/cpu-matrix-x86.sh                       # default case list
#   tools/cpu-matrix-x86.sh 'qemu64:1:kvm' 'host:8:kvm' 'qemu64:2:tcg'
#   CPU_MATRIX_TIMEOUT=240 CPU_MATRIX_OUT=<dir> tools/cpu-matrix-x86.sh ...
# Case = <model>:<smp>:<kvm|tcg>; a model may carry QEMU properties
# (`Icelake-Server,vendor=GenuineIntel`); <smp> is a vCPU count, optionally
# with a QEMU topology (`16,sockets=2,cores=4,threads=2`). Exit 0 only if
# every case passed.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TIMEOUT="${CPU_MATRIX_TIMEOUT:-240}"
OUT="${CPU_MATRIX_OUT:-$ROOT/target/cpu-matrix}"
mkdir -p "$OUT"

DEFAULT_CASES=(
    qemu64:2:kvm Nehalem:2:kvm Skylake-Client:2:kvm Icelake-Server:2:kvm
    Icelake-Server,vendor=GenuineIntel:2:kvm EPYC-Genoa:2:kvm host:2:kvm
    qemu64:1:kvm qemu64:4:kvm qemu64:8:kvm
    host:1:kvm host:4:kvm host:8:kvm
    qemu64:2:tcg
)
if [ "$#" -gt 0 ]; then CASES=("$@"); else CASES=("${DEFAULT_CASES[@]}"); fi

rows=()
fail=0
for c in "${CASES[@]}"; do
    IFS=: read -r model smp accel <<<"$c"
    case "$accel" in kvm|tcg) ;; *) echo "cpu-matrix: bad case '$c' (want model:smp:kvm|tcg)" >&2; exit 2 ;; esac
    [[ "$smp" =~ ^[1-9][0-9]*(,(sockets|dies|clusters|cores|threads|maxcpus)=[1-9][0-9]*)*$ ]] \
        || { echo "cpu-matrix: bad smp in '$c'" >&2; exit 2; }
    slug="$(printf '%s-smp%s-%s' "$model" "$smp" "$accel" | tr ',=' '_-')"
    log="$OUT/$slug.serial"
    out="$OUT/$slug.out"
    tcg_env=()
    [ "$accel" = tcg ] && tcg_env=(OXIDE_QEMU_TCG=1)
    echo "cpu-matrix: $c → $out"
    start=$(date +%s)
    ( cd "$ROOT" && env OXIDE_QEMU_CPU="$model" OXIDE_SMP="$smp" OXIDE_SMOKE_ATTEMPTS=1 \
        SMOKE_KEEP_LOG="$log" "${tcg_env[@]}" tools/boot-smoke.sh x86 "$TIMEOUT" ) >"$out" 2>&1
    rc=$?
    secs=$(( $(date +%s) - start ))
    verdict="$(grep -aoE 'boot-smoke: (PASS|FAIL)[^(]*' "$out" | tail -n 1)"
    xstate="$(grep -a -m1 '\[XSTATE\]' "$log" 2>/dev/null | grep -oE 'xcr0=[0-9a-fx]+ area=[0-9]+')"
    pkgs="$(grep -a -m1 'CPU topo: Max. logical packages: ' "$log" 2>/dev/null | grep -oE '[0-9]+$')"
    tscs="$(grep -ac 'TSC synchronization \[' "$log" 2>/dev/null)"
    if [ "$rc" -eq 0 ]; then res=PASS; else res="FAIL($rc)"; fail=1; fi
    rows+=("| $model | $smp | $accel | $res | ${secs}s | ${xstate:-fxsave/none} | ${pkgs:-?} | ${tscs:-0} | ${verdict:-no verdict line} |")
done

echo
echo "| Model | SMP | Accel | Result | Wall | XSTATE | Packages | TSC sync | Verdict |"
echo "|---|---|---|---|---|---|---|---|---|"
printf '%s\n' "${rows[@]}"
exit "$fail"
