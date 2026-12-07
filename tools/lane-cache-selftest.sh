#!/usr/bin/env bash
# RED/GREEN control for immutable seed cloning and guarded lane reclamation.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
common="$(git -C "$root" rev-parse --path-format=absolute --git-common-dir)"
mkdir -p "$common/oxide-build-cache"
tmp="$(mktemp -d "$common/oxide-build-cache/selftest.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
lane="$(git -C "$root" symbolic-ref --short HEAD)"
mkdir -p "$tmp/lanes/$lane/host/debug" "$tmp/lanes/$lane/kernel-x86_64" \
    "$tmp/lanes/$lane/kernel-aarch64" "$tmp/lanes/inactive/host"
for class in host kernel-x86_64 kernel-aarch64; do
    printf '{}\n' >"$tmp/lanes/$lane/$class/.rustc_info.json"
done
printf 'seed-control\n' >"$tmp/lanes/$lane/host/debug/seed-control"

(cd "$root" && OXIDE_BUILD_CACHE_DIR="$tmp" tools/lane-cache.sh seed >/dev/null)
[ -f "$tmp/seeds/host/debug/seed-control" ] || {
    echo "lane-cache-selftest: seed omitted a completed artifact" >&2
    exit 1
}
(cd "$root" && OXIDE_BUILD_CACHE_DIR="$tmp" OXIDE_LANE_ID=clone-control \
    tools/lane-cargo.sh metadata --no-deps --format-version 1 >/dev/null)
[ -f "$tmp/lanes/clone-control/host/debug/seed-control" ] || {
    echo "lane-cache-selftest: new lane did not clone the seed" >&2
    exit 1
}

dry="$(cd "$root" && OXIDE_BUILD_CACHE_DIR="$tmp" tools/lane-cache.sh gc)"
grep -Fq "keep checked-out lane $lane" <<<"$dry"
grep -Fq "would remove inactive lane inactive" <<<"$dry"
(cd "$root" && OXIDE_BUILD_CACHE_DIR="$tmp" tools/lane-cache.sh gc-apply >/dev/null)
[ -d "$tmp/lanes/$lane" ] || { echo "lane-cache-selftest: removed checked-out lane" >&2; exit 1; }
[ ! -e "$tmp/lanes/inactive" ] || { echo "lane-cache-selftest: retained inactive lane" >&2; exit 1; }
echo "lane-cache-selftest: PASS"
