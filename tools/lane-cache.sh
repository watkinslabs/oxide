#!/usr/bin/env bash
# Inspect, seed, and reclaim clone-wide lane build state.
set -euo pipefail

repo="$(git rev-parse --show-toplevel)"
state="${OXIDE_BUILD_CACHE_DIR:-$(git -C "$repo" rev-parse --path-format=absolute --git-common-dir)/oxide-build-cache}"
mkdir -p "$state/lanes" "$state/seeds" "$state/locks"
state="$(realpath "$state")"

status() {
    printf '%-8s %-36s %s\n' KIND NAME DISK
    for path in "$state/seeds"/* "$state/lanes"/*; do
        [ -d "$path" ] || continue
        kind=lane; [ "$(dirname "$path")" = "$state/seeds" ] && kind=seed
        size="$(du -sh "$path" | awk '{print $1}')"
        printf '%-8s %-36s %s\n' "$kind" "$(basename "$path")" "$size"
        if command -v btrfs >/dev/null 2>&1; then
            btrfs filesystem du -s "$path" 2>/dev/null | tail -n 1 | sed 's/^/         btrfs /' || true
        fi
    done
    for path in "$state/rootfs"/*; do
        [ -d "$path" ] || continue
        size="$(du -sh "$path" | awk '{print $1}')"
        printf '%-8s %-36s %s\n' rootfs "${path##*/}" "$size"
        if command -v btrfs >/dev/null 2>&1; then
            btrfs filesystem du -s "$path" 2>/dev/null | tail -n 1 | sed 's/^/         btrfs /' || true
        fi
    done
}

seed_class() (
    class="$1"
    target="$(OXIDE_BUILD_CLASS="$class" "$repo/tools/lane-cargo.sh" __oxide-target-path)"
    lane="${OXIDE_LANE_ID:-$(git symbolic-ref --quiet --short HEAD 2>/dev/null || printf 'detached-%s' "$(git rev-parse --short=12 HEAD)")}"
    seed="$state/seeds/$class"
    if [ -e "$seed" ]; then
        echo "lane-cache: $class seed already exists: $seed"
        return 0
    fi
    if [ ! -f "$target/.rustc_info.json" ]; then
        echo "lane-cache: $class target has no completed Cargo profile: $target" >&2
        return 1
    fi
    exec 9>"$state/locks/seed-$class.lock"
    flock 9
    exec 8>"$state/locks/lane-$lane.lock"
    flock -x 8
    tmp="$state/seeds/.$class-$$"
    mkdir "$tmp"
    if ! cp -a --reflink=always "$target/." "$tmp/"; then
        rm -rf -- "$tmp"
        echo "lane-cache: filesystem cannot publish a reflink seed" >&2
        return 1
    fi
    mv "$tmp" "$seed"
    echo "lane-cache: published immutable $class seed: $seed"
)

seed_all() {
    seed_class host
    seed_class kernel-x86_64
    seed_class kernel-aarch64
}

protected_lanes() {
    git worktree list --porcelain | while IFS= read -r line; do
        case "$line" in
            "branch refs/heads/"*) basename "${line#branch refs/heads/}" ;;
            "HEAD "*) short="$(git rev-parse --short=12 "${line#HEAD }")"; printf 'detached-%s\n' "$short" ;;
        esac
    done | sort -u
}

gc_lanes() {
    apply="${1:-0}"
    protected="$(protected_lanes)"
    for path in "$state/lanes"/*; do
        [ -d "$path" ] || continue
        lane="$(basename "$path")"
        if grep -Fxq "$lane" <<<"$protected"; then
            echo "lane-cache: keep checked-out lane $lane"
            continue
        fi
        exec 9>"$state/locks/lane-$lane.lock"
        if ! flock -n -x 9; then
            echo "lane-cache: keep active lane $lane"
            continue
        fi
        if [ "$apply" = 1 ]; then
            rm -rf -- "$path"
            echo "lane-cache: removed rebuildable lane cache $lane"
        else
            echo "lane-cache: would remove inactive lane $lane"
        fi
    done
}

case "${1:-status}" in
    status) status ;;
    seed) seed_all ;;
    gc) gc_lanes 0 ;;
    gc-apply) gc_lanes 1 ;;
    *) echo "usage: $0 {status|seed|gc|gc-apply}" >&2; exit 2 ;;
esac
