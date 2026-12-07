#!/usr/bin/env bash
# Run Cargo from a stable in-namespace source/target path.  Different linked
# worktrees therefore present identical paths to rustc/sccache, while their
# writable Cargo targets remain physically separate.
set -euo pipefail

repo="${OXIDE_LANE_SOURCE:-$(git rev-parse --show-toplevel)}"
if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    target="$CARGO_TARGET_DIR"
else
    lane="${OXIDE_LANE_ID:-$(git -C "$repo" symbolic-ref --quiet --short HEAD 2>/dev/null || printf 'detached-%s' "$(git -C "$repo" rev-parse --short=12 HEAD)")}"
    case "$lane" in
        ''|.|..|*[!A-Za-z0-9._-]*) echo "lane-cargo: unsafe lane name: $lane" >&2; exit 2 ;;
    esac
    class="${OXIDE_BUILD_CLASS:-host}"
    case "$class" in
        ''|.|..|*[!A-Za-z0-9._-]*) echo "lane-cargo: unsafe build class: $class" >&2; exit 2 ;;
    esac
    common="$(git -C "$repo" rev-parse --path-format=absolute --git-common-dir)"
    target="$common/oxide-build-cache/lanes/$lane/$class"
fi
mkdir -p "$target"
target="$(realpath "$target")"

case "${OXIDE_BUILD_SANDBOX:-auto}" in
    0|no|false|off)
        exec cargo "$@"
        ;;
esac

if ! command -v bwrap >/dev/null 2>&1; then
    echo "lane-cargo: bwrap unavailable; using host paths (correct, cache reuse reduced)" >&2
    exec cargo "$@"
fi

state="${OXIDE_BUILD_CACHE_DIR:-$(git -C "$repo" rev-parse --path-format=absolute --git-common-dir)/oxide-build-cache}"
mkdir -p "$state/sccache"
state="$(realpath "$state")"

args=(
    --die-with-parent
    --ro-bind / /
    --dev-bind /dev /dev
    --proc /proc
    --bind /tmp /tmp
    --tmpfs /mnt
    --dir /mnt/oxide-build
    --bind "$repo" /mnt/oxide-build/source
    --bind "$target" /mnt/oxide-build/target
    --bind "$state" /mnt/oxide-build/cache
    --chdir /mnt/oxide-build/source
    --setenv CARGO_TARGET_DIR /mnt/oxide-build/target
    --setenv OXIDE_IN_BUILD_SANDBOX 1
)

# Rustup/Cargo may update registry metadata and toolchain locks.  Keep that
# cache shared on the host rather than copying it into every lane namespace.
if [ -d "${HOME}/.cargo" ]; then
    args+=(--bind "${HOME}/.cargo" "${HOME}/.cargo")
fi
if [ -d "${HOME}/.rustup" ]; then
    args+=(--bind "${HOME}/.rustup" "${HOME}/.rustup")
fi

# sccache is optional: the lane remains fully buildable before it is installed.
# Once present, every stable-path worktree shares one content-addressed cache.
if [ "${OXIDE_SCCACHE:-1}" != 0 ] && command -v sccache >/dev/null 2>&1; then
    args+=(--setenv RUSTC_WRAPPER "$(command -v sccache)")
    args+=(--setenv SCCACHE_DIR /mnt/oxide-build/cache/sccache)
fi

exec bwrap "${args[@]}" cargo "$@"
