#!/usr/bin/env bash
# Build a private QEMU host renderer for Venus on systems with older virgl.
# The library execs its matching render server at the configured prefix.
set -euo pipefail

tag=virglrenderer-1.3.0
commit=ca50e008863837e094747a69974dde3ae148aeaa
out="$HOME/.local/lib/oxide/venus"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

git clone --depth 1 --branch "$tag" https://gitlab.freedesktop.org/virgl/virglrenderer.git "$work/src"
if [[ $(git -C "$work/src" rev-parse HEAD) != "$commit" ]]; then
    echo "Unexpected virglrenderer revision for $tag" >&2
    exit 1
fi
meson setup "$work/build" "$work/src" --buildtype=release --prefix="$out" \
    --libdir=lib -Dvenus=true -Dplatforms=egl,glx
meson install -C "$work/build" --destdir "$work/stage"
# Publish the helper before the library. The renderer forks and execs the
# helper on the first Venus context and needs the path after staging is gone.
mkdir -p "$out/libexec"
for file in libexec/virgl_render_server lib/libvirglrenderer.so.1; do
    tmp=$(mktemp "$out/.virgl.XXXXXXXX")
    install -m 0755 "$work/stage$out/$file" "$tmp"
    mv -f "$tmp" "$out/${file#lib/}"
done
echo "Installed $tag in $out for Oxide Venus launches"
