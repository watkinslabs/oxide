#!/usr/bin/env bash
# tools/wine-runtime-verify.sh <catalog> — the one gate for an Oxide Wine
# runtime tree (`tools/build-wine-runtime.sh` output layout). A catalog that
# fails here is not this tree's runtime: a stale or stock build ships a Unix
# side that still talks to a Wine server (KI-2300). The builder runs it before
# publishing a tree; packaging runs it before packaging one.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:?usage: wine-runtime-verify.sh <catalog dir>}"
die() { echo "wine-runtime-verify: $OUT: $*" >&2; exit 1; }

[ -d "$OUT" ] || die "not a directory"
for stamp in wine-version wine-profile wine-build-id; do
    [ -s "$OUT/$stamp" ] || die "$stamp absent: not a builder output tree"
done
modules=$(find "$OUT/x86_64-windows" -maxdepth 1 -type f \( -name '*.dll' -o -name '*.exe' \) 2>/dev/null | wc -l)
unixlibs=$(find "$OUT/x86_64-unix" -maxdepth 1 -type f -name '*.so' 2>/dev/null | wc -l)
[ "$modules" -gt 0 ] || die "no PE modules installed"
[ "$unixlibs" -gt 0 ] || die "no unixlibs installed"
[ -f "$OUT/x86_64-windows/notepad.exe" ] || die "notepad.exe absent from the PE catalog"
[ -f "$OUT/x86_64-unix/ntdll.so" ] || die "ntdll.so absent from the unixlib catalog"
# The runtime tree is the complete upstream build, and the image stages all of
# it: the NT runtime module is what the kernel hands each process over to, and
# the audit gate reads the same image out of this tree.
[ -f "$OUT/x86_64-windows/ntdll.dll" ] || die "ntdll.dll absent from the PE catalog"
[ -f "$OUT/x86_64-unix/win32u.so" ] || die "win32u.so absent from the unixlib catalog"
[ -f "$OUT/wine.inf" ] || die "wine.inf absent: the prefix setup has no install script"
[ -f "$OUT/x86_64-windows/wineboot.exe" ] || die "wineboot.exe absent from the PE catalog"
grep -q wine_oxide_attach_thread <(nm -D --defined-only "$OUT/x86_64-unix/ntdll.so") \
    || die "ntdll.so does not export the Oxide attach entry — the patch set did not reach the build"
# The kernel is the window system: win32u.so is the Oxide Vulkan layer that
# Unix libraries link (docs/31gb§1), never the stock window system.
win32u_exports="$(nm -D --defined-only "$OUT/x86_64-unix/win32u.so")"
grep -qw __wine_get_vulkan_driver <<<"$win32u_exports" \
    || die "win32u.so exports no Vulkan driver entry"
! grep -qw __wine_set_user_driver <<<"$win32u_exports" \
    || die "win32u.so is the stock window system — the Oxide win32u patch did not reach the build"
# The Unix side of NTDLL never needs a Wine server (patch 0006): every
# ntdll.so name a shipped Unix library imports must be a kernel entry, an
# Oxide helper, a local implementation or a guarded refusal.
python3 -I "$REPO_ROOT/tools/wine-unix-ntdll-check.py" "$OUT/x86_64-unix" \
    || die "a Unix library import would reach a Wine-server path in ntdll.so"
echo "wine-runtime-verify: modules=$modules unixlibs=$unixlibs out=$OUT"
