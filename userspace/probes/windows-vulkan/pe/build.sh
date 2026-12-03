#!/usr/bin/env bash
# Build the Windows Vulkan present probe (docs/31gb§4) with the mingw-w64
# toolchain against the system Vulkan headers: build.sh <out.exe>
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${1:?usage: build.sh <out.exe>}"
inc="$(mktemp -d)"; trap 'rm -rf "$inc"' EXIT
ln -s /usr/include/vulkan "$inc/vulkan"; ln -s /usr/include/vk_video "$inc/vk_video"
x86_64-w64-mingw32-gcc -O2 -Wall -std=c11 -I "$inc" -o "$out" "$here/vkclear.c" -luser32 -lgdi32
