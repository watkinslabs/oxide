#!/usr/bin/env bash
# Build the Direct3D 11 present probe (docs/31gb§4) with the mingw-w64
# toolchain: build-d3d11.sh <out.exe>. The device and swapchain come from
# whichever d3d11.dll/dxgi.dll the loader finds first (app-local DXVK).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${1:?usage: build-d3d11.sh <out.exe>}"
x86_64-w64-mingw32-gcc -O2 -Wall -std=c11 -o "$out" "$here/d3d11tri.c" -ld3d11 -luser32 -lgdi32
