#!/usr/bin/env bash
# Build the Direct3D 12 present test (docs/31e§4) with the mingw-w64
# toolchain: build-d3d12.sh <out.exe>. The device comes from whichever
# d3d12.dll the system folder's load order selects (vkd3d-proton, native),
# the swapchain from its dxgi.dll (DXVK, native). A GUI-subsystem image: a
# start gets no console window and its lines go to the inherited stdout.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${1:?usage: build-d3d12.sh <out.exe>}"
x86_64-w64-mingw32-gcc -O2 -Wall -Werror -std=c11 -mwindows -o "$out" "$here/d3d12clear.c" -ld3d12 -ldxgi -luser32
