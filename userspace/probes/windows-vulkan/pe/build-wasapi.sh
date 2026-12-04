#!/usr/bin/env bash
# Build the Windows WASAPI render probe with the mingw-w64 toolchain:
# build-wasapi.sh <out.exe>
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${1:?usage: build-wasapi.sh <out.exe>}"
x86_64-w64-mingw32-gcc -O2 -Wall -std=gnu11 -o "$out" "$here/wasapisine.c" -lole32 -lm
