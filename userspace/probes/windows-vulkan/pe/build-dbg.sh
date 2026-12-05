#!/usr/bin/env bash
# Build the Windows debugger probe with mingw-w64:
# build-dbg.sh <out.exe>
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${1:?usage: build-dbg.sh <out.exe>}"
x86_64-w64-mingw32-gcc -O2 -Wall -std=gnu11 -o "$out" "$here/dbgprobe.c"
