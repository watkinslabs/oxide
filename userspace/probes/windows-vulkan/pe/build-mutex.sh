#!/usr/bin/env bash
# Build the Windows named-object probe with mingw-w64:
# build-mutex.sh <out.exe>
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${1:?usage: build-mutex.sh <out.exe>}"
x86_64-w64-mingw32-gcc -O2 -Wall -std=gnu11 -o "$out" "$here/mutexprobe.c"
