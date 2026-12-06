#!/usr/bin/env bash
# Build the Windows game input probe (raw input, key state, XInput) with mingw-w64:
# build-input.sh <out.exe>
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${1:?usage: build-input.sh <out.exe>}"
x86_64-w64-mingw32-gcc -O2 -Wall -std=gnu11 -mwindows -o "$out" "$here/inputprobe.c" -lxinput
