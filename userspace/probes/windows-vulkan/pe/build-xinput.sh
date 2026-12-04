#!/usr/bin/env bash
# Build the Windows gamepad probe (XInput, winmm joystick, setupapi, HID) with mingw-w64:
# build-xinput.sh <out.exe>
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${1:?usage: build-xinput.sh <out.exe>}"
x86_64-w64-mingw32-gcc -O2 -Wall -std=gnu11 -o "$out" "$here/xinputprobe.c" -lxinput -lwinmm -lsetupapi -lcfgmgr32 -lhid -lntdll
