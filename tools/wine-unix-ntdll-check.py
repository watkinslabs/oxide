#!/usr/bin/env python3
"""tools/wine-unix-ntdll-check.py <x86_64-unix dir>

Every ntdll.so name a shipped Unix library imports must be served without a
Wine server (tools/wine-patches/0006): a system service is a kernel entry
(it jumps to oxide_unix_syscall), a helper issues the kernel's own request,
a local name reads only its arguments and the attached thread, and a guarded
name refuses before any server path. Anything else fails the build.
"""
import subprocess, sys
from pathlib import Path

HELPERS = {"PsCreateSystemThread", "PsTerminateSystemThread", "KeUserModeCallback"}
# Implementations reading only their arguments, the attached TEB/PEB, the
# shared user data page, static defaults or the kernel-mapped case table.
LOCAL = {"NtCurrentTeb", "NtGetTickCount", "RtlGetCurrentPeb", "RtlInitUnicodeString", "RtlSetLastWin32Error",
         "RtlUTF8ToUnicodeN", "RtlDowncaseUnicodeChar", "ntdll_wcsicmp", "ntdll_umbstowcs", "ntdll_wcstoumbs",
         "__wine_dbg_get_channel_flags", "__wine_dbg_header", "__wine_dbg_output", "__wine_dbg_strdup"}
# Refused while attached (STATUS_NOT_IMPLEMENTED); each guard is checked below.
GUARDED = {"wine_server_call": "server_call_unlocked", "ntdll_get_unix_file_name": "ntdll_get_unix_file_name"}

def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"}).stdout

def dynamic(path, flag):
    return {line.split()[-1].split("@")[0] for line in run("nm", "-D", flag, str(path)).splitlines() if line.strip()}

def body(ntdll, name):
    return run("objdump", "-d", "--no-show-raw-insn", f"--disassemble={name}", str(ntdll))

def main():
    unix = Path(sys.argv[1])
    ntdll = unix / "ntdll.so"
    defined = dynamic(ntdll, "--defined-only")
    failures, served = [], {}
    for lib in sorted(unix.glob("*.so")):
        if lib.name == "ntdll.so": continue
        for name in sorted(dynamic(lib, "--undefined-only") & defined):
            if name in served:
                if not served[name]: failures.append(f"{lib.name}: {name}")
                continue
            if name in LOCAL: ok = True
            elif name in HELPERS: ok = "syscall" in body(ntdll, name)
            elif name in GUARDED: ok = "ntdll_oxide_attached" in body(ntdll, GUARDED[name])
            elif name.startswith("Nt"): ok = "<oxide_unix_syscall>" in body(ntdll, name)
            else: ok = False
            served[name] = ok
            if not ok: failures.append(f"{lib.name}: {name}")
    for failure in failures:
        print(f"wine-unix-ntdll-check: {failure} would reach a Wine-server path in ntdll.so", file=sys.stderr)
    print(f"wine-unix-ntdll-check: {len(served)} imported names, {len(failures)} unserved")
    return 1 if failures else 0

if __name__ == "__main__":
    sys.exit(main())
