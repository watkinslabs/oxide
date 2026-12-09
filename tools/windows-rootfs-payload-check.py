#!/usr/bin/env python3
"""Read-only manifest gate for the default x86 Notepad rootfs boundary.

The check never mounts or writes the guest image. It verifies the files that
the normal qemu-x86 assembly must publish (31e§4): the system folder with
executable programs, the native side every NT process starts with, the desktop
entries naming each program's own file, and none of the retired launcher path. The packaged Wine version
stamp and the modules themselves establish which Wine the image carries.
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


WINDOWS_ROOT = "/usr/local/lib/oxide/windows"
WINDOWS_CATALOG = f"{WINDOWS_ROOT}/x86_64-windows"
UNIX_CATALOG = f"{WINDOWS_ROOT}/x86_64-unix"
NLS_ROOT = "/usr/local/share/oxide/windows/nls"
VERSION_STAMP = f"{WINDOWS_ROOT}/wine-version"
# Modules of the Notepad closure whose version resource names the Wine release.
# A catalog blended from two builds answers this question twice.
VERSIONED_MODULES = ("user32.dll", "gdi32.dll", "kernel32.dll", "comctl32.dll",
                     "shell32.dll", "advapi32.dll")
MIN_AGREEING_MODULES = 4
# The native DOS drive namespace. A drive letter directory under the DOS root
# is the drive; the system drive's windows/system32 is the root-owned machine
# directory (31x§2) holding a copy of every runtime module, which the kernel
# loads as the runtime module of the same name.
DOS_SYSTEM32 = "/windows/c/windows/system32"
# Machine directory: root-owned, group wheel (the administrators group),
# group-writable, setgid and sticky (31x§2).
SYSTEM32_MODE = "03775"
SYSTEM32_GID = "10"
DOS_DRIVE_Z = "/windows/z"
UNIX_ROOT = "/"
# Modules no launch-time catalog supplies: user32 loads imm32 from its DllMain
# and the ImmGetContext delay thunk resolves it, both at runtime through the
# system directory.
RUNTIME_LOADED_MODULES = ("imm32.dll",)
# Desktop entries run the program's own file in the system folder.
NOTEPAD_EXEC = f"Exec={DOS_SYSTEM32}/notepad.exe"
WORDPAD_EXEC = f"Exec={DOS_SYSTEM32}/wordpad.exe"
# An image the exec door runs carries the execute bit.
EXECUTABLE_MODE = "0755"

# The .NET runtime and HTML engine the runtime's data directory supplies:
# the shared add-on releases this Wine searches for, reached through the
# selected profile's mono/ and gecko/ links. Machine setup installs the .NET
# support package from the first; HTML views load the second in place.
DATA_DIR = "/usr/local/share/oxide/windows"
ADDON_FILES = (
    f"{DATA_DIR}/mono/wine-mono-11.3.0/bin/libmono-2.0-x86_64.dll",
    f"{DATA_DIR}/mono/wine-mono-11.3.0/support/winemono-support.msi",
    f"{DATA_DIR}/gecko/wine-gecko-2.47.4-x86_64/VERSION",
)

REQUIRED_FILES = (
    "/usr/local/lib/oxide/nt-host",
    "/usr/local/bin/windows-compositor",
    "/usr/local/bin/registryd",
    "/usr/lib/systemd/user/oxide-windows-registry.socket",
    "/usr/lib/systemd/user/oxide-windows-registry.service",
    f"{WINDOWS_CATALOG}/notepad.exe",
    f"{WINDOWS_CATALOG}/wordpad.exe",
    # The NT runtime module is what the kernel hands each process over to: it
    # maps the executable and this module and enters the module's own
    # initialization thunk, which loads the rest of the graph in user mode. An
    # image without it leaves the loader with nothing to hand over to.
    f"{WINDOWS_CATALOG}/ntdll.dll",
    f"{UNIX_CATALOG}/ntdll.so",
    f"{UNIX_CATALOG}/win32u.so",
    f"{NLS_ROOT}/locale.nls",
    VERSION_STAMP,
    "/usr/share/applications/oxide-notepad.desktop",
    "/usr/share/applications/oxide-wordpad.desktop",
) + ADDON_FILES
# The retired start path: a launcher, its wrapper and the binfmt_misc rule
# routing a PE to it. None may remain (31e§1).
RETIRED_FILES = (
    "/usr/local/bin/windows-runtime",
    "/usr/local/bin/windows-notepad-smoke",
    "/usr/local/bin/windows-exec",
    "/usr/lib/binfmt.d/oxide-windows.conf",
    "/etc/oxide/windows-runtime.conf",
)
REQUIRED_LINKS = {
    "/usr/lib/wine/x86_64-windows": WINDOWS_CATALOG,
    "/usr/lib64/wine/x86_64-windows": WINDOWS_CATALOG,
    DOS_DRIVE_Z: UNIX_ROOT,
}


class Failure(Exception):
    pass


def required_paths():
    return REQUIRED_FILES + tuple(REQUIRED_LINKS)


def validate_manifest(paths):
    """Return missing paths from a materialized guest manifest."""
    present = set(paths)
    return tuple(path for path in required_paths() if path not in present)


def missing_runtime_modules(catalog):
    """Return runtime-loaded modules the DOS system directory cannot resolve."""
    present = {name.lower() for name in catalog}
    return tuple(name for name in RUNTIME_LOADED_MODULES if name not in present)


def missing_system32_copies(catalog, system32):
    """Return runtime modules the machine system directory holds no copy of."""
    present = {name.lower() for name in system32}
    return tuple(name for name in catalog if name.lower() not in present)


def system32_problem(stat_text):
    """Return why a debugfs stat of system32 is not the machine directory."""
    if "Type: directory" not in stat_text:
        return "is not a directory (a link would let setup rewrite the runtime modules)"
    mode = re.search(r"Mode:\s+(\d+)", stat_text)
    owner = re.search(r"User:\s+(\d+)\s+Group:\s+(\d+)", stat_text)
    if not mode or mode[1] != SYSTEM32_MODE or not owner or owner[1] != "0" or owner[2] != SYSTEM32_GID:
        return f"is not root-owned group {SYSTEM32_GID} mode {SYSTEM32_MODE}"
    return None


class Image:
    def __init__(self, path):
        self.path = Path(path).resolve(strict=True)
        if not self.path.is_file():
            raise Failure(f"not a regular image: {self.path}")
        stat = self.path.stat()
        self.fingerprint = (stat.st_dev, stat.st_ino, stat.st_size,
                            stat.st_mtime_ns, stat.st_ctime_ns)
        self.dump_number = 0

    def command(self, expression):
        result = subprocess.run(["debugfs", "-R", expression, str(self.path)],
                                capture_output=True, text=True, timeout=30,
                                env={**os.environ, "LC_ALL": "C"})
        diagnostics = "\n".join(line for line in result.stderr.splitlines()
                                  if line and not line.startswith("debugfs "))
        if diagnostics or result.returncode:
            raise Failure(f"debugfs {expression}: {diagnostics or result.stderr.strip()}")
        return result.stdout

    def stat(self, path):
        return self.command(f"stat {path}")

    def link_target(self, path):
        out = self.stat(path)
        match = re.search(r'^Fast link dest: "([^"]+)"$', out, re.MULTILINE)
        if "Type: symlink" not in out or not match:
            raise Failure(f"guest path is not a fast symlink: {path}")
        return match[1]

    def entries(self, path):
        out = self.command(f"ls -p {path}")
        names = []
        for line in out.splitlines():
            fields = line.split("/")
            if len(fields) >= 6 and fields[5] not in (".", ".."):
                names.append(fields[5])
        return tuple(names)

    def dump(self, path, directory):
        self.dump_number += 1
        target = directory / f"dump-{self.dump_number}"
        result = subprocess.run(["debugfs", "-R", f'dump {path} "{target}"', str(self.path)],
                                capture_output=True, text=True, timeout=30,
                                env={**os.environ, "LC_ALL": "C"})
        diagnostics = "\n".join(line for line in result.stderr.splitlines()
                                  if line and not line.startswith("debugfs "))
        if result.returncode or diagnostics or not target.is_file():
            raise Failure(f"cannot read guest file {path}: {diagnostics or result.stderr.strip()}")
        return target

    def unchanged(self):
        stat = self.path.stat()
        if (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns,
                stat.st_ctime_ns) != self.fingerprint:
            raise Failure("image changed during validation")


def module_wine_version(blob):
    """The Wine release a PE module's version resource names, if any."""
    needle = "Wine ".encode("utf-16-le")
    at = 0
    while True:
        found = blob.find(needle, at)
        if found < 0:
            return None
        cursor = found + len(needle)
        version = ""
        while cursor + 1 < len(blob) and blob[cursor + 1] == 0 and chr(blob[cursor]) in "0123456789.":
            version += chr(blob[cursor])
            cursor += 2
        if "." in version and version[0].isdigit():
            return version
        at = found + len(needle)


def check_wine_provenance(image, expected):
    """One Wine, stated by the image and backed by the modules themselves."""
    with tempfile.TemporaryDirectory(prefix="oxide-wine-version-") as tmp:
        tmpdir = Path(tmp)
        stamp = image.dump(VERSION_STAMP, tmpdir).read_text().strip()
        if stamp != expected:
            raise Failure(f"image carries Wine {stamp!r}, expected {expected!r}")
        agreeing = 0
        for name in VERSIONED_MODULES:
            try:
                blob = image.dump(f"{WINDOWS_CATALOG}/{name}", tmpdir).read_bytes()
            except Failure:
                continue
            found = module_wine_version(blob)
            if found is None:
                continue
            if found != expected:
                raise Failure(f"{name} is Wine {found}, not {expected}: the staged catalog is blended")
            agreeing += 1
        if agreeing < MIN_AGREEING_MODULES:
            raise Failure(f"only {agreeing} staged modules name a Wine version; the stamp is unbacked")


def check_wine_profile(image, expected):
    """The image selector, both aliases and the selected package must agree."""
    if expected not in ('release', 'debug'):
        raise Failure('Wine profile must be release or debug')
    for alias in (WINDOWS_ROOT, '/usr/local/share/oxide/windows'):
        target = image.link_target(alias)
        if target != 'windows-' + expected:
            raise Failure(f'{alias} selects {target!r}, expected windows-{expected}')
    with tempfile.TemporaryDirectory(prefix='oxide-wine-profile-') as tmp:
        tmpdir = Path(tmp)
        selected = image.dump('/etc/oxide/wine-profile', tmpdir).read_text().strip()
        actual = image.dump(f'{WINDOWS_ROOT}-{expected}/wine-profile', tmpdir).read_text().strip()
        if selected != expected or actual != expected:
            raise Failure(f'Wine profile mismatch: requested={expected} selected={selected} package={actual}')
        build_id = image.dump(f'{WINDOWS_ROOT}-{expected}/wine-build-id', tmpdir).read_text().strip()
        if not re.fullmatch(r'[0-9a-fA-F]{64}', build_id):
            raise Failure('Wine package has no valid build identity')
    return build_id


def check_image(path, expected_wine_version, expected_wine_profile="release"):
    image = Image(path)
    check_wine_profile(image, expected_wine_profile)
    missing = []
    for guest_path in REQUIRED_FILES:
        try:
            image.stat(guest_path)
        except Failure:
            missing.append(guest_path)
    for guest_path, expected in REQUIRED_LINKS.items():
        try:
            target = image.link_target(guest_path)
            if target != expected:
                missing.append(f"{guest_path} (target {target!r}, expected {expected!r})")
        except Failure:
            missing.append(guest_path)
    if missing:
        raise Failure("missing required payload:\n  " + "\n  ".join(missing))
    retired = []
    for guest_path in RETIRED_FILES:
        try:
            image.stat(guest_path)
            retired.append(guest_path)
        except Failure:
            pass
    if retired:
        raise Failure("retired launcher path still present:\n  " + "\n  ".join(retired))
    pe_catalog = image.entries(WINDOWS_CATALOG)
    unix_catalog = image.entries(UNIX_CATALOG)
    if not any(name.lower().endswith(".dll") for name in pe_catalog):
        raise Failure("PE catalog has no structural DLL payload")
    if not any(name.lower().endswith(".so") for name in unix_catalog):
        raise Failure("Unixlib catalog has no structural Unixlib payload")
    try:
        problem = system32_problem(image.stat(DOS_SYSTEM32))
    except Failure:
        problem = "is absent"
    if problem:
        raise Failure(f"{DOS_SYSTEM32} {problem}")
    system32 = image.entries(DOS_SYSTEM32)
    absent = missing_runtime_modules(system32) + missing_system32_copies(pe_catalog, system32)
    if absent:
        raise Failure(f"{DOS_SYSTEM32} resolves no " + ", ".join(sorted(set(absent))))

    check_native_elf(image, f"{UNIX_CATALOG}/ntdll.so", require_attach=True)
    check_native_elf(image, f"{UNIX_CATALOG}/win32u.so", require_attach=False)
    check_wine_provenance(image, expected_wine_version)

    with tempfile.TemporaryDirectory(prefix="oxide-rootfs-payload-") as tmp:
        tmpdir = Path(tmp)
        notepad = image.dump(f"{WINDOWS_CATALOG}/notepad.exe", tmpdir).read_bytes()
        if len(notepad) < 0x40 or notepad[:2] != b"MZ":
            raise Failure("staged Notepad is not an MZ image")
        pe = int.from_bytes(notepad[0x3C:0x40], "little")
        if (pe + 26 > len(notepad) or notepad[pe:pe + 4] != b"PE\0\0" or
                int.from_bytes(notepad[pe + 4:pe + 6], "little") != 0x8664 or
                int.from_bytes(notepad[pe + 24:pe + 26], "little") != 0x20B):
            raise Failure("staged Notepad is not PE32+ AMD64")
        desktop = image.dump("/usr/share/applications/oxide-notepad.desktop", tmpdir).read_text()
        if NOTEPAD_EXEC not in desktop.splitlines():
            raise Failure("Notepad desktop entry does not run the system folder's notepad.exe")
        wordpad = image.dump("/usr/share/applications/oxide-wordpad.desktop", tmpdir).read_text()
        if WORDPAD_EXEC not in wordpad.splitlines():
            raise Failure("WordPad desktop entry does not run the system folder's wordpad.exe")
        mode = re.search(r"Mode:\s+(\d+)", image.stat(f"{DOS_SYSTEM32}/notepad.exe"))
        if not mode or mode[1] != EXECUTABLE_MODE:
            raise Failure(f"{DOS_SYSTEM32}/notepad.exe is not executable")
    image.unchanged()
    return "payload: PASS"


def check_native_elf(image, path, require_attach):
    with tempfile.TemporaryDirectory(prefix="oxide-native-elf-") as tmp:
        elf = image.dump(path, Path(tmp))
        result = subprocess.run(["readelf", "--wide", "--file-header", "--dyn-syms", str(elf)],
                                capture_output=True, text=True, timeout=30,
                                env={**os.environ, "LC_ALL": "C"})
        if result.returncode or result.stderr.strip():
            raise Failure(f"native bridge is not readable ELF: {path}")
        if (not re.search(r"^\s*Class:\s+ELF64$", result.stdout, re.MULTILINE) or
                not re.search(r"^\s*Machine:\s+Advanced Micro Devices X86-64$", result.stdout, re.MULTILINE) or
                not re.search(r"^\s*Type:\s+DYN ", result.stdout, re.MULTILINE)):
            raise Failure(f"native bridge has wrong ELF identity: {path}")
        if require_attach:
            symbols = subprocess.run(["nm", "-D", "--defined-only", str(elf)],
                                     capture_output=True, text=True, timeout=30,
                                     env={**os.environ, "LC_ALL": "C"})
            if (symbols.returncode or symbols.stderr.strip() or
                    not re.search(r"\bwine_oxide_attach_thread$", symbols.stdout, re.MULTILINE)):
                raise Failure(f"native ntdll lacks wine_oxide_attach_thread export: {path}")


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", required=True)
    parser.add_argument("--expected-wine-version", required=True)
    parser.add_argument("--expected-wine-profile", choices=("release", "debug"), default="release")
    parser.add_argument("--profile-only", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.profile_only:
            image = Image(args.image)
            build_id = check_wine_profile(image, args.expected_wine_profile)
            with tempfile.TemporaryDirectory(prefix="oxide-profile-version-") as tmp:
                version = image.dump(VERSION_STAMP, Path(tmp)).read_text().strip()
                if version != args.expected_wine_version:
                    raise Failure(f"Wine version {version!r} does not match {args.expected_wine_version!r}")
            image.unchanged()
            print(f"profile: PASS profile={args.expected_wine_profile} build={build_id}")
        else:
            print(check_image(args.image, args.expected_wine_version, args.expected_wine_profile))
    except Failure as error:
        print(f"payload: FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
