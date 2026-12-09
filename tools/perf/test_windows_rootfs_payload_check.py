import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("windows_rootfs_payload_check", ROOT / "windows-rootfs-payload-check.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

# The packaged Windows runtime this tree builds; the fixture is made from it,
# never from a Wine the build host happens to have installed.
WINE_TREE = ROOT.parent / "target/artifacts/wine/x86_64-release"
WINE_VERSION = (ROOT / "wine-version").read_text().strip()


class RootfsPayloadContractTests(unittest.TestCase):
    def test_complete_manifest_is_accepted(self):
        self.assertEqual(MODULE.validate_manifest(MODULE.required_paths()), ())

    def test_missing_compositor_is_an_explicit_negative_control(self):
        paths = [path for path in MODULE.required_paths()
                 if path != "/usr/local/bin/windows-compositor"]
        self.assertIn("/usr/local/bin/windows-compositor",
                      MODULE.validate_manifest(paths))

    def test_runtime_module_manifest_is_a_negative_control(self):
        self.assertEqual(MODULE.missing_runtime_modules(MODULE.RUNTIME_LOADED_MODULES), ())
        self.assertEqual(MODULE.missing_runtime_modules(["kernel32.dll"]),
                         MODULE.RUNTIME_LOADED_MODULES)

    def test_normal_qemu_x86_selects_the_staging_route(self):
        makefile = (ROOT.parent / "Makefile").read_text()
        self.assertIn("WINDOWS_NOTEPAD ?= 1", makefile)
        section = makefile.split("qemu-x86:\n", 1)[1].split("\n# One file", 1)[0]
        self.assertIn("$(WINDOWS_NOTEPAD_ENV)", section)
        self.assertIn("$(XTASK) grub --arch x86_64", section)


@unittest.skipUnless((WINE_TREE / "wine-version").is_file(),
                     "packaged Wine tree absent; run tools/build-wine-runtime.sh")
class Ext4ValidatorTests(unittest.TestCase):
    NTDLL = WINE_TREE / "x86_64-unix/ntdll.so"
    WIN32U = WINE_TREE / "x86_64-unix/win32u.so"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="oxide-rootfs-fixture-")
        self.root = Path(self.tmp.name)
        self.image = self.root / "root.img"
        with self.image.open("wb") as image:
            image.truncate(128 * 1024 * 1024)
        subprocess.run(["mkfs.ext4", "-q", "-F", str(self.image)], check=True,
                       capture_output=True, text=True)
        for directory in (
                "/usr", "/usr/local", "/usr/local/bin", "/usr/local/lib",
                "/usr/local/lib/oxide", "/usr/local/lib/oxide/windows-release",
                "/usr/local/lib/oxide/windows-release/x86_64-windows",
                "/usr/local/lib/oxide/windows-release/x86_64-unix", "/usr/local/share",
                "/usr/local/share/oxide", "/usr/local/share/oxide/windows-release",
                "/usr/local/share/oxide/windows-release/nls", "/usr/share",
                "/usr/share/applications", "/etc", "/etc/oxide",
                "/var", "/var/lib", "/var/lib/oxide", "/usr/lib", "/usr/lib/systemd", "/usr/lib/systemd/user",
                "/usr/lib/wine", "/usr/lib64", "/usr/lib64/wine",
                "/windows", "/windows/c", "/windows/c/windows",
                "/usr/local/share/oxide/wine-mono", "/usr/local/share/oxide/wine-mono/wine-mono-11.3.0",
                "/usr/local/share/oxide/wine-mono/wine-mono-11.3.0/bin",
                "/usr/local/share/oxide/wine-mono/wine-mono-11.3.0/support",
                "/usr/local/share/oxide/wine-gecko", "/usr/local/share/oxide/wine-gecko/wine-gecko-2.47.4-x86_64"):
            self.debugfs(f"mkdir {directory}")
        self.debugfs("symlink /usr/local/lib/oxide/windows windows-release")
        self.debugfs("symlink /usr/local/share/oxide/windows windows-release")
        self.write("/etc/oxide/wine-profile", b"release\n")
        self.write("/usr/local/lib/oxide/windows-release/wine-profile", b"release\n")
        self.write("/usr/local/lib/oxide/windows-release/wine-build-id", (WINE_TREE / "wine-build-id").read_bytes())
        self.write("/usr/local/lib/oxide/nt-host", b"host")
        self.write("/usr/lib/systemd/user/oxide-windows-registry.socket", b"socket")
        self.write("/usr/lib/systemd/user/oxide-windows-registry.service", b"service")
        self.write("/usr/local/bin/windows-compositor", b"compositor")
        self.write("/usr/local/bin/registryd", b"registry")
        self.write("/usr/local/lib/oxide/windows/x86_64-windows/notepad.exe",
                   (WINE_TREE / "x86_64-windows/notepad.exe").read_bytes())
        self.write_native("/usr/local/lib/oxide/windows/x86_64-unix/ntdll.so", self.NTDLL)
        self.write_native("/usr/local/lib/oxide/windows/x86_64-unix/win32u.so", self.WIN32U)
        for name in MODULE.VERSIONED_MODULES:
            self.write(f"/usr/local/lib/oxide/windows/x86_64-windows/{name}",
                       (WINE_TREE / "x86_64-windows" / name).read_bytes())
        self.write("/usr/local/lib/oxide/windows-release/wine-version", f"{WINE_VERSION}\n".encode())
        self.write("/usr/local/lib/oxide/windows/x86_64-windows/ntdll.dll", b"dll")
        self.write("/usr/local/lib/oxide/windows/x86_64-windows/imm32.dll", b"dll")
        self.write("/usr/local/lib/oxide/windows/x86_64-unix/kernel32.so", b"so")
        self.write("/usr/local/share/oxide/windows/nls/locale.nls", b"nls")
        self.debugfs("symlink /usr/local/share/oxide/windows-release/mono ../wine-mono")
        self.debugfs("symlink /usr/local/share/oxide/windows-release/gecko ../wine-gecko")
        for guest in MODULE.ADDON_FILES:
            self.write(guest, b"addon")
        self.write("/usr/share/applications/oxide-notepad.desktop",
                   MODULE.NOTEPAD_EXEC.encode() + b"\n")
        self.write("/usr/share/applications/oxide-wordpad.desktop",
                   MODULE.WORDPAD_EXEC.encode() + b"\n")
        self.write("/usr/local/lib/oxide/windows/x86_64-windows/wordpad.exe",
                   (WINE_TREE / "x86_64-windows/wordpad.exe").read_bytes())
        self.debugfs("symlink /usr/lib/wine/x86_64-windows /usr/local/lib/oxide/windows/x86_64-windows")
        self.debugfs("symlink /usr/lib64/wine/x86_64-windows /usr/local/lib/oxide/windows/x86_64-windows")
        self.debugfs("mkdir /windows/c/windows/system32")
        for field, value in (("mode", "043775"), ("uid", "0"), ("gid", "10")):
            self.debugfs(f"sif /windows/c/windows/system32 {field} {value}")
        for name in MODULE.VERSIONED_MODULES + ("notepad.exe", "wordpad.exe", "ntdll.dll", "imm32.dll"):
            self.copy_module(name)
        self.debugfs("sif /windows/c/windows/system32/notepad.exe mode 0100755")
        self.debugfs("symlink /windows/z /")

    def tearDown(self):
        self.tmp.cleanup()

    def debugfs(self, command):
        result = subprocess.run(["debugfs", "-w", "-R", command, str(self.image)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def write(self, guest, data):
        host = self.root / ("source-" + str(len(list(self.root.iterdir()))))
        host.write_bytes(data)
        self.debugfs(f"write {host} {guest}")

    def copy_module(self, name):
        host = self.root / f"module-{name}"
        result = subprocess.run(["debugfs", "-R", f"dump /usr/local/lib/oxide/windows/x86_64-windows/{name} {host}",
                                 str(self.image)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.debugfs(f"write {host} /windows/c/windows/system32/{name}")

    def write_native(self, guest, source):
        self.assertTrue(source.is_file(), source)
        self.debugfs(f"write {source} {guest}")

    def run_validator(self, expected_version=WINE_VERSION, expected_profile="release"):
        return MODULE.check_image(self.image, expected_version, expected_profile)

    def test_complete_fixture_is_accepted(self):
        self.run_validator()

    def test_missing_html_engine_is_rejected(self):
        self.debugfs("rm /usr/local/share/oxide/windows-release/gecko")
        with self.assertRaisesRegex(MODULE.Failure, "gecko"):
            self.run_validator()

    def test_requested_debug_rejects_release_image(self):
        with self.assertRaises(MODULE.Failure):
            self.run_validator(expected_profile="debug")

    def test_package_profile_stamp_must_match_selection(self):
        self.debugfs("rm /usr/local/lib/oxide/windows-release/wine-profile")
        self.write("/usr/local/lib/oxide/windows-release/wine-profile", b"debug\n")
        with self.assertRaisesRegex(MODULE.Failure, "profile mismatch"):
            self.run_validator()

    def test_nls_alias_must_select_same_profile(self):
        self.debugfs("rm /usr/local/share/oxide/windows")
        self.debugfs("symlink /usr/local/share/oxide/windows windows-debug")
        with self.assertRaises(MODULE.Failure):
            self.run_validator()

    def test_real_ext4_fixture_passes_complete_validator(self):
        self.assertEqual(self.run_validator(), "payload: PASS")

    def test_cached_launchers_validate_profile_before_build_or_boot(self):
        subprocess.run(["cargo", "build", "--quiet", "-p", "xtask"], cwd=ROOT.parent, check=True)
        binary = ROOT.parent / "target/debug/xtask"
        (self.root / "tools/xtask").mkdir(parents=True)
        (self.root / "tools/windows-rootfs-payload-check.py").symlink_to(ROOT / "windows-rootfs-payload-check.py")
        disks = self.root / "target/builds/check"
        disks.mkdir(parents=True)
        (disks / "root-x86_64.img").symlink_to(self.image)
        env = dict(os.environ, CARGO_MANIFEST_DIR=str(self.root / "tools/xtask"),
                   OXIDE_WINE_PROFILE="debug", OXIDE_SKIP_ROOTFS="1")
        commands = [("image", "--arch", "x86_64", "--id", "check"),
                    ("grub", "--arch", "x86_64", "--id", "check", "--run-existing")]
        for args in commands:
            result = subprocess.run([str(binary), *args], cwd=self.root, env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 2)
            self.assertIn("expected windows-debug", result.stdout + result.stderr)
        env["OXIDE_WINE_PROFILE"] = "release"
        result = subprocess.run([str(binary), *commands[1]], cwd=self.root, env=env, capture_output=True, text=True, timeout=30)
        self.assertIn("payload: PASS", result.stdout)
        self.assertIn("prebuilt ISO not found", result.stderr)

    def test_real_ext4_fixture_rejects_a_wine_the_tree_does_not_build(self):
        with self.assertRaisesRegex(MODULE.Failure, "expected"):
            self.run_validator(expected_version="10.20")

    def test_real_ext4_fixture_rejects_a_catalog_blended_from_two_builds(self):
        name = MODULE.VERSIONED_MODULES[0]
        blob = (WINE_TREE / "x86_64-windows" / name).read_bytes()
        older = blob.replace(f"Wine {WINE_VERSION}".encode("utf-16-le"),
                             "Wine 10.20".encode("utf-16-le").ljust(len(f"Wine {WINE_VERSION}".encode("utf-16-le")), b"\0"))
        self.assertNotEqual(older, blob)
        self.debugfs(f"rm /usr/local/lib/oxide/windows/x86_64-windows/{name}")
        self.write(f"/usr/local/lib/oxide/windows/x86_64-windows/{name}", older)
        with self.assertRaisesRegex(MODULE.Failure, "blended"):
            self.run_validator()

    def test_real_ext4_fixture_rejects_a_stamp_no_module_backs(self):
        for name in MODULE.VERSIONED_MODULES:
            self.debugfs(f"rm /usr/local/lib/oxide/windows/x86_64-windows/{name}")
        with self.assertRaisesRegex(MODULE.Failure, "unbacked"):
            self.run_validator()

    def test_real_ext4_fixture_rejects_the_retired_binfmt_rule(self):
        self.debugfs("mkdir /usr/lib/binfmt.d")
        self.write("/usr/lib/binfmt.d/oxide-windows.conf", b":windows:M::MZ::/usr/local/bin/windows-exec:\n")
        with self.assertRaisesRegex(MODULE.Failure, "retired launcher path"):
            self.run_validator()

    def test_real_ext4_fixture_rejects_a_non_executable_program(self):
        self.debugfs("sif /windows/c/windows/system32/notepad.exe mode 0100644")
        with self.assertRaisesRegex(MODULE.Failure, "not executable"):
            self.run_validator()

    def test_real_ext4_fixture_rejects_missing_compositor(self):
        self.debugfs("unlink /usr/local/bin/windows-compositor")
        with self.assertRaisesRegex(MODULE.Failure, "windows-compositor"):
            self.run_validator()

    def test_real_ext4_fixture_rejects_wrong_symlink_target(self):
        self.debugfs("unlink /usr/lib64/wine/x86_64-windows")
        self.debugfs("symlink /usr/lib64/wine/x86_64-windows /tmp/not-the-catalog")
        with self.assertRaisesRegex(MODULE.Failure, "target"):
            self.run_validator()

    def test_real_ext4_fixture_rejects_a_missing_dos_system_directory(self):
        self.debugfs("unlink /windows/c/windows/system32")
        with self.assertRaisesRegex(MODULE.Failure, "/windows/c/windows/system32 is absent"):
            self.run_validator()

    def test_real_ext4_fixture_rejects_a_system_directory_linked_to_the_runtime(self):
        self.debugfs("unlink /windows/c/windows/system32")
        self.debugfs("symlink /windows/c/windows/system32 /usr/local/lib/oxide/windows/x86_64-windows")
        with self.assertRaisesRegex(MODULE.Failure, "system32 is not a directory"):
            self.run_validator()

    def test_real_ext4_fixture_rejects_an_account_owned_system_directory(self):
        self.debugfs("sif /windows/c/windows/system32 uid 1000")
        with self.assertRaisesRegex(MODULE.Failure, "not root-owned"):
            self.run_validator()

    def test_real_ext4_fixture_rejects_a_system_directory_without_the_administrators_grant(self):
        self.debugfs("sif /windows/c/windows/system32 mode 040755")
        with self.assertRaisesRegex(MODULE.Failure, "not root-owned group 10 mode 03775"):
            self.run_validator()

    def test_real_ext4_fixture_rejects_a_system_directory_missing_a_runtime_module_copy(self):
        self.debugfs("unlink /windows/c/windows/system32/user32.dll")
        with self.assertRaisesRegex(MODULE.Failure, "resolves no user32.dll"):
            self.run_validator()

    def test_real_ext4_fixture_rejects_a_dos_drive_z_that_is_not_the_unix_root(self):
        self.debugfs("unlink /windows/z")
        self.debugfs("symlink /windows/z /usr")
        with self.assertRaisesRegex(MODULE.Failure, "/windows/z"):
            self.run_validator()

    def test_real_ext4_fixture_rejects_a_system_directory_without_runtime_modules(self):
        self.debugfs("unlink /windows/c/windows/system32/imm32.dll")
        with self.assertRaisesRegex(MODULE.Failure, "imm32.dll"):
            self.run_validator()

    def test_real_ext4_fixture_rejects_a_guest_catalog_without_the_runtime_module(self):
        # The kernel hands the process over to this module: it maps it and the
        # executable and enters the module's own initialization thunk. Without
        # it there is nothing to hand over to, and the launch has no loader.
        self.debugfs("unlink /usr/local/lib/oxide/windows/x86_64-windows/ntdll.dll")
        with self.assertRaisesRegex(MODULE.Failure, "ntdll.dll"):
            self.run_validator()

    def test_real_ext4_fixture_rejects_non_elf_native_copy(self):
        self.debugfs("unlink /usr/local/lib/oxide/windows/x86_64-unix/win32u.so")
        self.write("/usr/local/lib/oxide/windows/x86_64-unix/win32u.so", b"not an ELF")
        with self.assertRaisesRegex(MODULE.Failure, "ELF"):
            self.run_validator()


if __name__ == "__main__":
    unittest.main()
