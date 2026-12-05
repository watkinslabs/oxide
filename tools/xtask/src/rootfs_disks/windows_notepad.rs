//! Image-owned x86_64 Windows runtime staging for the Notepad smoke.

use std::fs;
use std::path::{Path, PathBuf};

use super::{dbg, dbg_ignore, probe_cargo, probe_cargo_bin};
mod apps;
mod catalog;
mod machine;
mod payload;
mod profile;
mod system32;
pub(crate) use payload::verify_cached_windows;

use catalog::{UNIXLIB_DIR, WINDOWS_DIR};

const IMAGE_ROOT: &str = "/usr/local/lib/oxide/windows";
const WINE_COMPAT_WINDOWS_DIR: &str = "/usr/lib/wine/x86_64-windows";
const WINE64_COMPAT_WINDOWS_DIR: &str = "/usr/lib64/wine/x86_64-windows";
const NLS_PATH: &str = "/usr/local/share/oxide/windows/nls/locale.nls";
const CONFIG_PATH: &str = "/etc/oxide/windows-runtime.conf";
const DESKTOP_DIR: &str = "/usr/share/applications";
const MIMEAPPS_PATH: &str = "/etc/xdg/mimeapps.list";
/// The launch wrapper, under the name binfmt_misc runs for a Windows binary.
const EXEC_INTERPRETER: &str = "/usr/local/bin/windows-exec";
/// systemd-binfmt registers every line of this file at boot.
const BINFMT_CONF: &str = "/usr/lib/binfmt.d/oxide-windows.conf";
/// A DOS/PE image starts `MZ`; a bare PE image starts `PE`. Each runs the
/// launch wrapper with the binary's path, as a Wine install registers its
/// loader.
const BINFMT_RULES: &str = ":windows:M::MZ::/usr/local/bin/windows-exec:\n:windowsPE:M::PE::/usr/local/bin/windows-exec:\n";
// The native DOS drive namespace. A drive letter directory under the DOS root
// is the drive, exactly as a prefix `dosdevices` entry is: `c` is the system
// drive whose `windows/system32` is the machine directory (`system32.rs`), and
// `z` is the link to the Unix root. Nothing maps a drive letter in code.
const DOS_ROOT: &str = "/windows";
const DOS_DRIVE_C: &str = "/windows/c";
const DOS_C_WINDOWS: &str = "/windows/c/windows";
const DOS_DRIVE_Z: &str = "/windows/z";
const UNIX_ROOT: &str = "/";
/// The image path the launch script names, which only its test reads back.
#[cfg(test)]
const IMAGE_WINDOWS_PATH: &str = r"C:\windows\system32\notepad.exe";
const REGISTRY_DB: &str = "/var/lib/oxide/registry.db";
const REGISTRY_SOCKET: &str = "/run/oxide/registry.sock";
/// An empty database in the registry service's current format (`31ac§1`).
const EMPTY_REGISTRY: &[u8] = b"OXREG\0\x03\0\0\0\0\0";

/// Stage the complete 64-bit launcher boundary into the boot root image.
/// # C: O(cargo + Wine catalog files + debugfs writes)
pub(super) fn inject(root_img: &Path, arch: &str) -> Result<(), u8> {
    if arch != "x86_64" { eprintln!("xtask rootfs: Windows runtime staging requires x86_64, got {arch}"); return Err(2); }
    // The Windows runtime is installed by the image compose from the
    // `oxide-wine` package this tree builds. Staging owns the launch
    // boundary around it and copies no Windows module from the build host.
    let wine = catalog::verify(root_img)?;
    let launcher = probe_cargo("x86_64", "windows-runtime")?;
    let compositor = probe_cargo("x86_64", "windows-compositor")?;
    let registryd = probe_cargo_bin("x86_64", "windows-registry", "registryd")?;
    let profile_creator = probe_cargo_bin("x86_64", "windows-runtime", "windows-profile")?;
    let machine_setup = probe_cargo_bin("x86_64", "windows-runtime", "windows-setup")?;
    verify_elf_dependencies(root_img, &[&launcher, &compositor, &registryd, &profile_creator, &machine_setup])?;
    let wrapper = write_wrapper()?;
    let config = write_config(&wine.profile)?;
    let desktops = write_desktop_entries()?;
    let mimeapps = write_mimeapps()?;
    let registry_db = write_registry_seed()?;
    let binfmt = write_binfmt_rules()?;
    let selected_root=format!("{IMAGE_ROOT}-{}",wine.profile);
    for dir in ["/usr/share/applications", "/etc/xdg", "/etc/oxide", "/var/lib/oxide", DOS_ROOT, DOS_DRIVE_C, DOS_C_WINDOWS, "/usr/lib/wine", "/usr/lib64/wine", format!("{selected_root}/dxvk").as_str(), format!("{selected_root}/vkd3d-proton").as_str(), format!("{selected_root}/faudio").as_str()] { mkdir(root_img, dir)?; }
    profile::stage(root_img, &profile_creator)?;
    machine::stage(root_img, &machine_setup)?;
    stage_file(root_img, &launcher, "/usr/local/bin/windows-runtime", "launcher", "0100755")?;
    stage_file(root_img, &compositor, "/usr/local/bin/windows-compositor", "GNOME Windows bridge", "0100755")?;
    stage_file(root_img, &registryd, "/usr/local/bin/registryd", "registryd", "0100755")?;
    stage_file(root_img, &wrapper, "/usr/local/bin/windows-notepad-smoke", "wrapper", "0100755")?;
    // A raw exec of a Windows binary reaches the same wrapper through
    // binfmt_misc: the image registers it as the format's interpreter.
    let _ = dbg(root_img, &format!("rm {EXEC_INTERPRETER}"));
    dbg(root_img, &format!("symlink {EXEC_INTERPRETER} /usr/local/bin/windows-notepad-smoke"))?;
    mkdir(root_img, "/usr/lib/binfmt.d")?;
    stage_file(root_img, &binfmt, BINFMT_CONF, "binfmt_misc registration", "0100644")?;
    for (desktop, name) in &desktops { stage_file(root_img, desktop, &format!("{DESKTOP_DIR}/{name}"), "desktop entry", "0100644")?; }
    // Third-party programs install on the C drive; each listed program's
    // entry is staged only once its install is verified on the image.
    let installed = apps::stage(root_img)?;
    for (desktop, name) in &installed { stage_file(root_img, desktop, &format!("{DESKTOP_DIR}/{name}"), "application desktop entry", "0100644")?; }
    stage_file(root_img, &mimeapps, MIMEAPPS_PATH, "Windows executable MIME association", "0100644")?;
    stage_file(root_img, &config, CONFIG_PATH, "configuration", "0100644")?;
    stage_file(root_img, &registry_db, REGISTRY_DB, "registry seed", "0100644")?;
    // Preserve the Oxide-owned catalog as the source of truth while exposing
    // the conventional Wine lookup path inside the generated image.
    let _ = dbg(root_img, &format!("rm {WINE_COMPAT_WINDOWS_DIR}"));
    dbg(root_img, &format!("symlink {WINE_COMPAT_WINDOWS_DIR} {WINDOWS_DIR}"))?;
    let _ = dbg(root_img, &format!("rm {WINE64_COMPAT_WINDOWS_DIR}"));
    dbg(root_img, &format!("symlink {WINE64_COMPAT_WINDOWS_DIR} {WINDOWS_DIR}"))?;
    // system32 is machine state, not a view of the runtime directory: setup
    // rewrites runtime-marked files there, which through a link would rewrite
    // the shared runtime modules. Each copy loads as the runtime module of its
    // name (31x§2, 31p§3), so a copy cannot disagree with the runtime.
    let system32_modules = system32::stage(root_img)?;
    let _ = dbg(root_img, &format!("rm {DOS_DRIVE_Z}"));
    dbg(root_img, &format!("symlink {DOS_DRIVE_Z} {UNIX_ROOT}"))?;
    // The runtime module stays. The kernel maps it and the executable and then
    // enters the module's own initialisation, which is what loads every other
    // module, so the guest catalog must carry the real image rather than the
    // kernel's export page. `payload::verify` refuses an image without it.
    payload::verify(root_img, &wine.version, &wine.profile)?;
    eprintln!("xtask rootfs: staged Windows runtime image boundary wine={} profile={} build={} PE_DLLS={} UNIXLIBS={} SYSTEM32={} root={}", wine.version, wine.profile, wine.build_id, wine.modules, wine.unixlibs, system32_modules, root_img.display());
    Ok(())
}

fn require_file(path: &Path, label: &str) -> Result<(), u8> { if path.is_file() && fs::metadata(path).map(|m| m.len() > 0).unwrap_or(false) { Ok(()) } else { eprintln!("xtask rootfs: {label} missing or empty at {}", path.display()); Err(2) } }
fn stage_file(image: &Path, source: &Path, destination: &str, label: &str, mode: &str) -> Result<(), u8> { require_file(source, label)?; let _ = dbg(image, &format!("rm {destination}")); dbg(image, &format!("write {} {destination}", source.display()))?; dbg(image, &format!("sif {destination} mode {mode}")) }
fn mkdir(image: &Path, path: &str) -> Result<(), u8> {
    // debugfs returns success for `stat` even when it prints "File not found",
    // so a stat-first existence test silently skipped every missing parent.
    // mkdir is idempotent for this staging boundary: tolerate EEXIST and let
    // the ordered list above establish each parent before its children.
    dbg_ignore(image, &format!("mkdir {path}"));
    Ok(())
}

fn verify_elf_dependencies(image: &Path, roots: &[&PathBuf]) -> Result<(), u8> {
    let temporary = Path::new("target/smoke");
    fs::create_dir_all(temporary).map_err(|_| 1u8)?;
    let mut command = std::process::Command::new("python3");
    command.arg("tools/windows-rootfs-elf-check.py").arg("--image").arg(image)
        .arg("--temp-dir").arg(temporary);
    for root in roots { command.arg("--elf").arg(root); }
    match command.status() {
        Ok(status) if status.success() => Ok(()),
        _ => { eprintln!("xtask rootfs: Windows runtime ELF dependency gate failed before staging"); Err(2) }
    }
}

fn write_wrapper() -> Result<PathBuf, u8> { let path = PathBuf::from("target/smoke/windows-notepad-smoke"); fs::create_dir_all(path.parent().unwrap()).map_err(|_| 1u8)?; fs::write(&path, wrapper_script()).map_err(|_| 1u8)?; Ok(path) }
/// `(file name, entry)`: one desktop entry per shipped program the desktop
/// offers, each launching the one wrapper with the program's Windows path
/// (Notepad is the wrapper's default). A quoted Exec argument carries each
/// literal backslash as four (desktop entry string escape, then quoting).
const DESKTOP_ENTRIES: &[(&str, &str)] = &[
    ("oxide-notepad.desktop", "[Desktop Entry]\nType=Application\nName=Oxide Notepad\nComment=Run the staged Windows Notepad through the Oxide NT runtime\nExec=/usr/local/bin/windows-notepad-smoke\nTerminal=false\nCategories=Utility;TextEditor;\nMimeType=application/x-ms-dos-executable;application/x-msdownload;\n"),
    ("oxide-wordpad.desktop", r#"[Desktop Entry]
Type=Application
Name=Oxide WordPad
Comment=Run the staged Windows WordPad through the Oxide NT runtime
Exec=/usr/local/bin/windows-notepad-smoke "C:\\\\Program Files\\\\Windows NT\\\\Accessories\\\\wordpad.exe"
Terminal=false
Categories=Office;WordProcessor;
"#),
    ("oxide-winemine.desktop", r#"[Desktop Entry]
Type=Application
Name=Oxide Minesweeper
Comment=Play the staged Windows Minesweeper through the Oxide NT runtime
Exec=/usr/local/bin/windows-notepad-smoke "C:\\\\windows\\\\system32\\\\winemine.exe"
Terminal=false
Categories=Game;LogicGame;
"#),
    ("oxide-regedit.desktop", r#"[Desktop Entry]
Type=Application
Name=Oxide Registry Editor
Comment=Browse the Windows registry through the Oxide NT runtime
Exec=/usr/local/bin/windows-notepad-smoke "C:\\\\windows\\\\regedit.exe"
Terminal=false
Categories=System;
"#),
    ("oxide-winecfg.desktop", r#"[Desktop Entry]
Type=Application
Name=Oxide Wine Configuration
Comment=Configure the Windows runtime through the Oxide NT runtime
Exec=/usr/local/bin/windows-notepad-smoke "C:\\\\windows\\\\system32\\\\winecfg.exe"
Terminal=false
Categories=Settings;System;
"#),
    ("oxide-winefile.desktop", r#"[Desktop Entry]
Type=Application
Name=Oxide File Manager
Comment=Browse files with the staged Windows file manager through the Oxide NT runtime
Exec=/usr/local/bin/windows-notepad-smoke "C:\\\\windows\\\\system32\\\\winefile.exe"
Terminal=false
Categories=System;FileManager;
"#),
    ("oxide-taskmgr.desktop", r#"[Desktop Entry]
Type=Application
Name=Oxide Task Manager
Comment=Show Windows processes and performance through the Oxide NT runtime
Exec=/usr/local/bin/windows-notepad-smoke "C:\\\\windows\\\\system32\\\\taskmgr.exe"
Terminal=false
Categories=System;Monitor;
"#),
];
fn write_desktop_entries() -> Result<Vec<(PathBuf, &'static str)>, u8> {
    fs::create_dir_all("target/smoke").map_err(|_| 1u8)?;
    DESKTOP_ENTRIES.iter().map(|(name, text)| { let path = PathBuf::from("target/smoke").join(name); fs::write(&path, text).map_err(|_| 1u8)?; Ok((path, *name)) }).collect()
}
fn write_mimeapps() -> Result<PathBuf, u8> { let path = PathBuf::from("target/smoke/mimeapps.list"); fs::create_dir_all(path.parent().unwrap()).map_err(|_| 1u8)?; fs::write(&path, b"[Default Applications]\napplication/x-ms-dos-executable=oxide-notepad.desktop\napplication/x-msdownload=oxide-notepad.desktop\n").map_err(|_| 1u8)?; Ok(path) }
fn write_config(profile: &str) -> Result<PathBuf, u8> { let path = PathBuf::from("target/smoke/windows-runtime.conf"); fs::create_dir_all(path.parent().unwrap()).map_err(|_| 1u8)?; fs::write(&path, format!("OXIDE_WINE_PROFILE={profile}\nOXIDE_WINDOWS_CONFIG_DIR={}\nOXIDE_WINDOWS_RUNTIME={IMAGE_ROOT}\nOXIDE_WINDOWS_DLL_CATALOG={WINDOWS_DIR}\nOXIDE_WINDOWS_UNIXLIB={UNIXLIB_DIR}\nOXIDE_WINDOWS_NLS={NLS_PATH}\nOXIDE_WINDOWS_REGISTRY_SOCKET={REGISTRY_SOCKET}\nOXIDE_WINDOWS_REGISTRY_DATABASE={REGISTRY_DB}\nOXIDE_WINDOWS_DXVK={IMAGE_ROOT}/dxvk\nOXIDE_WINDOWS_VKD3D={IMAGE_ROOT}/vkd3d-proton\nOXIDE_WINDOWS_FAUDIO={IMAGE_ROOT}/faudio\nOXIDE_WINDOWS_DOS_ROOT={DOS_ROOT}\n", machine::CONFIG_DIR)).map_err(|_| 1u8)?; Ok(path) }
fn write_binfmt_rules() -> Result<PathBuf, u8> { let path = PathBuf::from("target/smoke/oxide-windows.binfmt"); fs::create_dir_all(path.parent().unwrap()).map_err(|_| 1u8)?; fs::write(&path, BINFMT_RULES).map_err(|_| 1u8)?; Ok(path) }
fn write_registry_seed() -> Result<PathBuf, u8> { let path = PathBuf::from("target/smoke/oxide-registry.empty"); fs::create_dir_all(path.parent().unwrap()).map_err(|_| 1u8)?; fs::write(&path, EMPTY_REGISTRY).map_err(|_| 1u8)?; Ok(path) }

fn wrapper_script() -> &'static [u8] {
    br#"#!/bin/sh
set -eu
. /etc/oxide/windows-runtime.conf
case "${OXIDE_WINE_PROFILE:-}" in
    release|debug) ;;
    *) printf '[WINDOWS-NOTEPAD] invalid Wine profile\n'; exit 11 ;;
esac
if [ "$(cat "$OXIDE_WINDOWS_RUNTIME/wine-profile")" != "$OXIDE_WINE_PROFILE" ]; then
    printf '[WINDOWS-NOTEPAD] Wine profile mismatch\n'
    exit 11
fi
printf '[WINDOWS-NOTEPAD] wine-profile=%s\n' "$OXIDE_WINE_PROFILE"
# The one argument is the Windows path of a shipped program; Notepad when
# absent. Every shipped program is a runtime catalog module, so the mapped
# image is the catalog file of that name, exactly as Notepad's system32 path
# maps the catalog's notepad.exe. The command line quotes a path holding a
# space, as a shell launch does, so argv[0] is the whole path.
default_program='C:\windows\system32\notepad.exe'
program=${1:-$default_program}
if [ "$#" -gt 0 ]; then shift; fi
# A Unix path is what binfmt_misc hands this wrapper for a raw exec of a
# Windows binary: the file runs from where it lies, named by the DOS drive
# whose directory holds it, else through Z:, the link to the Unix root.
image_path=
case "$program" in
    [A-Za-z]:\\*) ;;
    *)
        if [ -f "$program" ]; then
            image_path=$(realpath "$program")
            windows_path=
            for drive_dir in "$OXIDE_WINDOWS_DOS_ROOT"/?; do
                letter=${drive_dir##*/}
                if [ ! -d "$drive_dir" ] || [ "$letter" = z ]; then continue; fi
                base=$(realpath "$drive_dir")
                case "$image_path" in
                    "$base"/*) windows_path="$(printf '%s' "$letter" | tr a-z A-Z):\\$(printf '%s' "${image_path#"$base"/}" | tr / '\\')"; break ;;
                esac
            done
            if [ -z "$windows_path" ]; then windows_path="Z:$(printf '%s' "$image_path" | tr / '\\')"; fi
            program=$windows_path
        fi ;;
esac
image="${program##*\\}"
case "$program" in *" "*) command_line="\"$program\"" ;; *) command_line=$program ;; esac
# The binary's own arguments follow its name, each quoted when it holds a space.
for argument in "$@"; do
    case "$argument" in *" "*) command_line="$command_line \"$argument\"" ;; *) command_line="$command_line $argument" ;; esac
done
# A program installed on its DOS drive maps that drive's file, as opening the
# Windows path does: the drive letter directory under the DOS root, then the
# path's components. Only a program absent from every drive is a catalog module.
if [ -z "$image_path" ]; then
case "$program" in
    [A-Za-z]:\\*)
        drive=$(printf '%s' "${program%%:*}" | tr 'A-Z' 'a-z')
        drive_file="$OXIDE_WINDOWS_DOS_ROOT/$drive/$(printf '%s' "${program#?:\\}" | tr '\\' /)"
        if [ -f "$drive_file" ]; then image_path=$drive_file; fi ;;
esac
fi
if [ -z "$image_path" ]; then
    if [ -z "$image" ] || [ ! -f "$OXIDE_WINDOWS_DLL_CATALOG/$image" ]; then
        printf '[WINDOWS-NOTEPAD] runtime-exit status=13 program-not-shipped program=%s\n' "$program"
        exit 13
    fi
    image_path="$OXIDE_WINDOWS_DLL_CATALOG/$image"
fi
# The configuration supplies image-owned read-only inputs. The per-user prefix,
# database and socket come from the runtime itself, which owns that policy: a
# normal user cannot write the root-owned defaults, and duplicating the
# selection in shell would be a second source of truth for it.
# A failed selection must stop the launch. Substituting straight into eval
# would discard its exit status and leave the root-owned configuration
# defaults in place, which is how a normal user reached /run/oxide at all.
# The compositor bridge needs the session's X display. gnome-shell creates
# that display after it starts, so its own environment never carries DISPLAY
# and neither does anything launched from a copy of it. A systemd user session
# publishes session-wide variables to the user manager for exactly this reason,
# so they are imported from there rather than guessed.
for name in DISPLAY XAUTHORITY DBUS_SESSION_BUS_ADDRESS; do
    eval "value=\${$name:-}"
    if [ -z "$value" ]; then
        value=$(systemctl --user show-environment 2>/dev/null | sed -n "s/^$name=//p" | head -1)
        if [ -n "$value" ]; then eval "export $name=\$value"; fi
    fi
done
if [ -z "${DISPLAY:-}" ]; then
    printf '[WINDOWS-NOTEPAD] runtime-exit status=12 no-session-display\n'
    exit 12
fi
user_paths=$(/usr/local/bin/windows-runtime --user-paths) || exit 11
eval "$user_paths"
export OXIDE_WINDOWS_REGISTRY_DATABASE OXIDE_WINDOWS_REGISTRY_SOCKET
# Every account names the machine configuration directory: machine setup
# (root) installed it, and the account's session setup cannot rewrite its
# install record, so no launch installs with account authority.
# One shared service per user database. The daemon takes the database lock
# before it touches the socket and exits successfully when another service
# already holds it, so starting it here can neither unlink a live endpoint nor
# produce a second owner. It is deliberately not killed on exit: the service
# outlives any one application, exactly as other per-user session services do.
/usr/local/bin/registryd "$OXIDE_WINDOWS_REGISTRY_SOCKET" "$OXIDE_WINDOWS_REGISTRY_DATABASE" >>"$(dirname "$OXIDE_WINDOWS_REGISTRY_SOCKET")/registryd.log" 2>&1 &
for attempt in $(seq 1 100); do
    [ -S "$OXIDE_WINDOWS_REGISTRY_SOCKET" ] && break
    sleep 0.1
done
[ -S "$OXIDE_WINDOWS_REGISTRY_SOCKET" ] || exit 10
# A launch from the desktop sends its diagnostics to the session, where they
# are invisible to anyone debugging the guest: two failures were narrowed only
# because a scripted run happened to put the same output on the console. Keep a
# copy beside the runtime state, and still write to stderr so a scripted run is
# unchanged. The fifo is used rather than a pipeline so the launch's own exit
# status is preserved.
# The runtime state directory is a tmpfs that does not survive the guest, so
# the log goes beside the account's registry database, which does. The launch writes its stderr
# there, and a follower copies the file to the real stderr *while the launch
# runs*: an acceptance run stops the guest with Notepad still up, so a replay
# that only happens once the launch returns never happens at all, and the
# bridge's own diagnostics -- the whole reason this capture exists -- were
# absent from every console log. The follower is used rather than a pipeline
# so the launch's own exit status is preserved.
oxide_log="$(dirname "$OXIDE_WINDOWS_REGISTRY_DATABASE")/windows-launch-$OXIDE_WINE_PROFILE-$$.log"
: > "$oxide_log" 2>/dev/null || oxide_log=/dev/null
printf '[WINDOWS-NOTEPAD] launcher=%s wine-profile=%s program=%s log=%s\n' "$$" "$OXIDE_WINE_PROFILE" "$program" "$oxide_log"
follower=""
if [ "$oxide_log" != /dev/null ]; then tail -n +1 -f "$oxide_log" >&2 & follower=$!; fi
status=0
/usr/local/bin/windows-runtime --launch "$image_path" "$program" "$command_line" x86_64 "$OXIDE_WINDOWS_CONFIG_DIR" "$OXIDE_WINDOWS_RUNTIME" "$OXIDE_WINDOWS_DLL_CATALOG" "$OXIDE_WINDOWS_UNIXLIB" "$OXIDE_WINDOWS_NLS" "$OXIDE_WINDOWS_REGISTRY_SOCKET" "$OXIDE_WINDOWS_REGISTRY_DATABASE" 2>"$oxide_log" || status=$?
if [ -n "$follower" ]; then
    # Let the follower drain what the launch wrote last, then stop it.
    sleep 1
    kill "$follower" 2>/dev/null || true
    wait "$follower" 2>/dev/null || true
else
    cat "$oxide_log" >&2 2>/dev/null || true
fi
printf '[WINDOWS-NOTEPAD] runtime-exit status=%s\n' "$status"
exit "$status"
"#
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn configuration_and_wrapper_use_only_image_owned_paths() {
        let config = String::from_utf8(fs::read(write_config("release").unwrap()).unwrap()).unwrap(); assert!(config.contains(WINDOWS_DIR)); assert!(config.contains(&format!("OXIDE_WINDOWS_DOS_ROOT={DOS_ROOT}\n"))); assert!(!config.contains("/usr/lib64/wine"));
        let script = std::str::from_utf8(wrapper_script()).unwrap(); assert!(script.contains(". /etc/oxide/windows-runtime.conf")); assert!(!script.contains("mount -t 9p")); assert!(script.contains("/usr/local/bin/windows-runtime --launch")); assert!(script.contains("[WINDOWS-NOTEPAD] runtime-exit status=")); let _ = fs::remove_file("target/smoke/windows-runtime.conf");
        // A normal user owns none of the root defaults, so the wrapper must
        // take its writable paths from the runtime's own selection.
        assert!(script.contains("windows-runtime --user-paths"), "wrapper must consume per-user path selection");
        // Every account launches against the machine configuration directory
        // machine setup installed; a per-account prefix is a second install.
        assert!(config.contains(&format!("OXIDE_WINDOWS_CONFIG_DIR={}\n", machine::CONFIG_DIR)));
        assert!(script.contains(r#"x86_64 "$OXIDE_WINDOWS_CONFIG_DIR" "$OXIDE_WINDOWS_RUNTIME""#), "launch names the machine configuration directory");
        assert!(!script.contains("OXIDE_WINDOWS_PREFIX") && !config.contains("windows-prefix"), "no per-account prefix remains");
        // Removing a live endpoint or killing the service on one application's
        // exit is what made a second Windows application fail; neither may return.
        assert!(!script.contains("rm -f \"$OXIDE_WINDOWS_REGISTRY_SOCKET\""), "wrapper must not unlink a possibly live socket");
        assert!(!script.contains("kill $registryd_pid"), "wrapper must not kill the shared service");
        assert!(!script.contains("mkdir -p /run/oxide"), "wrapper must not require root-owned runtime directories");
        // Substituting straight into eval discards the selector's exit status,
        // which silently left the root-owned configuration defaults in place.
        assert!(script.contains("|| exit 11"), "a failed path selection must stop the launch");
        // gnome-shell creates the X display after it starts, so its own
        // environment never carries DISPLAY: the session publishes it to the
        // user manager, and that is where it must come from.
        assert!(script.contains("systemctl --user show-environment"), "wrapper must import the session display");
        assert!(script.contains("no-session-display"), "a session with no display must say so, not fail obscurely");
        // A desktop launch sends diagnostics to the session where nobody can
        // read them; the failures so far were narrowed only from a console run.
        assert!(script.contains("windows-launch-$OXIDE_WINE_PROFILE-$$.log"), "a desktop launch must leave its diagnostics on disk");
        assert!(!script.contains("mkfifo"), "the fifo capture lost the bridge child's output");
        assert!(!script.contains("eval \"$(/usr/local/bin/windows-runtime"), "path selection status must not be discarded");
        // The application directory the loader searches comes from this image
        // path. Naming the drive root left every runtime module lookup outside
        // the launch-time catalog with nowhere on the image to resolve.
        assert!(script.contains(&format!("default_program='{IMAGE_WINDOWS_PATH}'")), "Notepad's system-directory image path stays the default");
        assert!(script.contains(r#"--launch "$image_path" "$program" "$command_line" x86_64"#), "launch names the selected program");
    }
    /// Runs the wrapper's own program selection under each shell that may be
    /// `/bin/sh`: Notepad by default, a path with spaces quoted on the command
    /// line, a program installed on its DOS drive mapped from that drive's
    /// file, and a program on no drive and absent from the catalog refused.
    #[test]
    fn program_argument_selects_catalog_image_windows_path_and_command_line() {
        let script = std::str::from_utf8(wrapper_script()).unwrap();
        let start = script.find("default_program=").unwrap();
        let tail = "    image_path=\"$OXIDE_WINDOWS_DLL_CATALOG/$image\"\nfi\n";
        let end = start + script[start..].find(tail).unwrap() + tail.len();
        let shell = format!("{}printf '%s|%s|%s|%s' \"$image\" \"$program\" \"$command_line\" \"$image_path\"\n", &script[start..end]);
        let root = std::env::temp_dir().join(format!("oxide-program-select-{}", std::process::id()));
        let (catalog, dos) = (root.join("catalog"), root.join("dos"));
        fs::create_dir_all(&catalog).unwrap();
        for name in ["notepad.exe", "wordpad.exe"] { fs::write(catalog.join(name), b"MZ").unwrap(); }
        let installed = dos.join("c/Program Files/Notepad++");
        fs::create_dir_all(&installed).unwrap(); fs::write(installed.join("notepad++.exe"), b"MZ").unwrap();
        let wordpad = r"C:\Program Files\Windows NT\Accessories\wordpad.exe";
        let npp = r"c:\Program Files\Notepad++\notepad++.exe";
        let cat = |name: &str| catalog.join(name).display().to_string();
        for sh in ["sh", "dash", "bash"] {
            if std::process::Command::new(sh).arg("-c").arg("true").output().is_err() { continue; }
            let run = |args: &[&str]| { std::process::Command::new(sh).arg("-eu").arg("-c").arg(&shell).arg("select").args(args).env("OXIDE_WINDOWS_DLL_CATALOG", &catalog).env("OXIDE_WINDOWS_DOS_ROOT", &dos).output().unwrap() };
            let out = run(&[]); assert!(out.status.success(), "{sh}: {out:?}");
            assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("notepad.exe|{IMAGE_WINDOWS_PATH}|{IMAGE_WINDOWS_PATH}|{}", cat("notepad.exe")), "{sh}");
            let out = run(&[wordpad]); assert!(out.status.success(), "{sh}: {out:?}");
            assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("wordpad.exe|{wordpad}|\"{wordpad}\"|{}", cat("wordpad.exe")), "{sh}");
            let out = run(&[npp]); assert!(out.status.success(), "{sh}: {out:?}");
            assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("notepad++.exe|{npp}|\"{npp}\"|{}", installed.join("notepad++.exe").display()), "{sh}");
            // A Unix path, as binfmt_misc passes it, maps to the drive holding
            // the file, else to Z:; the binary's own arguments follow.
            let unix = installed.join("notepad++.exe").display().to_string();
            let out = run(&[&unix, "a b", "-x"]); assert!(out.status.success(), "{sh}: {out:?}");
            let windows = r"C:\Program Files\Notepad++\notepad++.exe";
            assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("notepad++.exe|{windows}|\"{windows}\" \"a b\" -x|{unix}"), "{sh}");
            let loose = catalog.join("wordpad.exe").display().to_string();
            let out = run(&[&loose]); assert!(out.status.success(), "{sh}: {out:?}");
            let z = format!("Z:{}", loose.replace('/', "\\"));
            assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("wordpad.exe|{z}|{z}|{loose}"), "{sh}");
            let out = run(&[r"C:\windows\system32\absent.exe"]);
            assert_eq!(out.status.code(), Some(13), "{sh}: {out:?}"); assert!(String::from_utf8_lossy(&out.stdout).contains("program-not-shipped"));
        }
        fs::remove_dir_all(root).unwrap();
    }
    /// Each desktop entry's Exec, unescaped as the desktop entry rules do
    /// (string escapes, then quoted-argument escapes), hands the wrapper the
    /// program's real install path.
    #[test]
    fn desktop_entries_launch_the_wrapper_with_each_programs_install_path() {
        // A backslash escapes only a backslash here; a lone one is malformed.
        let unescape = |text: &str| { let mut out = String::new(); let mut chars = text.chars(); while let Some(c) = chars.next() { if c == '\\' { assert_eq!(chars.next(), Some('\\'), "malformed escape in {text}"); } out.push(c); } out };
        let exec = |name: &str| { let (_, text) = DESKTOP_ENTRIES.iter().find(|(file, _)| *file == name).unwrap(); text.lines().find_map(|line| line.strip_prefix("Exec=")).unwrap().to_string() };
        assert_eq!(exec("oxide-notepad.desktop"), "/usr/local/bin/windows-notepad-smoke");
        // Each install path is where the reference setup places the program.
        for (file, path) in [("oxide-wordpad.desktop", r"C:\Program Files\Windows NT\Accessories\wordpad.exe"),
            ("oxide-winemine.desktop", r"C:\windows\system32\winemine.exe"), ("oxide-regedit.desktop", r"C:\windows\regedit.exe"),
            ("oxide-winecfg.desktop", r"C:\windows\system32\winecfg.exe"), ("oxide-winefile.desktop", r"C:\windows\system32\winefile.exe"),
            ("oxide-taskmgr.desktop", r"C:\windows\system32\taskmgr.exe")] {
            let exec = exec(file);
            let argument = exec.strip_prefix("/usr/local/bin/windows-notepad-smoke \"").and_then(|rest| rest.strip_suffix('"')).unwrap();
            assert_eq!(unescape(&unescape(argument)), path, "{file}");
        }
        assert_eq!(DESKTOP_ENTRIES.len(), 7, "every entry's launch path is checked");
    }
    #[test]
    fn separate_launchers_preserve_each_others_diagnostic_logs() {
        let script=std::str::from_utf8(wrapper_script()).unwrap();
        let start=script.find("oxide_log=").unwrap();
        let end=start+script[start..].find("follower=\"\"").unwrap();
        let shell=format!("program=fixture\n{}\nprintf '%s' \"$1\" >> \"$oxide_log\"\nprintf '%s\\n' \"$oxide_log\"\n",&script[start..end]);
        let prefix=std::env::temp_dir().join(format!("oxide-launch-logs-{}",std::process::id()));
        fs::create_dir_all(&prefix).unwrap();
        let database=prefix.join("registry.db");
        let launch=|text:&str|{
            let output=std::process::Command::new("sh").arg("-eu").arg("-c").arg(&shell).arg("log-fixture").arg(text)
                .env("OXIDE_WINDOWS_REGISTRY_DATABASE",&database).env("OXIDE_WINE_PROFILE","debug").output().unwrap();
            assert!(output.status.success(),"{:?}",output);
            PathBuf::from(String::from_utf8(output.stdout).unwrap().lines().last().unwrap())
        };
        let first=launch("first");let second=launch("second");
        assert_ne!(first,second,"a second launcher must not truncate or follow the first launcher's file");
        assert_eq!(fs::read_to_string(first).unwrap(),"first");assert_eq!(fs::read_to_string(second).unwrap(),"second");
        fs::remove_dir_all(prefix).unwrap();
    }
    #[test]
    fn registry_seed_is_versioned_and_not_executable() { assert_eq!(EMPTY_REGISTRY, b"OXREG\0\x03\0\0\0\0\0"); }
    /// Nothing in staging may read a Wine the build host installed: the
    /// image's own packaged tree is the only catalog. The conventional Wine
    /// lookup paths still appear as symlinks *inside* the image, so each is
    /// checked to be a guest symlink target and nothing else.
    #[test]
    fn staging_reads_no_host_wine_path_and_takes_no_wine_path_from_the_environment() {
        // The staging half only: this test names the forbidden paths itself.
        let source = include_str!("windows_notepad.rs").split("#[cfg(test)]").next().unwrap();
        for host in ["/usr/share/wine", "OXIDE_WINE_RUNTIME_ROOT", "OXIDE_WINE_NTDLL", "OXIDE_WINE_WIN32U", "OXIDE_WINE_NLS"] {
            assert!(!source.contains(host), "staging must not name {host}");
        }
        for guest in [WINE_COMPAT_WINDOWS_DIR, WINE64_COMPAT_WINDOWS_DIR] {
            let quoted = format!("\"{guest}\"");
            assert_eq!(source.matches(&quoted).count(), 1, "{guest} may only be the guest symlink constant");
        }
        assert!(!source.contains("var_os(\"OXIDE_WINE"), "no Wine path may enter through the environment");
    }
}
