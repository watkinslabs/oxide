//! An image build's machine-setup step (`31x§2`): after the kernel and the
//! boot ISO exist, a namespace root image carrying the Windows layout but no
//! completed setup receives the setup outputs. They come from the finalized
//! rootfs cache entry when an earlier build captured them, else from one
//! headless capture boot of a scratch copy of the image, injected into the
//! image and published beside the cache entry. The install record decides
//! completion: the image is set up when its record holds its `wine.inf`.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::{capture, record, units};

const ARCH: &str = "x86_64";
const SETUP_BIN: &str = "/usr/local/bin/windows-setup";
/// The set-up image beside a finalized cache entry's root image.
const CACHED_IMAGE: &str = "root-x86_64.windows-setup.img";
/// A capture that has not reported by then never will: a single-CPU setup
/// measured about five minutes.
const CAPTURE_DEADLINE: Duration = Duration::from_secs(45 * 60);
/// The guest powers itself off after reporting; past this it is stopped.
const POWEROFF_GRACE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_secs(2);
/// Launch settings that would attach the capture boot to something a person
/// or another harness is using; the capture boot is headless and private.
const UNSHARED_ENV: [&str; 8] = ["OXIDE_QEMU_UART_SOCK", "OXIDE_QEMU_QMP_SOCK", "OXIDE_QEMU_GDB", "OXIDE_QEMU_VNC",
    "OXIDE_QEMU_9P_SHARE_2", "OXIDE_QEMU_VIRTIOFS_SOCK", "OXIDE_QEMU_DINT", "OXIDE_QEMU_FULLSCREEN"];

fn debugfs(image: &Path, request: &str) -> Result<String, u8> {
    let output = Command::new("debugfs").args(["-R", request]).arg(image).stderr(Stdio::null()).output().map_err(|_| 1u8)?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn present(image: &Path, path: &str) -> Result<bool, u8> { Ok(debugfs(image, &format!("stat \"{path}\""))?.contains("Inode:")) }

/// `mtime: 0x<hex>:...` of a debugfs `stat`. # C: O(text)
fn stat_mtime(stat: &str) -> Option<u64> {
    let line = stat.lines().find(|line| line.trim_start().starts_with("mtime:"))?;
    let hex = line.trim_start().strip_prefix("mtime:")?.trim().strip_prefix("0x")?;
    u64::from_str_radix(hex.split(':').next()?.trim(), 16).ok()
}

/// Whether `image`'s install record holds its `wine.inf`. # C: O(debugfs)
fn set_up(image: &Path) -> Result<bool, u8> {
    let inf = debugfs(image, &format!("stat \"{}\"", winlayout::SETUP_INF))?;
    let Some(mtime) = stat_mtime(&inf) else { eprintln!("xtask windows-setup: no {} in {}", winlayout::SETUP_INF, image.display()); return Err(2) };
    let path = format!("{}/{}", winlayout::MACHINE_CONFIG_DIR, record::RECORD);
    let text = if present(image, &path)? { Some(debugfs(image, &format!("cat \"{path}\""))?) } else { None };
    Ok(record::current(text.as_deref(), mtime))
}

fn reflink(source: &Path, destination: &Path) -> Result<(), u8> {
    let temporary = destination.with_extension(format!("img.{}.tmp", std::process::id()));
    let status = Command::new("cp").args(["--reflink=auto", "--sparse=always"]).arg(source).arg(&temporary).status().map_err(|_| 1u8)?;
    if !status.success() { let _ = fs::remove_file(&temporary); return Err(1); }
    fs::rename(&temporary, destination).map_err(|_| { let _ = fs::remove_file(&temporary); 1u8 })
}

fn run_debugfs_script(image: &Path, script: &Path, log: &Path) -> Result<(), u8> {
    let log = fs::File::create(log).map_err(|_| 1u8)?;
    let status = Command::new("debugfs").args(["-w", "-f"]).arg(script).arg(image)
        .stdout(log.try_clone().map_err(|_| 1u8)?).stderr(log).status().map_err(|_| 1u8)?;
    if status.success() { Ok(()) } else { eprintln!("xtask windows-setup: debugfs failed on {}", image.display()); Err(1) }
}

/// Make the namespace root image set up. # C: O(image) once per cache entry
pub(crate) fn ensure(repo: &Path, id: Option<&str>, arch: &str, iso: &Path) -> Result<(), u8> {
    if arch != ARCH { return Ok(()); }
    let blobs = crate::buildns::blobs_dir(repo, id);
    let root = blobs.join(format!("root-{ARCH}.img"));
    if !present(&root, SETUP_BIN)? || set_up(&root)? { return Ok(()); }
    let cached = crate::rootfs_cache::entry_of(&blobs, ARCH).map(|entry| entry.join(CACHED_IMAGE));
    if let Some(cached) = cached.as_ref().filter(|cached| cached.is_file()) {
        reflink(cached, &root)?;
        if set_up(&root)? { eprintln!("xtask windows-setup: reusing set-up image {}", cached.display()); return Ok(()); }
        eprintln!("xtask windows-setup: cached {} is not set up; capturing again", cached.display());
        let _ = fs::remove_file(cached);
    }
    let started = Instant::now();
    let scratch_id = format!("{}-windows-setup", id.unwrap_or("default"));
    let archive = capture_boot(repo, &scratch_id, iso, &root)?;
    let scratch = crate::buildns::blobs_dir(repo, Some(&scratch_id));
    let (script, entries) = capture::plan(&archive, &scratch.join("contents")).map_err(|error| { eprintln!("xtask windows-setup: {}: {error}", archive.display()); 1u8 })?;
    let script_path = scratch.join("inject.debugfs");
    fs::write(&script_path, script).map_err(|_| 1u8)?;
    let staged = scratch.join(format!("root-{ARCH}.set-up.img"));
    reflink(&root, &staged)?;
    run_debugfs_script(&staged, &script_path, &scratch.join("inject.log"))?;
    if !set_up(&staged)? { eprintln!("xtask windows-setup: injected image has no current install record; see {}", scratch.display()); return Err(1); }
    if let Some(cached) = &cached { reflink(&staged, cached)?; }
    fs::rename(&staged, &root).map_err(|_| 1u8)?;
    eprintln!("xtask windows-setup: set up {} ({entries} entries, {:.0}s)", root.display(), started.elapsed().as_secs_f64());
    // The capture boot's console and changed-path list stay with the build.
    for (name, kept) in [("capture-boot.log", "windows-setup-capture.log"), (units::CHANGED, "windows-setup-changed-paths.txt"),
        (units::SETUP_JOURNAL, "windows-setup-journal.txt")] {
        let source = if name == "capture-boot.log" { scratch.join(name) } else { scratch.join("share").join(name) };
        let _ = fs::copy(source, blobs.join(kept));
    }
    let _ = fs::remove_dir_all(&scratch);
    Ok(())
}

fn stage_units(image: &Path, scratch: &Path) -> Result<(), u8> {
    let mut commands = String::from("mkdir /usr/local/libexec\n");
    for (name, text) in [(units::TARGET, units::target_text()), (units::SERVICE, units::service_text()), (units::MARK_SERVICE, units::mark_text())] {
        let host = scratch.join(name);
        fs::write(&host, text).map_err(|_| 1u8)?;
        commands.push_str(&format!("rm {dir}/{name}\nwrite {} {dir}/{name}\nsif {dir}/{name} mode 0100644\n", host.display(), dir = units::UNIT_DIR));
    }
    let host = scratch.join("capture-script");
    fs::write(&host, units::script_text()).map_err(|_| 1u8)?;
    commands.push_str(&format!("rm {path}\nwrite {} {path}\nsif {path} mode 0100755\n", host.display(), path = units::SCRIPT));
    commands.push_str(&format!("rm {link}\nsymlink {link} {}/{}\n", units::UNIT_DIR, units::TARGET, link = units::DEFAULT_TARGET));
    if let Ok(spec) = std::env::var(units::DEBUG_ENV) {
        let Some(text) = units::debug_dropin_text(&spec) else { eprintln!("xtask windows-setup: {} {spec:?} is not a channel spec", units::DEBUG_ENV); return Err(2) };
        let host = scratch.join(units::DEBUG_DROPIN);
        fs::write(&host, text).map_err(|_| 1u8)?;
        commands.push_str(&format!("mkdir {dir}\nrm {dir}/{name}\nwrite {} {dir}/{name}\nsif {dir}/{name} mode 0100644\n",
            host.display(), dir = units::DEBUG_DROPIN_DIR, name = units::DEBUG_DROPIN));
    }
    let list = scratch.join("units.debugfs");
    fs::write(&list, commands).map_err(|_| 1u8)?;
    run_debugfs_script(image, &list, &scratch.join("units.log"))
}

fn kill_pidfile(pidfile: &Path) {
    if let Ok(pid) = fs::read_to_string(pidfile) { let _ = Command::new("kill").arg(pid.trim()).status(); }
}

/// Boot a scratch copy of `root` headless to the capture target; the archive
/// it leaves on the share. # C: O(setup runtime)
fn capture_boot(repo: &Path, scratch_id: &str, iso: &Path, root: &Path) -> Result<PathBuf, u8> {
    crate::buildns::validate(scratch_id)?;
    let scratch = crate::buildns::blobs_dir(repo, Some(scratch_id));
    let _ = fs::remove_dir_all(&scratch);
    let share = scratch.join("share");
    fs::create_dir_all(&share).map_err(|_| 1u8)?;
    let image = scratch.join(format!("root-{ARCH}.img"));
    reflink(root, &image)?;
    reflink(&root.with_file_name(format!("home-{ARCH}.img")), &scratch.join(format!("home-{ARCH}.img")))?;
    fs::copy(iso, crate::buildns::iso_path(repo, Some(scratch_id), ARCH)).map_err(|_| 1u8)?;
    stage_units(&image, &scratch)?;
    let log = scratch.join("capture-boot.log");
    let output = fs::File::create(&log).map_err(|_| 1u8)?;
    let exe = std::env::current_exe().map_err(|_| 1u8)?;
    let mut command = capture_command(&exe, repo, scratch_id, &share);
    command.stdin(Stdio::null()).stdout(output.try_clone().map_err(|_| 1u8)?).stderr(output);
    eprintln!("xtask windows-setup: capture boot {scratch_id} (log {})", log.display());
    let mut child = command.spawn().map_err(|_| 1u8)?;
    let pidfile = crate::buildns::qemu_pidfile(repo, Some(scratch_id), ARCH);
    let started = Instant::now();
    let mut reported: Option<Instant> = None;
    let done = share.join(units::DONE);
    loop {
        if child.try_wait().map_err(|_| 1u8)?.is_some() { break; }
        if reported.is_none() && done.is_file() { reported = Some(Instant::now()); }
        let overdue = reported.map_or(started.elapsed() > CAPTURE_DEADLINE, |at| at.elapsed() > POWEROFF_GRACE);
        if overdue { kill_pidfile(&pidfile); let _ = child.wait(); break; }
        std::thread::sleep(POLL);
    }
    let status = fs::read_to_string(&done).unwrap_or_default();
    if status.trim() != units::DONE_OK {
        eprintln!("xtask windows-setup: capture boot reported {:?} after {:.0}s; see {}", status.trim(), started.elapsed().as_secs_f64(), log.display());
        return Err(1);
    }
    eprintln!("xtask windows-setup: capture boot done in {:.0}s", started.elapsed().as_secs_f64());
    Ok(share.join(units::ARCHIVE))
}

/// The capture boot's launch: headless, private, exporting `share` under the
/// tag the capture unit mounts (an inherited `OXIDE_QEMU_9P_TAG` would export it
/// under another name and the guest would never report). # C: O(1)
fn capture_command(exe: &Path, repo: &Path, scratch_id: &str, share: &Path) -> Command {
    let mut command = Command::new(exe);
    command.args(["grub", "--arch", ARCH, "--run-existing", "--id", scratch_id]).current_dir(repo)
        .env("OXIDE_QEMU_HEADLESS", "1").env("OXIDE_QEMU_9P_SHARE", share).env("OXIDE_QEMU_9P_TAG", units::SHARE_TAG);
    for name in UNSHARED_ENV { command.env_remove(name); }
    command
}

#[cfg(test)]
#[path = "tests/build.rs"]
mod tests;
