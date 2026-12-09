// Stage-2 disk-rootfs migration (BUILD side): produce standalone disk
// images attached as virtio-blk drives so the kernel mounts root from disk.
//
// - root-<arch>.img : the base distro + tools, staged in place by cmd_rootfs,
//   plus empty mount-point dirs /home and /usr/local added here. Identified by
//   the kernel via virtio-blk serial `oxide-root`.
// - home-<arch>.img : desktop-sized (512 MiB) ext4 with /oxide (0755, uid/gid 1000)
//   at its filesystem root.  It is mounted at /home, so this appears to
//   userspace as /home/oxide.  Serial `oxide-home`.
//
// Split out of rootfs.rs for the 1000-line cap (08§7).
//
// Module manifest:
// - cached_media: cached root/home ext4 admission before QEMU can open them.
mod cached_media;
// - af_packet_diff: GNU glibc probe build and opt-in systemd injection.
mod af_packet_diff;
// - wait_diff: interruptible-wait / restart-semantics glibc differential probe.
mod wait_diff;
// - request_key: opt-in proof that the request_key(2) upcall reaches /sbin/request-key.
mod request_key;
// - swapfile: Linux swapfile activation smoke over the mounted ext4 root.
mod swapfile;
// - io_uring_ext4: scalar RWF_SYNC/RWF_DSYNC durability over ext4.
mod io_uring_ext4;
// - ext4_bigalloc: opt-in production-guest BIGALLOC format/mount/mutation proof.
mod ext4_bigalloc;
// - filesystem_publication: one Linux/Oxide ext4 syscall publication probe.
mod filesystem_publication;
// - ata_identity: live `HDIO_GET_IDENTITY` probe against the AHCI disk.
mod ata_identity;
// - ata_sat: live SG_IO ATA PASS-THROUGH(16)/(32) probe against the AHCI disk.
mod ata_sat;
// - usb_scsi: live xHCI Bulk-Only/SCSI probe against its own USB disk.
mod usb_scsi;
mod v4l2_capture;
mod ldt;
// - gnome_input_classify: opt-in Linux input discovery/classification proof.
mod gnome_input_classify;
// - input_delivery: opt-in proof that injected host events reach the evdev nodes.
mod input_delivery;
// - mutter_debug: opt-in mutter/clutter debug env injection for GNOME bring-up.
mod mutter_debug;
// - sockopt_diff: opt-in SOL_NETLINK / SOL_SOCKET-on-netlink-fd differential probe.
mod sockopt_diff;
// - hardware_audit: manual physical-machine inventory injected on demand.
mod hardware_audit;
// - windows_notepad: x86_64 PE handoff runtime using the host Wine fixture;
//   the standard x86 Make targets enable it by default.
mod windows_notepad;
pub(crate) use windows_notepad::cmd_windows_runtime;
// - probe_artifact: Cargo-owned build/output directory resolution.
mod probe_artifact;
// - windows_ui: opt-in native window/message/GDI service smoke.
mod windows_ui;
// - windows_vulkan: opt-in native Vulkan loader/physical-device smoke.
mod windows_vulkan;
// - vulkan_venus: opt-in guest Vulkan on the host GPU (virtio-gpu Venus).
mod vulkan_venus;

use std::path::{Path, PathBuf};
use std::process::Command;
use crate::cmds::run;

/// Reject cached disks that cannot provide the boot filesystem durability contract. # C: O(1)
pub(crate) fn verify_cached_rootfs(root: &Path) -> Result<(), u8> {
    cached_media::verify(root)?;
    windows_notepad::verify_cached_windows(root)
}

/// Fedora's aarch64 cross sysroot. Was duplicated verbatim in three probe
/// modules; a fourth and fifth copy arrived with the `vendor/cross` removal,
/// so it is hoisted here and every probe reads the one definition.
pub(super) const ARM_SYSROOT: &str = "/usr/aarch64-redhat-linux/sys-root/fc42";

/// The Rust probe workspace, built for `*-unknown-linux-gnu`.
pub(super) const PROBE_WORKSPACE: &str = "userspace/probes";

/// Cargo triple for a probe arch.
pub(super) fn probe_triple(arch: &str) -> Result<&'static str, u8> {
    match arch {
        "x86_64" => Ok("x86_64-unknown-linux-gnu"),
        "aarch64" => Ok("aarch64-unknown-linux-gnu"),
        other => { eprintln!("xtask rootfs: unsupported arch `{other}` for a probe"); Err(2) }
    }
}

/// Build one Rust probe from the `userspace/probes` workspace and return the
/// binary. # C: O(cargo)
///
/// A SEPARATE workspace with its own target dir, so a probe build never disturbs
/// the kernel workspace's feature unification or artifacts. Layout and syscall
/// slots are `const`-asserted inside each probe, so a cross-arch ABI mistake
/// fails HERE rather than in the guest.
pub(super) fn probe_cargo(arch: &str, package: &str) -> Result<PathBuf, u8> {
    probe_cargo_bin(arch, package, package)
}

/// Build one Rust probe package and return a differently named binary. # C: O(cargo)
pub(super) fn probe_cargo_bin(arch: &str, package: &str, binary: &str) -> Result<PathBuf, u8> {
    let triple = probe_triple(arch)?;
    if arch == "aarch64" && !Path::new(ARM_SYSROOT).is_dir() {
        eprintln!("xtask rootfs: missing {ARM_SYSROOT} for {package}");
        return Err(2);
    }
    let target_dir = probe_artifact::target_dir(PROBE_WORKSPACE)?;
    let mut c = Command::new("cargo");
    c.current_dir(PROBE_WORKSPACE);
    c.args(["build", "--release", "--target", triple, "-p", package, "--bin", binary]);
    c.arg("--target-dir").arg(&target_dir);
    run(c)?;
    let out = target_dir.join(triple).join("release").join(binary);
    if !out.is_file() {
        eprintln!("xtask rootfs: {package}/{binary} did not produce {}", out.display());
        return Err(1);
    }
    Ok(out)
}

/// Compiler + sysroot for a rootfs probe, against the glibc ABI.
///
/// Probes build with the SYSTEM GNU cross toolchain. The two that used the
/// 665 MiB `vendor/cross` musl toolchains were the last consumers of a tree
/// that nothing else read and no script fetched; the other probes had already
/// standardised on this pattern. Userspace `.c` must compile on both arches
/// against glibc, not a private libc (CLAUDE.md ARM/x86 lockstep).
pub(super) fn probe_cc(arch: &str, what: &str) -> Result<(&'static str, Option<&'static str>), u8> {
    match arch {
        "x86_64" => Ok(("gcc", None)),
        "aarch64" => {
            if !Path::new(ARM_SYSROOT).is_dir() {
                eprintln!("xtask rootfs: missing {ARM_SYSROOT} for {what}");
                return Err(2);
            }
            Ok(("aarch64-linux-gnu-gcc", Some(ARM_SYSROOT)))
        }
        _ => { eprintln!("xtask rootfs: unsupported arch `{arch}` for {what}"); Err(2) }
    }
}

/// Finalize root-<arch>.img (add mount-points) + build home-<arch>.img next to
/// it. Called at the end of `cmd_rootfs`, which already staged root-<arch>.img.
pub(crate) fn build_disks(
    blobs: &std::path::Path,
    arch: &str,
) -> Result<(), u8> {
    build_root(blobs, arch)?;
    build_home(blobs, arch)?;
    Ok(())
}

/// root disk = the already-staged boot rootfs (carries /lib/systemd/systemd,
/// bash, coreutils, libs, /etc — everything to boot+login). C90: no longer a
/// copy of a separate rootfs-<arch>.img; this adds the empty /home and
/// /usr/local mount-points IN PLACE for the Stage-5 volume mounts.
fn build_root(
    blobs: &std::path::Path,
    arch: &str,
) -> Result<(), u8> {
    let root_img = blobs.join(format!("root-{arch}.img"));
    clean_dev_underlay(&root_img)?;
    for path in ["/usr/local", "/usr/local/bin", "/usr/local/sbin", "/home"] {
        require_dir(&root_img, path)?;
    }
    if std::env::var_os("OXIDE_DRM_RENDER_SMOKE").is_some() {
        inject_drm_render_smoke(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_AF_PACKET_DIFF_SMOKE").is_some() {
        af_packet_diff::inject(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_WAIT_DIFF_SMOKE").is_some() {
        wait_diff::inject(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_SOCKOPT_DIFF_SMOKE").is_some() {
        sockopt_diff::inject(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_HARDWARE_AUDIT").is_some() {
        hardware_audit::inject(&root_img)?;
    }
    if std::env::var_os("OXIDE_WINDOWS_NOTEPAD_SMOKE").is_some() {
        windows_notepad::inject(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_WINDOWS_UI_SMOKE").is_some() {
        windows_ui::inject(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_WINDOWS_VULKAN_SMOKE").is_some() {
        windows_vulkan::inject(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_VULKAN_VENUS_SMOKE").is_some() {
        vulkan_venus::inject(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_REQUEST_KEY_SMOKE").is_some() {
        request_key::inject(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_SWAPFILE_SMOKE").is_some() {
        swapfile::inject(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_IO_URING_EXT4_SMOKE").is_some() {
        io_uring_ext4::inject(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_EXT4_BIGALLOC_SMOKE").is_some() {
        ext4_bigalloc::inject(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_FILESYSTEM_PUBLICATION_SMOKE").is_some() {
        filesystem_publication::inject(&root_img, arch,
            std::env::var_os("OXIDE_EXT4_BIGALLOC_SMOKE").is_some())?;
    }
    if std::env::var_os("OXIDE_ATA_IDENTITY_SMOKE").is_some() {
        ata_identity::inject(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_ATA_SAT_SMOKE").is_some() {
        ata_sat::inject(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_USB_SCSI_SMOKE").is_some() {
        usb_scsi::inject(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_V4L2_SMOKE").is_some() {
        v4l2_capture::inject(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_LDT_SMOKE").is_some() {
        ldt::inject(&root_img, arch)?;
    }
    if std::env::var_os("OXIDE_GNOME_INPUT_CLASSIFY_SMOKE").is_some() {
        gnome_input_classify::inject(&root_img, arch)?;
    }
    // Rebind supersedes plain delivery: it asserts the same contract twice.
    if std::env::var_os("OXIDE_VIRTIO_INPUT_REBIND_SMOKE").is_some() {
        input_delivery::inject(&root_img, arch, input_delivery::Mode::Rebind)?;
    } else if std::env::var_os("OXIDE_INPUT_DELIVERY_SMOKE").is_some() {
        input_delivery::inject(&root_img, arch, input_delivery::Mode::Delivery)?;
    }
    let mutter_debug = std::env::var_os("OXIDE_MUTTER_DEBUG");
    let clutter_debug = std::env::var_os("OXIDE_CLUTTER_DEBUG");
    if mutter_debug.is_some() || clutter_debug.is_some() {
        mutter_debug::inject(&root_img, mutter_debug, clutter_debug,
            std::env::var_os("OXIDE_MESA_LOADER_DRIVER_OVERRIDE"))?;
    }
    eprintln!("xtask rootfs: finalized {} ({} bytes)",
        root_img.display(),
        std::fs::metadata(&root_img).map(|m| m.len()).unwrap_or(0));
    Ok(())
}

/// Remove distro-packed device entries from the ext4 underlay. `/dev` is
/// mounted from the kernel-owned devtmpfs before userspace starts; retaining
/// regular files here turns a detached/private mount into an `EROFS` trap and
/// hides the real mount-lifecycle failure. Keep the underlay directory-only so
/// every device node has one canonical owner.
fn clean_dev_underlay(img: &Path) -> Result<(), u8> {
    for name in ["console", "full", "null", "random", "tty", "urandom", "zero"] {
        let mut c = Command::new("debugfs");
        c.args(["-w", "-R", &format!("rm /dev/{name}"), img.to_str().unwrap()]);
        c.stdout(std::process::Stdio::null());
        c.stderr(std::process::Stdio::null());
        if !c.status().map(|s| s.success()).unwrap_or(false) {
            eprintln!("xtask rootfs: failed to remove packed /dev/{name}");
            return Err(2);
        }
    }
    eprintln!("xtask rootfs: cleared packed /dev device underlay");
    Ok(())
}

fn require_dir(img: &Path, path: &str) -> Result<(), u8> {
    let mut c = Command::new("debugfs");
    c.args(["-R", &format!("stat {path}"), img.to_str().unwrap()]);
    c.stdout(std::process::Stdio::null());
    c.stderr(std::process::Stdio::null());
    if !c.status().map(|s| s.success()).unwrap_or(false) {
        eprintln!("xtask rootfs: packed root image missing required directory {path}");
        return Err(2);
    }
    Ok(())
}

fn inject_drm_render_smoke(root_img: &Path, arch: &str) -> Result<(), u8> {
    let bin = build_drm_probe(arch)?;
    let service = write_drm_render_service(arch)?;
    dbg(root_img, "mkdir /etc/systemd/system")?;
    dbg(root_img, "mkdir /etc/systemd/system/multi-user.target.wants")?;
    dbg_ignore(root_img, "rm /usr/local/bin/drm_render_probe");
    dbg(root_img, &format!("write {} /usr/local/bin/drm_render_probe", bin.display()))?;
    dbg(root_img, "sif /usr/local/bin/drm_render_probe mode 0100755")?;
    dbg_ignore(root_img, "rm /etc/systemd/system/drm-render-smoke.service");
    dbg(root_img, &format!("write {} /etc/systemd/system/drm-render-smoke.service", service.display()))?;
    dbg_ignore(root_img, "rm /etc/systemd/system/multi-user.target.wants/drm-render-smoke.service");
    dbg(root_img, "symlink /etc/systemd/system/multi-user.target.wants/drm-render-smoke.service ../drm-render-smoke.service")?;
    eprintln!("xtask rootfs: injected DRM render smoke into {}", root_img.display());
    Ok(())
}

fn build_drm_probe(arch: &str) -> Result<PathBuf, u8> { probe_cargo(arch, "drm_probe") }

fn write_drm_render_service(arch: &str) -> Result<PathBuf, u8> {
    let dir = PathBuf::from("target").join("smoke");
    std::fs::create_dir_all(&dir).map_err(|e| { eprintln!("xtask rootfs: mkdir smoke dir failed: {e}"); 1u8 })?;
    let path = dir.join("drm-render-smoke.service");
    // StandardOutput=tty on the platform serial node, NOT `>/dev/console`: the
    // smoke scrapes the UART, and a console redirect does not land there — so
    // the probe's verdict was invisible and every failure looked identical
    // from outside. Matches what the swapfile unit already does.
    let serial = crate::image_qemu::serial_device_name(arch);
    let body = format!("[Unit]\n\
Description=Oxide DRM render node smoke\n\
After=basic.target systemd-udev-settle.service\n\
\n\
[Service]\n\
Type=oneshot\n\
StandardOutput=tty\n\
StandardError=tty\n\
TTYPath=/dev/{serial}\n\
ExecStart=/usr/local/bin/drm_render_probe\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n");
    std::fs::write(&path, body).map_err(|e| { eprintln!("xtask rootfs: write service failed: {e}"); 1u8 })?;
    Ok(path)
}

fn dbg(img: &Path, cmd: &str) -> Result<(), u8> {
    let mut c = Command::new("debugfs");
    c.args(["-w", "-R", cmd, img.to_str().unwrap()]);
    c.stdout(std::process::Stdio::null());
    c.stderr(std::process::Stdio::null());
    run(c)
}

fn dbg_ignore(img: &Path, cmd: &str) {
    let _ = dbg(img, cmd);
}

/// home disk = fresh 512 MiB ext4 with /oxide owned by uid/gid 1000 (mode
/// 0755).  The disk is mounted at /home, mirroring rootfs's oxide passwd
/// entry without accidentally adding a second /home path component.
fn build_home(blobs: &std::path::Path, arch: &str) -> Result<(), u8> {
    let home_img = blobs.join(format!("home-{arch}.img"));
    eprintln!("xtask rootfs: mkfs.ext4 {}", home_img.display());
    {
        let mut c = Command::new("dd");
        c.args(["if=/dev/zero",
                &format!("of={}", home_img.display()),
                "bs=1M", "count=512"]);
        run(c)?;
    }
    {
        let mut c = Command::new("mkfs.ext4");
        c.args(["-F", "-b", "4096", "-O", "has_journal",
                "-L", "oxide-home", home_img.to_str().unwrap()]);
        run(c)?;
    }
    let dbg = |cmd: &str| -> Result<(), u8> {
        let mut c = Command::new("debugfs");
        c.args(["-w", "-R", cmd, home_img.to_str().unwrap()]);
        c.stdout(std::process::Stdio::null());
        c.stderr(std::process::Stdio::null());
        run(c)
    };
    dbg("mkdir /oxide")?;
    // oxide = uid/gid 1000 (rootfs /etc/passwd), dir mode 0755.
    dbg("sif /oxide mode 040755")?;
    dbg("sif /oxide uid 1000")?;
    dbg("sif /oxide gid 1000")?;
    eprintln!("xtask rootfs: built {} ({} bytes)",
        home_img.display(),
        std::fs::metadata(&home_img).map(|m| m.len()).unwrap_or(0));
    Ok(())
}
