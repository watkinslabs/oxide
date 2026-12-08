//! The capture boot's guest side, staged only into the scratch copy of the
//! image: a default target that starts machine setup and the capture
//! service, nothing graphical. The service waits for setup, stops it and the
//! machine registry service (each commits its store on stop), archives the
//! setup outputs onto the host share, lists every other path the boot
//! changed, and powers off.

/// Capture outputs: the system drive and the machine configuration directory
/// (`31x§2`), relative to `/` as the archive names them.
pub(super) const OUTPUTS: [&str; 2] = ["windows/c", "var/lib/oxide/windows"];
/// Host share mount tag (the xtask 9p share's default).
pub(super) const SHARE_TAG: &str = "hostshare";
/// Files the guest leaves in the share.
pub(super) const ARCHIVE: &str = "windows-setup.tar";
pub(super) const CHANGED: &str = "changed-paths.txt";
/// The setup service's journal, the installer's own diagnostics included.
pub(super) const SETUP_JOURNAL: &str = "setup-journal.txt";
/// Host variable naming a Windows debug-channel spec for the capture boot's
/// installer (`WINEDEBUG` syntax); unset, the installer's default channels.
pub(super) const DEBUG_ENV: &str = "OXIDE_WINDOWS_SETUP_WINEDEBUG";
/// Drop-in carrying that spec, staged only into the capture's scratch image.
pub(super) const DEBUG_DROPIN_DIR: &str = "/etc/systemd/system/oxide-windows-setup.service.d";
pub(super) const DEBUG_DROPIN: &str = "60-capture-debug.conf";
pub(super) const DONE: &str = "DONE";
/// `DONE` text of a capture that completed.
pub(super) const DONE_OK: &str = "ok";
pub(super) const UNIT_DIR: &str = "/etc/systemd/system";
pub(super) const TARGET: &str = "oxide-windows-setup-capture.target";
pub(super) const SERVICE: &str = "oxide-windows-setup-capture.service";
pub(super) const MARK_SERVICE: &str = "oxide-windows-setup-capture-mark.service";
pub(super) const SCRIPT: &str = "/usr/local/libexec/oxide-windows-setup-capture";
pub(super) const DEFAULT_TARGET: &str = "/etc/systemd/system/default.target";
const MARK: &str = "/run/oxide-windows-setup-capture.mark";
const SHARE_DIR: &str = "/run/oxide-windows-setup-capture";

pub(super) fn target_text() -> String {
    format!("[Unit]\nDescription=Windows machine setup capture\nRequires=basic.target\nAfter=basic.target\nWants={MARK_SERVICE} {SERVICE}\nAllowIsolate=yes\n")
}

/// The boot's reference instant for the changed-path list, before setup.
pub(super) fn mark_text() -> String {
    format!("[Unit]\nDescription=Windows machine setup capture start mark\nDefaultDependencies=no\nBefore=oxide-windows-setup.service\n\n\
             [Service]\nType=oneshot\nExecStart=/usr/bin/touch {MARK}\n")
}

/// `Wants`, not `Requires`: a failed setup still reaches the script, which
/// reports it, so the host never waits out a capture that cannot come.
pub(super) fn service_text() -> String {
    format!("[Unit]\nDescription=Windows machine setup capture\nWants=oxide-windows-setup.service\nAfter=oxide-windows-setup.service\n\n\
             [Service]\nType=oneshot\nExecStart={SCRIPT}\nStandardOutput=journal+console\nStandardError=journal+console\n")
}

pub(super) fn script_text() -> String {
    let outputs = OUTPUTS.join(" ");
    format!("#!/bin/bash\nset -u\nshare={SHARE_DIR}\nmkdir -p \"$share\"\n\
             mount -t 9p -o trans=virtio,version=9P2000.L,msize=131096 {SHARE_TAG} \"$share\" || \
             {{ echo \"oxide-windows-setup-capture: share-mount-failed\" > /dev/kmsg; systemctl poweroff --no-block; exit 1; }}\n\
             status={DONE_OK}\nsystemctl is-active --quiet oxide-windows-setup.service || status=setup-failed\n\
             # A stop commits each registry store; nothing writes the outputs after it.\n\
             systemctl stop oxide-windows-setup.service oxide-windows-registry.service oxide-windows-registry.socket || status=stop-failed\n\
             tar --create --numeric-owner --file=\"$share/{ARCHIVE}\" --directory=/ {outputs} || status=archive-failed\n\
             journalctl --no-pager -b -o short-monotonic -u oxide-windows-setup.service > \"$share/{SETUP_JOURNAL}\" 2>&1\n\
             find / -xdev \\( -path /proc -o -path /sys -o -path /run -o -path /dev \\) -prune -o -newer {MARK} -print > \"$share/{CHANGED}\" 2>&1\n\
             sync\necho \"$status\" > \"$share/{DONE}\"\necho \"oxide-windows-setup-capture: $status\" > /dev/kmsg\nsync\numount \"$share\"\nsystemctl poweroff --no-block\n")
}

/// The capture-only drop-in giving the installer `spec` as its debug
/// channels; `None` for a spec systemd could not carry verbatim. # C: O(spec)
pub(super) fn debug_dropin_text(spec: &str) -> Option<String> {
    let plain = !spec.is_empty() && spec.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"+-,_.".contains(&byte));
    plain.then(|| format!("[Service]\nEnvironment=WINEDEBUG={spec}\n"))
}

#[cfg(test)]
#[path = "tests/units.rs"]
mod tests;
