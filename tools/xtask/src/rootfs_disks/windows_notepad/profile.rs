//! System part of the Windows profile tree on drive C: (`31x§1`).
//!
//! The image owns `C:\users` and the shared `C:\users\Public` and
//! `C:\ProgramData`; it never holds a per-account profile. Each account's
//! `C:\users\<account>` is created by `windows-profile`, run as root by a
//! per-user template unit that the user manager requires, the same shape as
//! the per-user runtime directory.

use std::fs;
use std::path::{Path, PathBuf};

use super::dbg;

/// `(path, inode mode)`: system-owned profile root and shared areas. The
/// shared areas let any account create entries it then owns (sticky).
pub(super) const SYSTEM_DIRS: &[(&str, &str)] = &[
    ("/windows/c/users", "040755"),
    ("/windows/c/users/Public", "041777"),
    ("/windows/c/ProgramData", "041777"),
];
pub(super) const CREATOR: &str = "/usr/local/bin/windows-profile";
pub(super) const UNIT_DIR: &str = "/etc/systemd/system";
pub(super) const UNIT: &str = "/etc/systemd/system/oxide-windows-profile@.service";
pub(super) const DROPIN_DIR: &str = "/etc/systemd/system/user@.service.d";
pub(super) const DROPIN: &str = "/etc/systemd/system/user@.service.d/50-oxide-windows-profile.conf";

/// Stage the system-owned profile directories, the creator and its units.
/// `C:` itself must already exist. # C: O(debugfs writes)
pub(super) fn stage(image: &Path, creator: &Path) -> Result<(), u8> {
    for (path, mode) in SYSTEM_DIRS {
        super::mkdir(image, path)?;
        for attribute in [format!("mode {mode}"), "uid 0".into(), "gid 0".into()] { dbg(image, &format!("sif {path} {attribute}"))?; }
    }
    super::stage_file(image, creator, CREATOR, "Windows profile creator", "0100755")?;
    for dir in [UNIT_DIR, DROPIN_DIR] { super::mkdir(image, dir)?; }
    let unit = write("oxide-windows-profile@.service", unit_text())?;
    let dropin = write("50-oxide-windows-profile.conf", dropin_text())?;
    super::stage_file(image, &unit, UNIT, "Windows profile unit", "0100644")?;
    super::stage_file(image, &dropin, DROPIN, "user manager profile requirement", "0100644")
}

fn write(name: &str, text: &str) -> Result<PathBuf, u8> {
    let path = PathBuf::from("target/smoke").join(name);
    fs::create_dir_all("target/smoke").map_err(|_| 1u8)?;
    fs::write(&path, text).map_err(|_| 1u8)?;
    Ok(path)
}

/// Instance is the UID, as for the user manager and its runtime directory.
/// The profile list record goes to the machine registry, after machine setup.
pub(super) fn unit_text() -> &'static str {
    "[Unit]\nDescription=Windows profile for UID %i\nRequires=oxide-windows-registry.socket\n\
     After=systemd-logind.service oxide-windows-registry.socket oxide-windows-setup.service\nIgnoreOnIsolate=yes\n\n\
     [Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/local/bin/windows-profile %i\nSlice=user-%i.slice\n"
}

/// The user manager may not start until the account's profile exists.
pub(super) fn dropin_text() -> &'static str {
    "[Unit]\nRequires=oxide-windows-profile@%i.service\nAfter=oxide-windows-profile@%i.service\n"
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_root_is_system_owned_and_holds_no_account_profile() {
        let (root, mode) = SYSTEM_DIRS[0];
        assert_eq!((root, mode), ("/windows/c/users", "040755"), "C:\\users is not writable by accounts");
        for (path, mode) in SYSTEM_DIRS {
            assert!(path.starts_with("/windows/c/"));
            if path.starts_with("/windows/c/users/") { assert_eq!(*path, "/windows/c/users/Public", "image stages no account profile"); }
            assert!(*mode == "040755" || *mode == "041777", "{path} {mode}");
        }
    }
    #[test]
    fn creator_runs_before_the_user_manager_for_the_same_uid() {
        let unit = unit_text(); let dropin = dropin_text();
        assert!(unit.contains("ExecStart=/usr/local/bin/windows-profile %i\n") && unit.contains(&format!("ExecStart={CREATOR} %i")));
        assert!(unit.contains("Type=oneshot\n") && unit.contains("RemainAfterExit=yes\n"));
        assert!(!unit.contains("User="), "the creator is privileged");
        // It records the profile in the machine hive, which setup filled first.
        assert!(unit.contains("Requires=oxide-windows-registry.socket\n"));
        assert!(unit.contains(" oxide-windows-registry.socket oxide-windows-setup.service\n"));
        assert!(dropin.contains("Requires=oxide-windows-profile@%i.service\n"));
        assert!(dropin.contains("After=oxide-windows-profile@%i.service\n"));
        assert!(UNIT.ends_with("oxide-windows-profile@.service") && DROPIN.starts_with(DROPIN_DIR) && DROPIN_DIR.ends_with("user@.service.d"));
    }
}
