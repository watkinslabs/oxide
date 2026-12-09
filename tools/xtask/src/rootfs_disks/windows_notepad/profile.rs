//! System part of the Windows profile tree on drive C: (`31x§1`).
//!
//! The image owns `C:\users` and the shared `C:\users\Public` and
//! `C:\ProgramData`; it never holds a per-account profile. Each account's
//! `C:\users\<account>` is created by `windows-profile`, run as root by a
//! per-user template unit that the user manager requires, the same shape as
//! the per-user runtime directory.

use std::path::Path;

use super::tree::Tree;

/// `(path, mode)`: system-owned profile root and shared areas. The shared
/// areas let any account create entries it then owns (sticky).
pub(super) const SYSTEM_DIRS: &[(&str, u32)] = &[
    ("/windows/c/users", 0o755),
    ("/windows/c/users/Public", 0o1777),
    ("/windows/c/ProgramData", 0o1777),
];
pub(super) const CREATOR: &str = "/usr/local/bin/windows-profile";
pub(super) const UNIT: &str = "oxide-windows-profile@.service";
pub(super) const DROPIN: &str = "50-oxide-windows-profile.conf";

/// Add the system-owned profile directories, the creator and its units.
/// # C: O(1)
pub(super) fn add(tree: &mut Tree, creator: &Path) -> Result<(), u8> {
    for (path, mode) in SYSTEM_DIRS { tree.dir(path, *mode, 0); }
    tree.file(CREATOR, creator.to_path_buf(), super::runtime::EXEC_MODE);
    super::runtime::unit(tree, super::runtime::SYSTEM_UNIT_DIR, UNIT, unit_text())?;
    super::runtime::unit(tree, super::runtime::USER_MANAGER_DROPIN_DIR, DROPIN, dropin_text())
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
        assert_eq!((root, mode), ("/windows/c/users", 0o755), "C:\\users is not writable by accounts");
        for (path, mode) in SYSTEM_DIRS {
            assert!(path.starts_with("/windows/c/"));
            if path.starts_with("/windows/c/users/") { assert_eq!(*path, "/windows/c/users/Public", "image stages no account profile"); }
            assert!(*mode == 0o755 || *mode == 0o1777, "{path} {mode:o}");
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
        let mut tree = Tree::default();
        add(&mut tree, Path::new("/bin/true")).unwrap();
        assert!(tree.get(&format!("{}/{UNIT}", super::super::runtime::SYSTEM_UNIT_DIR)).is_some());
        assert!(tree.get(&format!("{}/{DROPIN}", super::super::runtime::USER_MANAGER_DROPIN_DIR)).is_some());
        assert!(super::super::runtime::USER_MANAGER_DROPIN_DIR.ends_with("/user@.service.d"));
    }
}
