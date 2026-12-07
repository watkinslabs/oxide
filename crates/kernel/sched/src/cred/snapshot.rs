// The canonical `current_cred()` snapshot handed to the VFS permission
// engine. Every other crate that needs a caller credential calls THIS —
// there is no second place that reads `task.creds` into a `vfs::Cred`.

use core::sync::atomic::Ordering;

/// Snapshot the running task's filesystem credentials for VFS permission
/// checks. Path-owning kernel work must not silently elevate to root.
/// # C: O(1)
pub fn current_vfs_cred() -> vfs::Cred {
    let Some(task) = crate::current() else { return vfs::Cred::root(); };
    let effective = task.security.creds.cap_effective.load(Ordering::Acquire);
    task.security.creds.to_vfs_cred(task.security.creds.fsuid.load(Ordering::Acquire),
        task.security.creds.fsgid.load(Ordering::Acquire), effective)
}

/// Snapshot the running task's complete opener credentials for a VFS file.
/// # C: O(1)
pub fn current_vfs_file_cred() -> vfs::FileCred {
    let Some(task) = crate::current() else { return vfs::FileCred::root(); };
    vfs_file_cred_for(task).unwrap_or_else(vfs::FileCred::root)
}

/// Retain one task's complete opener credentials for a VFS file. # C: O(1)
pub fn vfs_file_cred_for(task: &crate::Task) -> Option<vfs::FileCred> {
    let effective = task.security.creds.cap_effective.load(Ordering::Acquire);
    let user_namespace = task.namespace_owner(namespace_identity::NamespaceKind::User)?;
    Some(vfs::FileCred::new(task.security.creds.to_vfs_cred(
        task.security.creds.fsuid.load(Ordering::Acquire),
        task.security.creds.fsgid.load(Ordering::Acquire), effective), user_namespace, effective)
        .with_security(task.security.landlock_domain.lock().clone()))
}
