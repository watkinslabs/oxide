// File sinks use the same unlink, permission and exclusive-create paths as the current task.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use ::fs::coredump::file::{core_open_flags, split_parent, CORE_FILE_MODE};

pub(crate) fn open(path: &str, suid_safe: bool) -> Option<(Arc<vfs::File>, u32)> {
    if path.is_empty() || path.ends_with('/') { return None }
    let cur = sched::live::current()?;
    let mut cred = crate::pathresolve::current_cred();
    let (dir, name) = if suid_safe {
        let (parent, name) = split_parent(path)?;
        cred.uid = 0;
        let root = vfs::mount::root_path_for_ns(vfs::mntns::initial().id())?;
        let flags = vfs::LookupFlags { directory: true, ..Default::default() };
        let dir = vfs::path_lookup_at_root_cred(root.dentry.clone(), root.mnt_id, root.dentry,
            root.mnt_id, parent, flags, cred.clone()).ok()?;
        (dir, alloc::string::String::from(name))
    } else {
        let _ = crate::s087_unlink::unlink_at(crate::pathresolve::AT_FDCWD, path);
        crate::namei_common::resolve_create_parent_at(crate::pathresolve::AT_FDCWD, path).ok()?
    };
    if crate::namei_common::parent_mount_readonly(&dir) { return None }
    crate::landlock::check_parent(&dir, ::landlock::uapi::ACCESS_FS_MAKE_REG).ok()?;
    // The backend create must still reject EEXIST when another creator wins
    // after this lookup. No existing inode can become the dump target.
    if crate::namei_common::child_exists(&dir, &name).ok()? { return None }
    let idmap = vfs::mount::idmap_for(dir.mnt_id);
    let ctx = vfs::CreateCtx { cred: &cred, idmap: &idmap, umask: cur.umask() as u16 };
    let (inode, dentry) = vfs::vfs_create_at(&dir, &name, CORE_FILE_MODE, &ctx).ok()?;
    let opened = (|| {
        let flags = core_open_flags();
        let path = vfs::VfsPath { mnt_id: dir.mnt_id, inode: inode.clone(), dentry: dentry.clone(), last_component: None };
        let allowed = security::lsm::open(&path, &inode, ::landlock::uapi::ACCESS_FS_WRITE_FILE, flags.bits() as u64, false).ok()?;
        ::fs::inotify::check_open_perm(&inode).ok()?;
        let user_ns = cur.namespace_owner(namespace_identity::NamespaceKind::User)?;
        let fcred = vfs::FileCred::new(cred.clone(), user_ns, cur.security.creds.cap_effective.load(Ordering::Acquire))
            .with_security(cur.security.landlock_domain.lock().clone());
        let f = vfs::file::open_file_at(inode.clone(), dentry, flags, dir.mnt_id, fcred, None).ok()?;
        f.set_landlock_access(allowed);
        f.set_created();
        Some((f, cred.uid))
    })();
    vfs::file::iput(inode);
    opened
}
