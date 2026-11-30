// 082 rename — one syscall, one file (docs/53 §0). Hosts the shared
// rename_impl core (also used by 264_renameat + 316_renameat2).
//
// Structure mirrors Linux's `filename_renameat2` step for step,
// because rename's observable surface is an errno LADDER whose ORDER is the
// contract. The pure decisions live in `crate::rename_policy` (ungated, unit
// tested); this file only fetches paths, resolves parents, and applies them.
// The `RENAME_*` bit values are `vfs::namei`'s (single definition).

#![cfg(target_os = "oxide-kernel")]

use syscall::SyscallArgs;
use syscall::errno::Errno;
use crate::namei_common::{
    lookup_child_dentry, drop_child_cache, errno_from_vfs, parent_mount_readonly,
    read_user_path, resolve_rename_parent_at,
};
use crate::perms_common::AT_FDCWD;
use crate::rename_policy::{self, LastKind, RENAME_EXCHANGE, Trap};

/// `rename(from, to)` slot 82 / `renameat(odir, from, ndir, to)` slot 264 /
/// `renameat2` slot 316. Rename variants route through resolved parent inodes;
/// strings are display/LSM inputs only, never object identity.
/// # C: O(1)
pub fn sys_rename(args: &SyscallArgs) -> i64 {
    rename_impl(AT_FDCWD, args.a0, AT_FDCWD, args.a1, 0)
}

fn same_mount(a: &vfs::VfsPath, b: &vfs::VfsPath) -> bool { a.mnt_id == b.mnt_id }

fn same_parent(a: &vfs::VfsPath, b: &vfs::VfsPath) -> bool {
    alloc::sync::Arc::ptr_eq(&a.dentry, &b.dentry)
}

fn err(e: Errno) -> i64 { -(e.as_i32() as i64) }

#[cfg(feature = "debug-udevdb")]
fn trace_rename_udevdb(from: &str, to: &str, rv: i64) {
    crate::namei_common::trace_udevdb_path(b"rename-from", from, rv);
    crate::namei_common::trace_udevdb_path(b"rename-to", to, rv);
}

/// Linux `__start_renaming`'s trap test, expressed over this tree's dentries.
/// `lock_rename(old_parent, new_parent)` returns the child of the outer
/// directory that lies on the path to the inner one; `d1 == trap` means the
/// SOURCE entry is that node (the source is an ancestor-or-self of the new
/// parent), and `d2 == trap` means the DESTINATION entry is (an
/// ancestor-or-self of the old parent). `is_subdir_of` is that same
/// ancestor-or-self relation over `d_parent`. # C: O(tree depth)
fn classify_trap(
    old_parent: &vfs::VfsPath, src: Option<&alloc::sync::Arc<vfs::Dentry>>,
    new_parent: &vfs::VfsPath, dst: Option<&alloc::sync::Arc<vfs::Dentry>>,
) -> Trap {
    if let Some(s) = src {
        if new_parent.dentry.is_subdir_of(s) { return Trap::SourceIsAncestorOfTarget; }
    }
    if let Some(d) = dst {
        if old_parent.dentry.is_subdir_of(d) { return Trap::TargetIsAncestorOfSource; }
    }
    Trap::None
}

/// # C: O(N_path)
pub(crate) fn rename_impl(from_dirfd: i32, from_ptr: u64, to_dirfd: i32, to_ptr: u64, flags: u32) -> i64 {
    // `filename_renameat2` validates flags BEFORE either pathname is examined,
    // so bad flags beat a bad pointer.
    if let Err(e) = rename_policy::check_flags(flags) { return err(e); }
    // Linux resolves the OLD side fully before it touches the new pathname
    // (`filename_parentat(olddfd…)` then `filename_parentat(newdfd…)`), so a
    // missing old parent reports ENOENT even when `to` is unreadable.
    let from_raw = match read_user_path(from_ptr) { Ok(s) => s, Err(rv) => return rv };
    let to_raw = match read_user_path(to_ptr) { Ok(s) => s, Err(rv) => return rv };
    rename_kernel_paths_with_dirs(from_dirfd, &from_raw, to_dirfd, &to_raw, flags)
}

/// Apply the same resolved-parent rename transaction to strings already
/// copied by a kernel-owned NT information adapter. # C: O(tree depth)
pub(crate) fn rename_kernel_paths(from_raw: &str, to_raw: &str, flags: u32) -> i64 {
    rename_kernel_paths_with_dirs(AT_FDCWD, from_raw, AT_FDCWD, to_raw, flags)
}

fn rename_kernel_paths_with_dirs(from_dirfd: i32, from_raw: &str, to_dirfd: i32, to_raw: &str, flags: u32) -> i64 {
    let (old_parent, old_name, old_kind) = match resolve_rename_parent_at(from_dirfd, &from_raw) {
        Ok(x) => x, Err(rv) => {
            #[cfg(feature = "debug-udevdb")]
            trace_rename_udevdb(&from_raw, "", rv);
            return rv;
        }
    };
    let (new_parent, new_name, new_kind) = match resolve_rename_parent_at(to_dirfd, &to_raw) {
        Ok(x) => x, Err(rv) => {
            #[cfg(feature = "debug-udevdb")]
            trace_rename_udevdb(&from_raw, &to_raw, rv);
            return rv;
        }
    };
    let sides = RenameSides { old_parent, old_name, old_kind, new_parent, new_name, new_kind };
    let rv = rename_resolved(&sides, from_raw, to_raw, flags);
    #[cfg(feature = "debug-udevdb")]
    trace_rename_udevdb(&from_raw, &to_raw, rv);
    rv
}

/// Both parents resolved plus each side's `last_type`.
struct RenameSides {
    old_parent: vfs::VfsPath,
    old_name: alloc::string::String,
    old_kind: LastKind,
    new_parent: vfs::VfsPath,
    new_name: alloc::string::String,
    new_kind: LastKind,
}

/// Tail of `filename_renameat2` + `__start_renaming` + `vfs_rename`, in Linux
/// order: EXDEV → LAST_NORM → EROFS → lookups → existence → trap →
/// trailing-slash → same-inode no-op → mountpoint → LSM → DAC → backend.
/// # C: O(tree depth)
fn rename_resolved(s: &RenameSides, from_raw: &str, to_raw: &str, flags: u32) -> i64 {
    loop {
        let mut delegation = vfs::file::DelegatedInode::new();
        let rv = rename_attempt(s, from_raw, to_raw, flags, &mut delegation);
        if !delegation.is_delegated() { return rv; }
        if let Err(e) = vfs::file::break_deleg_wait(&mut delegation) { return errno_from_vfs(e); }
    }
}

fn rename_attempt(s: &RenameSides, from_raw: &str, to_raw: &str, flags: u32,
                  delegation: &mut vfs::file::DelegatedInode) -> i64 {
    let (old_parent, new_parent) = (&s.old_parent, &s.new_parent);
    let (old_name, new_name) = (s.old_name.as_str(), s.new_name.as_str());

    // EXDEV precedes the LAST_NORM tests (`filename_renameat2` order).
    if !same_mount(old_parent, new_parent) { return err(Errno::Exdev); }
    if let Err(e) = rename_policy::check_last_kinds(s.old_kind, s.new_kind, flags) { return err(e); }
    // `mnt_want_write(old_path.mnt)`; both sides are the same mount by now.
    if parent_mount_readonly(old_parent) { return err(Errno::Erofs); }

    // Resolve, authorize and publish the same source and destination. A
    // delegation wait releases these locks and retries with fresh bindings.
    let write = match vfs::mount::mount_write_guard(old_parent.mnt_id) {
        Ok(g) => g, Err(e) => return errno_from_vfs(e),
    };
    let parents = match vfs::lock_rename(write.superblock(), old_parent, new_parent) {
        Ok(locks) => locks, Err(e) => return errno_from_vfs(e),
    };
    let source_dentry = match lookup_child_dentry(old_parent, old_name) { Ok(v) => v, Err(rv) => return rv };
    let dest_victim = match lookup_child_dentry(new_parent, new_name) { Ok(v) => v, Err(rv) => return rv };
    let old_victim = source_dentry.as_ref().and_then(|d| d.inode());
    let new_target = dest_victim.as_ref().and_then(|d| d.inode());
    if let Err(e) = rename_policy::check_existence(old_victim.is_some(), new_target.is_some(), flags) {
        return err(e);
    }
    let Some(old_victim) = old_victim else { return err(Errno::Enoent) };

    let trap = classify_trap(old_parent, source_dentry.as_ref(), new_parent, dest_victim.as_ref());
    if let Err(e) = rename_policy::check_trap(trap, flags) { return err(e); }

    // Trailing slashes demand a directory (`foo/`).
    let old_is_dir = matches!(old_victim.file_type(), vfs::FileType::Directory);
    let new_is_dir = new_target.as_ref()
        .map(|i| matches!(i.file_type(), vfs::FileType::Directory)).unwrap_or(false);
    if let Err(e) = rename_policy::check_trailing_slashes(
        old_is_dir, new_is_dir,
        rename_policy::has_trailing_slash(from_raw), rename_policy::has_trailing_slash(to_raw),
        flags,
    ) { return err(e); }

    // `vfs_rename`: `source == target` is a no-op success. Reached only after
    // the EEXIST/ENOENT/trap gates above, so `rename(a, a, NOREPLACE)` still
    // reports EEXIST.
    if let Some(t) = new_target.as_ref() {
        if alloc::sync::Arc::ptr_eq(&old_victim, t) { return 0; }
    }
    if same_parent(old_parent, new_parent) && old_name == new_name { return 0; }

    // `is_local_mountpoint(old_dentry) || is_local_mountpoint(new_dentry)`.
    if source_dentry.as_ref().map(|d| d.is_mounted()).unwrap_or(false)
        || dest_victim.as_ref().map(|d| d.is_mounted()).unwrap_or(false) {
        return err(Errno::Ebusy);
    }

    if let Err(rv) = landlock_gate(old_parent, old_name, &old_victim, new_parent, new_name,
                                   new_target.as_ref(), flags & RENAME_EXCHANGE != 0) {
        return rv;
    }
    if let Err(e) = vfs::namei::may_rename(&old_parent.inode, &old_victim, &new_parent.inode,
        new_target.as_ref(), flags, same_parent(old_parent, new_parent),
        &crate::pathresolve::current_cred()) {
        return errno_from_vfs(e);
    }
    // Recall every delegation this rename invalidates, in the order the objects
    // are affected: the old parent loses a name, the new parent gains one
    // (skipped when both are the same directory — one break covers it), then
    // the moved file and any overwritten victim, whose ctimes move. The two
    // file legs skip directories: a renamed or replaced DIRECTORY is already
    // covered by its parents' breaks. After every permission gate, before the
    // backend rename.
    let plan = rename_policy::deleg_break_plan(
        same_parent(old_parent, new_parent), new_target.is_some(), old_is_dir, new_is_dir);
    let legs = [
        (plan.0, Some(&old_parent.inode)), (plan.1, Some(&new_parent.inode)),
        (plan.2, Some(&old_victim)),       (plan.3, new_target.as_ref()),
    ];
    for (wanted, inode) in legs {
        if !wanted { continue; }
        if let Some(i) = inode {
            if let Err(e) = vfs::file::try_break_deleg(i, delegation) { return errno_from_vfs(e); }
        }
    }
    let r = old_parent.inode.rename_over(old_name, &new_parent.inode, new_name, flags, &vfs::CreateCtx::root(), new_target.as_ref());
    match r {
        Ok(())  => {
            if flags & RENAME_EXCHANGE != 0 {
                if let (Some(source), Some(target)) = (source_dentry, dest_victim) {
                    vfs::dcache::d_exchange(&source, &target);
                } else {
                    drop_child_cache(old_parent, old_name);
                    drop_child_cache(new_parent, new_name);
                }
            } else if let Some(d) = source_dentry {
                if let Some(v) = dest_victim {
                    // Linux `fsnotify_move`: `if (target) fsnotify_link_count(target)`
                    // — the overwritten entry's link count dropped, so a watch on
                    // THAT file gets FS_ATTRIB. `d_unlink` then reports
                    // IN_DELETE_SELF if the drop took it to zero.
                    if let Some(vi) = v.inode() { ::fs::inotify::fire_link_count(&vi); }
                    vfs::dcache::d_unlink(&v);
                }
                vfs::dcache::d_move(&d, &new_parent.dentry, new_name);
            } else {
                drop_child_cache(old_parent, old_name);
                drop_child_cache(new_parent, new_name);
            }
            drop(parents);
            ::fs::inotify::fire_move(&old_parent.inode, &new_parent.inode, Some(&old_victim), old_name, new_name);
            0
        }
        Err(e)  => errno_from_vfs(e),
    }
}

/// Rename is a reparenting: the exact rights depend on both endpoints' file
/// types and on whether the name is moving between directories, so the whole
/// decision is deferred to the reparenting check.
/// # C: O(depth × N_layers × N_rules)
fn landlock_gate(
    old_parent: &vfs::VfsPath, old_name: &str, old_victim: &vfs::InodeRef,
    new_parent: &vfs::VfsPath, new_name: &str, new_target: Option<&vfs::InodeRef>,
    exchange: bool,
) -> Result<(), i64> {
    let old = ::landlock::refer::Target {
        dentry: vfs::file::open_dentry_at(&old_parent.dentry, old_name, old_victim),
        inode: old_victim.clone(),
    };
    let new = new_target.map(|i| ::landlock::refer::Target {
        dentry: vfs::file::open_dentry_at(&new_parent.dentry, new_name, i),
        inode: i.clone(),
    });
    crate::landlock::check_refer(old_parent, &old, new_parent, new.as_ref(), true, exchange)
}
