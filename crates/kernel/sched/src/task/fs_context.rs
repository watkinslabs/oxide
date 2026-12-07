//! Task filesystem-context ownership (`fs_struct` analogue).
//!
//! One `FsContext` owns the rendered diagnostic paths and the canonical VFS
//! root/pwd paths.  Callers receive cloned snapshots only; no raw task path
//! storage escapes this module.

use alloc::string::String;
use alloc::sync::Arc;

use core::sync::atomic::{AtomicU32, Ordering};

use sync::{Spinlock, TaskList as TaskListClass};
use vfs::VfsPath;

/// `S_IRWXUGO` — the only bits `umask(2)` retains (Linux: `mask & S_IRWXUGO`).
/// # C: O(1)
pub const UMASK_MASK: u32 = 0o777;

/// Boot/init `fs_struct.umask` before any `umask(2)` call.
const UMASK_DEFAULT: u32 = 0o022;

/// Owned snapshot of one filesystem context.  The VFS paths retain their
/// dentry/inode references, so a lookup may use the snapshot after its lock is
/// released.  Mount lifetime ownership is supplied by the VFS path contract.
#[derive(Clone)]
pub struct FsContextSnapshot {
    cwd:     String,
    cwd_vfs: Option<VfsPath>,
    root:    String,
    root_vfs: Option<VfsPath>,
    umask:   u32,
}

impl FsContextSnapshot {
    /// Rendered current directory retained for getcwd/proc rendering. # C: O(len)
    pub fn cwd(&self) -> String { self.cwd.clone() }

    /// Current directory path retained for name resolution. # C: O(1)
    pub fn cwd_vfs(&self) -> Option<VfsPath> { self.cwd_vfs.clone() }

    /// Rendered chroot path retained for diagnostics/proc rendering. # C: O(len)
    pub fn root(&self) -> String { self.root.clone() }

    /// Chroot path retained for absolute name resolution. # C: O(1)
    pub fn root_vfs(&self) -> Option<VfsPath> { self.root_vfs.clone() }

    /// `fs_struct.umask` at snapshot time. # C: O(1)
    pub fn umask(&self) -> u32 { self.umask }
}

struct FsContextState {
    cwd:     String,
    cwd_vfs: Option<VfsPath>,
    root:    String,
    root_vfs: Option<VfsPath>,
}

impl FsContextState {
    fn snapshot(&self, umask: u32) -> FsContextSnapshot {
        FsContextSnapshot {
            cwd: self.cwd.clone(), cwd_vfs: self.cwd_vfs.clone(),
            root: self.root.clone(), root_vfs: self.root_vfs.clone(),
            umask,
        }
    }
}

/// Linux-shaped shared filesystem owner (`struct fs_struct`).  Task cloning
/// either shares this `Arc` for `CLONE_FS` or constructs a new owner from a
/// snapshot.  The state lock serializes root/pwd replacement with remote
/// pivot-root repointing and snapshot acquisition.
pub struct FsContext {
    state: Spinlock<FsContextState, TaskListClass>,
    /// Linux `fs_struct.umask`. It lives HERE, not on the task, because
    /// `umask(2)` mutates the shared filesystem owner: every `CLONE_FS`
    /// sibling (which is every thread of a process) observes one mask, and
    /// `unshare(CLONE_FS)` is what splits it.
    umask: AtomicU32,
}

impl FsContext {
    /// Construct the initial `/` filesystem context — Linux `init_fs` after
    /// `init_mount_tree()` ran `set_fs_pwd`/`set_fs_root` on it:
    /// root AND pwd are the mount-namespace root `struct path`, not "unset".
    /// A live task's `fs->root` is what `/proc/<pid>/root` resolves to
    /// (`proc_root_link` → `get_task_root`), so leaving it unset
    /// makes that magic link ENOENT — which systemd reads as "I am in a
    /// chroot" and then skips `udevadm trigger`, leaving the udev database
    /// empty for the whole boot. `None` only before the root filesystem is
    /// mounted (Linux's pre-`init_mount_tree` window). # C: O(log N)
    pub fn new() -> Self {
        let root = vfs::mount::root_path_for_ns(vfs::mount::current_ns());
        Self { state: Spinlock::new(FsContextState {
            cwd: String::from("/"), cwd_vfs: root.clone(),
            root: String::from("/"), root_vfs: root,
        }), umask: AtomicU32::new(UMASK_DEFAULT) }
    }

    /// Construct an independent filesystem owner from an owned snapshot. # C: O(1)
    pub fn from_snapshot(snapshot: FsContextSnapshot) -> Self {
        Self { state: Spinlock::new(FsContextState {
            cwd: snapshot.cwd, cwd_vfs: snapshot.cwd_vfs,
            root: snapshot.root, root_vfs: snapshot.root_vfs,
        }), umask: AtomicU32::new(snapshot.umask) }
    }

    /// Clone one coherent root/pwd snapshot while holding the owner lock. # C: O(1)
    pub fn snapshot(&self) -> FsContextSnapshot {
        let umask = self.umask.load(Ordering::Acquire);
        self.state.lock().snapshot(umask)
    }

    /// Pin one coherent root/cwd pair without copying either rendered string. # C: O(1)
    pub fn path_pair(&self) -> (Option<VfsPath>, Option<VfsPath>) {
        let state = self.state.lock();
        (state.root_vfs.clone(), state.cwd_vfs.clone())
    }

    /// Pin a distinct root/pwd pair for path rendering. `None` means pwd is
    /// absent or already names the exact root mount+dentry. # C: O(1)
    pub fn distinct_path_pair(&self) -> Option<(Option<VfsPath>, VfsPath)> {
        let state = self.state.lock();
        let pwd = state.cwd_vfs.as_ref()?;
        if state.root_vfs.as_ref().is_some_and(|root| {
            root.mnt_id() == pwd.mnt_id() && Arc::ptr_eq(root.dentry(), pwd.dentry())
        }) { return None; }
        Some((state.root_vfs.clone(), pwd.clone()))
    }

    /// Read the live `fs_struct.pwd` path without cloning the diagnostic cwd
    /// and root strings that a full snapshot carries for proc/getcwd users.
    /// # C: O(1)
    pub fn cwd_vfs(&self) -> Option<VfsPath> { self.state.lock().cwd_vfs.clone() }

    /// Read the live `fs_struct.root` path without cloning diagnostic strings.
    /// Path lookup uses this Linux `struct path` pair directly on every
    /// pathname syscall; the rendered root remains owned by the full snapshot
    /// for proc/getcwd consumers. # C: O(1)
    pub fn root_vfs(&self) -> Option<VfsPath> { self.state.lock().root_vfs.clone() }

    /// `umask(2)`: install `mask & S_IRWXUGO` and return
    /// the PREVIOUS mask. # C: O(1)
    pub fn swap_umask(&self, mask: u32) -> u32 {
        self.umask.swap(mask & UMASK_MASK, Ordering::AcqRel)
    }

    /// Current `fs_struct.umask`. # C: O(1)
    pub fn umask(&self) -> u32 { self.umask.load(Ordering::Acquire) }

    /// Replace the current working directory after lookup completed. # C: O(1)
    pub fn set_cwd(&self, cwd: String, cwd_vfs: VfsPath) {
        let old = {
            let mut state = self.state.lock();
            (core::mem::replace(&mut state.cwd, cwd), state.cwd_vfs.replace(cwd_vfs))
        };
        drop(old);
    }

    /// Replace the chroot root after lookup and permission checks completed. # C: O(1)
    pub fn set_root(&self, root: String, root_vfs: VfsPath) {
        let old = {
            let mut state = self.state.lock();
            (core::mem::replace(&mut state.root, root), state.root_vfs.replace(root_vfs))
        };
        drop(old);
    }

    /// Repoint root and pwd that refer exactly to a pivoted mount root. # C: O(1)
    pub fn repoint_old_root(&self, old: &VfsPath, replacement: &VfsPath) {
        let displaced = {
            let mut state = self.state.lock();
            let root = repoint(&mut state.root_vfs, old, replacement);
            let cwd = repoint(&mut state.cwd_vfs, old, replacement);
            (root, cwd)
        };
        drop(displaced);
    }

    /// Acquire both destination mounts before committing a namespace remap.
    /// Revalidate the source pair against concurrent chdir, chroot or pivot. # C: O(retries × map)
    pub fn remap_mount_ids(&self, mount_map: &[(u64, u64)]) -> vfs::KResult<()> {
        loop {
            let (root, cwd) = self.path_pair();
            let new_paths = remap_pair(&root, &cwd, mount_map);
            let mut state = self.state.lock();
            if !same_path(&root, &state.root_vfs) || !same_path(&cwd, &state.cwd_vfs) {
                drop(state);
                continue;
            }
            let (new_root, new_cwd) = new_paths?;
            let old_root = new_root.and_then(|path| state.root_vfs.replace(path));
            let old_cwd = new_cwd.and_then(|path| state.cwd_vfs.replace(path));
            drop(state);
            drop((old_root, old_cwd));
            return Ok(());
        }
    }
}

impl super::Task {
    /// Obtain the shared Linux-style filesystem owner. # C: O(1)
    pub fn fs_context(&self) -> Option<Arc<FsContext>> { self.fs_context.lock().clone() }

    /// Snapshot whether root and pwd are identical without cloning the
    /// fs-context owner. Outer `None` means no live owner; inner `None` means
    /// both paths identify the same mount+dentry. # C: O(1)
    pub fn fs_distinct_path_pair(&self) -> Option<Option<(Option<VfsPath>, VfsPath)>> {
        let owner = self.fs_context.lock();
        Some(owner.as_ref()?.distinct_path_pair())
    }

    /// Detach this task's fs_struct. The final sharer puts root and pwd
    /// after releasing the task slot lock. # C: O(1) + final path release
    pub fn exit_fs(&self) {
        let old = self.fs_context.lock().take();
        drop(old);
    }

    /// Pin both mounted directory identities under one fs_struct state lock.
    /// Early boot paths without a mount id require namespace resolution. # C: O(1)
    pub fn mounted_root_and_cwd(&self) -> Option<(VfsPath, VfsPath)> {
        let (root, cwd) = self.fs_context()?.path_pair();
        let (root, cwd) = (root?, cwd?);
        if root.mnt_id() == vfs::mount::MNT_ID_NONE || cwd.mnt_id() == vfs::mount::MNT_ID_NONE {
            return None;
        }
        Some((root, cwd))
    }

    /// Read the current working `struct path` directly from the shared
    /// filesystem owner. # C: O(1)
    pub fn fs_cwd_vfs(&self) -> Option<VfsPath> { self.fs_context()?.cwd_vfs() }

    /// Read the current root `struct path` directly from the shared filesystem
    /// owner, avoiding the rendered-string snapshot on the lookup hot path.
    /// # C: O(1)
    pub fn fs_root_vfs(&self) -> Option<VfsPath> { self.fs_context()?.root_vfs() }

    /// Clone a coherent root/pwd state without exposing task storage. # C: O(1)
    pub fn fs_context_snapshot(&self) -> Option<FsContextSnapshot> { Some(self.fs_context()?.snapshot()) }

    /// Inherit a parent's filesystem context for clone/fork.  `share` is true
    /// only for `CLONE_FS`; ordinary fork receives an independent owner. # C: O(1)
    pub fn inherit_fs_context_from(&self, parent: &super::Task, share: bool) {
        let inherited = parent.fs_context();
        let context = inherited.map(|fs| if share { fs } else { Arc::new(FsContext::from_snapshot(fs.snapshot())) });
        let old = core::mem::replace(&mut *self.fs_context.lock(), context);
        drop(old);
    }

    /// Copy-on-write this task's filesystem owner for `unshare(CLONE_FS)` and
    /// mount-namespace changes that must not alter CLONE_FS siblings. # C: O(1)
    pub fn unshare_fs_context(&self) {
        let Some(current) = self.fs_context() else { return };
        let replacement = Arc::new(FsContext::from_snapshot(current.snapshot()));
        let old = {
            let mut slot = self.fs_context.lock();
            if slot.is_none() { return; }
            slot.replace(replacement)
        };
        drop(old);
    }

    /// Linux `fs->users`: how many tasks share this `fs_struct`.
    ///
    /// `mntns_install` refuses `setns(CLONE_NEWNS)` unless this is exactly 1
    /// — stricter than `fs_context_shared_outside_thread_group`'s
    /// `LSM_UNSAFE_SHARE` rule, because re-rooting moves cwd and root for
    /// EVERY sharer, including a `CLONE_FS` thread in the caller's own group.
    /// # C: O(1)
    pub fn fs_context_users(&self) -> usize {
        self.fs_context.lock().as_ref().map_or(0, Arc::strong_count)
    }

    /// Whether two tasks reference the same `CLONE_FS` owner. # C: O(1)
    pub fn shares_fs_context_with(&self, other: &super::Task) -> bool {
        let Some(mine) = self.fs_context() else { return false };
        other.fs_context().is_some_and(|fs| Arc::ptr_eq(&mine, &fs))
    }

    /// Linux `check_unsafe_exec`'s `LSM_UNSAFE_SHARE`:
    /// `p->fs->users > n_fs`, where `n_fs` counts this task plus the threads of
    /// its own group that share the owner. A task OUTSIDE the thread group
    /// holding the same `fs_struct` can rewrite cwd/root while the exec is in
    /// flight, so `cap_bprm_creds_from_file` refuses the setuid transition.
    /// # C: O(threads in group)
    pub fn fs_context_shared_outside_thread_group(&self) -> bool {
        let Some(mine) = self.fs_context() else { return false };
        // One of the strong refs is the clone just taken; the rest are tasks.
        let users = Arc::strong_count(&mine) - 1;
        let mut n_fs = 1usize;
        for (_vtid, tid) in crate::registry::thread_entries(self.tgid.load(Ordering::Acquire)) {
            if tid == self.tid { continue; }
            if let Some(t) = crate::registry::lookup(tid) {
                if t.fs_context().is_some_and(|fs| Arc::ptr_eq(&fs, &mine)) { n_fs += 1; }
            }
        }
        users > n_fs
    }

    /// Replace the current working directory after successful lookup. # C: O(1)
    pub fn set_fs_cwd(&self, cwd: String, cwd_vfs: VfsPath) { self.fs_context().expect("chdir requires live fs").set_cwd(cwd, cwd_vfs); }

    /// Replace the chroot resolution root after successful lookup. # C: O(1)
    pub fn set_fs_root(&self, root: String, root_vfs: VfsPath) { self.fs_context().expect("chroot requires live fs").set_root(root, root_vfs); }

    /// `umask(2)`: swap the shared filesystem owner's mask, returning the
    /// previous one. # C: O(1)
    pub fn swap_umask(&self, mask: u32) -> u32 { self.fs_context().expect("umask requires live fs").swap_umask(mask) }

    /// Creation mask applied by open/mkdir/mknod (Linux `current_umask()`).
    /// # C: O(1)
    pub fn umask(&self) -> u32 { self.fs_context().expect("file creation requires live fs").umask() }

    /// Repoint this task's context during pivot_root's `chroot_fs_refs`. # C: O(1)
    pub fn repoint_fs_old_root(&self, old: &VfsPath, replacement: &VfsPath) {
        if let Some(fs) = self.fs_context() { fs.repoint_old_root(old, replacement); }
    }

    /// Rewrite this task's path mount ids after its filesystem owner was made
    /// private for a mount namespace transition. # C: O(paths × map)
    pub fn remap_fs_mount_ids(&self, mount_map: &[(u64, u64)]) -> vfs::KResult<()> {
        self.fs_context().ok_or(vfs::VfsError::Esrch)?.remap_mount_ids(mount_map)
    }
}

fn repoint(slot: &mut Option<VfsPath>, old: &VfsPath, new: &VfsPath) -> Option<VfsPath> {
    let path = slot.as_ref()?;
    if path.mnt_id() == old.mnt_id() && Arc::ptr_eq(path.dentry(), old.dentry()) {
        return slot.replace(new.clone());
    }
    None
}

fn same_path(left: &Option<VfsPath>, right: &Option<VfsPath>) -> bool {
    match (left, right) {
        (Some(a), Some(b)) => a.mnt_id() == b.mnt_id() && Arc::ptr_eq(a.dentry(), b.dentry())
            && Arc::ptr_eq(a.inode(), b.inode()) && a.last_component == b.last_component,
        (None, None) => true,
        _ => false,
    }
}

fn remap_pair(root: &Option<VfsPath>, cwd: &Option<VfsPath>, map: &[(u64, u64)])
    -> vfs::KResult<(Option<VfsPath>, Option<VfsPath>)> {
    let rebind = |source: &Option<VfsPath>| {
        let Some(path) = source else { return Ok(None) };
        let Some((_, target)) = map.iter().find(|(old, new)| *old == path.mnt_id() && old != new)
            else { return Ok(None) };
        if *target == vfs::mount::MNT_ID_NONE { return Err(vfs::VfsError::Estale); }
        path.with_mount_id(*target).map(Some)
    };
    Ok((rebind(root)?, rebind(cwd)?))
}

#[cfg(test)]
mod tests;
