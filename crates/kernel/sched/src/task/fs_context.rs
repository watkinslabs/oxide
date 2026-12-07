//! Task filesystem-context ownership (`fs_struct` analogue).
//!
//! One `FsContext` owns the canonical VFS root/pwd paths. Readers borrow an
//! immutable publication under RCU; writers replace the publication and
//! retire the old path pins after the overlapping readers finish.

use alloc::sync::Arc;

use core::sync::atomic::{AtomicU32, Ordering};

use sync::RcuReadGuard;
use vfs::VfsPath;

/// `S_IRWXUGO` — the only bits `umask(2)` retains (Linux: `mask & S_IRWXUGO`).
/// # C: O(1)
pub const UMASK_MASK: u32 = 0o777;

/// Boot/init `fs_struct.umask` before any `umask(2)` call.
const UMASK_DEFAULT: u32 = 0o022;

/// Owned snapshot of one filesystem context. The VFS paths retain their
/// dentry/inode references after the RCU read section ends. Mount lifetime
/// ownership is supplied by the VFS path contract.
#[derive(Clone)]
pub struct FsContextSnapshot {
    cwd_vfs: Option<VfsPath>,
    root_vfs: Option<VfsPath>,
    umask:   u32,
}

impl FsContextSnapshot {
    /// Rendered current directory derived from the canonical VFS path. # C: O(depth)
    pub fn cwd(&self) -> alloc::string::String { render(&self.cwd_vfs) }

    /// Current directory path retained for name resolution. # C: O(1)
    pub fn cwd_vfs(&self) -> Option<VfsPath> { self.cwd_vfs.clone() }

    /// Rendered chroot path derived from the canonical VFS path. # C: O(depth)
    pub fn root(&self) -> alloc::string::String { render(&self.root_vfs) }

    /// Chroot path retained for absolute name resolution. # C: O(1)
    pub fn root_vfs(&self) -> Option<VfsPath> { self.root_vfs.clone() }

    /// `fs_struct.umask` at snapshot time. # C: O(1)
    pub fn umask(&self) -> u32 { self.umask }
}

#[derive(Clone)]
struct FsContextState {
    cwd_vfs: Option<VfsPath>,
    root_vfs: Option<VfsPath>,
}

impl FsContextState {
    fn snapshot(&self, umask: u32) -> FsContextSnapshot {
        FsContextSnapshot {
            cwd_vfs: self.cwd_vfs.clone(), root_vfs: self.root_vfs.clone(),
            umask,
        }
    }
}

/// Linux-shaped shared filesystem owner (`struct fs_struct`).  Task cloning
/// either shares this `Arc` for `CLONE_FS` or constructs a new owner from a
/// snapshot. One writer lock serializes immutable root/pwd publications;
/// readers borrow one coherent publication under RCU.
pub struct FsContext {
    state: super::rcu_owner::RcuOwner<FsContextState>,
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
        Self { state: super::rcu_owner::RcuOwner::new(FsContextState {
            cwd_vfs: root.clone(), root_vfs: root,
        }), umask: AtomicU32::new(UMASK_DEFAULT) }
    }

    /// Construct an independent filesystem owner from an owned snapshot. # C: O(1)
    pub fn from_snapshot(snapshot: FsContextSnapshot) -> Self {
        Self { state: super::rcu_owner::RcuOwner::new(FsContextState {
            cwd_vfs: snapshot.cwd_vfs, root_vfs: snapshot.root_vfs,
        }), umask: AtomicU32::new(snapshot.umask) }
    }

    /// Clone one coherent root/pwd RCU publication. # C: O(1)
    pub fn snapshot(&self) -> FsContextSnapshot {
        let umask = self.umask.load(Ordering::Acquire);
        let guard = sync::rcu_read_lock();
        self.state.read(&guard).snapshot(umask)
    }

    /// Pin one coherent root/cwd pair. # C: O(1)
    pub fn path_pair(&self) -> (Option<VfsPath>, Option<VfsPath>) {
        let guard = sync::rcu_read_lock();
        let state = self.state.read(&guard);
        (state.root_vfs.clone(), state.cwd_vfs.clone())
    }

    /// Borrow the coherent root/pwd pair from one RCU publication. # C: O(1)
    fn with_paths<R>(&self, guard: &RcuReadGuard,
        f: impl FnOnce(Option<&VfsPath>, Option<&VfsPath>) -> R) -> R {
        let state = self.state.read(guard);
        f(state.root_vfs.as_ref(), state.cwd_vfs.as_ref())
    }

    /// Read the live `fs_struct.pwd` path. # C: O(1)
    pub fn cwd_vfs(&self) -> Option<VfsPath> {
        let guard = sync::rcu_read_lock();
        self.state.read(&guard).cwd_vfs.clone()
    }

    /// Read the live `fs_struct.root` path. Path lookup uses this VFS identity
    /// directly on every pathname syscall. # C: O(1)
    pub fn root_vfs(&self) -> Option<VfsPath> {
        let guard = sync::rcu_read_lock();
        self.state.read(&guard).root_vfs.clone()
    }

    /// `umask(2)`: install `mask & S_IRWXUGO` and return
    /// the PREVIOUS mask. # C: O(1)
    pub fn swap_umask(&self, mask: u32) -> u32 {
        self.umask.swap(mask & UMASK_MASK, Ordering::AcqRel)
    }

    /// Current `fs_struct.umask`. # C: O(1)
    pub fn umask(&self) -> u32 { self.umask.load(Ordering::Acquire) }

    /// Replace the current working directory after lookup completed. # C: O(1)
    pub fn set_cwd(&self, cwd_vfs: VfsPath) {
        self.state.update(move |state| (FsContextState {
            cwd_vfs: Some(cwd_vfs), root_vfs: state.root_vfs.clone(),
        }, ()))
    }

    /// Replace the chroot root after lookup and permission checks completed. # C: O(1)
    pub fn set_root(&self, root_vfs: VfsPath) {
        self.state.update(move |state| (FsContextState {
            cwd_vfs: state.cwd_vfs.clone(), root_vfs: Some(root_vfs),
        }, ()))
    }

    /// Repoint root and pwd that refer exactly to a pivoted mount root. # C: O(1)
    pub fn repoint_old_root(&self, old: &VfsPath, replacement: &VfsPath) {
        self.state.update(|state| {
            let mut next = state.clone();
            repoint(&mut next.root_vfs, old, replacement);
            repoint(&mut next.cwd_vfs, old, replacement);
            (next, ())
        })
    }

    /// Acquire both destination mounts and publish one namespace remap. # C: O(map)
    pub fn remap_mount_ids(&self, mount_map: &[(u64, u64)]) -> vfs::KResult<()> {
        self.state.try_update(|state| {
            let (new_root, new_cwd) = remap_pair(&state.root_vfs, &state.cwd_vfs, mount_map)?;
            Ok((FsContextState {
                root_vfs: new_root.or_else(|| state.root_vfs.clone()),
                cwd_vfs: new_cwd.or_else(|| state.cwd_vfs.clone()),
            }, ()))
        })
    }
}

impl super::Task {
    /// Obtain the shared Linux-style filesystem owner. # C: O(1)
    pub fn fs_context(&self) -> Option<Arc<FsContext>> {
        let guard = sync::rcu_read_lock();
        self.fs_context.read(&guard).clone()
    }

    /// Run one current-task root/pwd read under a single RCU section. # C: O(1) + f
    pub fn with_fs_paths<R>(&self,
        f: impl FnOnce(Option<&VfsPath>, Option<&VfsPath>) -> R) -> Option<R> {
        let guard = sync::rcu_read_lock();
        let fs = self.fs_context.read(&guard).as_ref()?;
        Some(fs.with_paths(&guard, f))
    }

    /// Detach this task's fs_struct; the final sharer's paths retire after the
    /// overlapping RCU readers finish. # C: O(1) + deferred final path release
    pub fn exit_fs(&self) {
        let old = self.fs_context.update(|current| (None, current.clone()));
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
        let old = self.fs_context.update(move |current| (context, current.clone()));
        drop(old);
    }

    /// Copy-on-write this task's filesystem owner for `unshare(CLONE_FS)` and
    /// mount-namespace changes that must not alter CLONE_FS siblings. # C: O(1)
    pub fn unshare_fs_context(&self) {
        let Some(current) = self.fs_context() else { return };
        let replacement = Arc::new(FsContext::from_snapshot(current.snapshot()));
        let old = self.fs_context.update(move |slot| {
            if slot.is_none() { return (None, None); }
            (Some(replacement), slot.clone())
        });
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
        let guard = sync::rcu_read_lock();
        self.fs_context.read(&guard).as_ref().map_or(0, Arc::strong_count)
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
    pub fn set_fs_cwd(&self, cwd_vfs: VfsPath) { self.fs_context().expect("chdir requires live fs").set_cwd(cwd_vfs); }

    /// Replace the chroot resolution root after successful lookup. # C: O(1)
    pub fn set_fs_root(&self, root_vfs: VfsPath) { self.fs_context().expect("chroot requires live fs").set_root(root_vfs); }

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

fn render(path: &Option<VfsPath>) -> alloc::string::String {
    path.as_ref().map_or_else(|| alloc::string::String::from("/"),
        |path| vfs::mount::render_path_from_root(path, None).0)
}

fn repoint(slot: &mut Option<VfsPath>, old: &VfsPath, new: &VfsPath) -> Option<VfsPath> {
    let path = slot.as_ref()?;
    if path.mnt_id() == old.mnt_id() && Arc::ptr_eq(path.dentry(), old.dentry()) {
        return slot.replace(new.clone());
    }
    None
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
