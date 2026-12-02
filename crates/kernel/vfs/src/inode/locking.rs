use super::model::Inode;
use super::rwsem::{InodeRwsem, InodeRwsemReadGuard, InodeRwsemWriteGuard};

/// Exclusive `i_rwsem` ownership for one inode mutation. The wrapper keeps
/// the generic rwsem guard's semantics while allowing the profiler to measure
/// only the Linux `inode_lock()` owner, separate from `file->f_pos_lock`.
pub struct InodeWriteGuard<'a> {
    inner: InodeRwsemWriteGuard<'a>,
    #[cfg(feature = "debug-resolve-cost")]
    _hold_cost: crate::resolve_cost::Span,
}

impl core::ops::Deref for InodeWriteGuard<'_> {
    type Target = ();
    fn deref(&self) -> &Self::Target { &self.inner }
}

impl core::ops::DerefMut for InodeWriteGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.inner }
}

impl Inode {
    /// `inode_lock`. # C: O(contention)
    pub fn inode_lock(&self) -> InodeWriteGuard<'_> {
        #[cfg(feature = "debug-resolve-cost")]
        let _cost = crate::resolve_cost::writer_lock();
        let guard = self.i_rwsem.write();
        #[cfg(feature = "debug-resolve-cost")]
        drop(_cost);
        InodeWriteGuard {
            inner: guard,
            #[cfg(feature = "debug-resolve-cost")]
            _hold_cost: crate::resolve_cost::inode_writer_hold(),
        }
    }
    /// `inode_lock_shared`. # C: O(contention)
    pub fn inode_lock_shared(&self) -> InodeRwsemReadGuard<'_> { self.i_rwsem.read() }
    /// Raw `i_rwsem` handle, for the `lock_rename` ordering helper. # C: O(1)
    fn i_rwsem(&self) -> &InodeRwsem { &self.i_rwsem }
}

/// Explicit-release spelling for `i_rwsem` guards. # C: O(1)
pub fn inode_unlock<G>(guard: G) { drop(guard); }

/// Ordered exclusive `i_rwsem` ownership for two non-directory inodes.
pub struct TwoInodeLockGuard<'a> {
    _second: Option<InodeRwsemWriteGuard<'a>>,
    _first: InodeRwsemWriteGuard<'a>,
}

/// Lock two non-directories in stable address order. # C: O(contention)
pub fn lock_two_nondirectories<'a>(a: &'a Inode, b: &'a Inode) -> TwoInodeLockGuard<'a> {
    let (first, second) = if core::ptr::from_ref(a) <= core::ptr::from_ref(b) { (a, b) } else { (b, a) };
    let first_lock = first.i_rwsem().write();
    let second_lock = (!core::ptr::eq(first, second)).then(|| second.i_rwsem().write());
    TwoInodeLockGuard { _first: first_lock, _second: second_lock }
}

/// Held `i_rwsem` exclusive locks for a (possibly cross-directory) rename.
pub struct RenameLockGuard<'a> {
    _second: Option<InodeRwsemWriteGuard<'a>>,
    _first: InodeRwsemWriteGuard<'a>,
    _topology: Option<crate::rwsem::VfsRwsemWriteGuard<'a, sync::Superblock>>,
}

/// Hold the parents through backend rename and dcache publication. Cross-directory
/// moves stabilize topology on the superblock and acquire ancestors first.
/// Disconnected directory trees cannot participate in the same rename. # C: O(depth)
pub fn lock_rename<'a>(sb: Option<&'a crate::SuperBlock>, old: &'a crate::VfsPath,
                       new: &'a crate::VfsPath) -> crate::KResult<RenameLockGuard<'a>> {
    use alloc::sync::Arc;
    if Arc::ptr_eq(&old.dentry(), &new.dentry()) {
        return Ok(RenameLockGuard { _first: old.inode().i_rwsem().write(), _second: None, _topology: None });
    }
    let topology = sb.ok_or(crate::VfsError::Exdev)?.s_vfs_rename_mutex.write();
    let mut ancestor = old.dentry().clone();
    while !Arc::ptr_eq(&ancestor, &new.dentry()) {
        let Some(parent) = ancestor.parent() else { break; };
        ancestor = parent;
    }
    let (first, second) = if Arc::ptr_eq(&ancestor, &new.dentry()) {
        (&new.inode(), &old.inode())
    } else {
        if !new.dentry().is_subdir_of(&ancestor) { return Err(crate::VfsError::Exdev); }
        (&old.inode(), &new.inode())
    };
    let first_lock = first.i_rwsem().write();
    let second_lock = (!Arc::ptr_eq(first, second)).then(|| second.i_rwsem().write());
    Ok(RenameLockGuard { _first: first_lock, _second: second_lock, _topology: Some(topology) })
}

/// Explicit release for [`lock_rename`]. # C: O(1)
pub fn unlock_rename(lock: RenameLockGuard<'_>) { drop(lock); }
