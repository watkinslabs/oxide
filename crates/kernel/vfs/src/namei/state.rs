//! Owning name-resolution state and bounded rename restart policy.
use alloc::sync::Arc;
use crate::{Dentry, KResult, VfsError};
use super::{Cred, LookupFlags, VfsPath};

pub struct Nameidata {
    pub current: VfsPath,
    pub root: VfsPath,
    pub depth: u32,
    pub total_link_count: u32,
    pub flags: LookupFlags,
    pub cred: Cred,
    pub rcu: bool,
}

const MAX_WALK_RESTARTS: u32 = 16;
pub(crate) enum WalkOutcome { Done(VfsPath), Restart }

impl Nameidata {
    /// Resolve legacy bare bases to retained namespace positions. # C: O(mount depth)
    pub fn new(start: Arc<Dentry>, root: Arc<Dentry>, flags: LookupFlags, cred: Cred) -> KResult<Self> {
        let namespace = crate::mount::current_namespace();
        let ns = namespace.id();
        let retain = |dentry: Arc<Dentry>| -> KResult<VfsPath> {
            let (id, dentry) = crate::mount::namespace_root_path(ns, &dentry)
                .unwrap_or_else(|| (crate::mount::containing_mount_id(ns, &dentry), dentry));
            let inode = dentry.inode().ok_or(VfsError::Enoent)?;
            let mut path = VfsPath::new(id, dentry, inode, None)?;
            path.follow_mounts()?;
            Ok(path)
        };
        let root = retain(root)?;
        let start = retain(start)?;
        Self::from_paths(start, root, flags, cred)
    }

    /// Acquire published numeric bases once; owned callers use from_paths. # C: O(log mounts)
    pub fn new_at(start: Arc<Dentry>, start_id: u64, root: Arc<Dentry>, root_id: u64,
        flags: LookupFlags, cred: Cred) -> KResult<Self> {
        let inode = start.inode().ok_or(VfsError::Enoent)?;
        let root_inode = if Arc::ptr_eq(&start, &root) { inode.clone() }
            else { root.inode().ok_or(VfsError::Enoent)? };
        let start = VfsPath::new(start_id, start, inode, None)?;
        let root = VfsPath::new(root_id, root, root_inode, None)?;
        Self::from_paths(start, root, flags, cred)
    }

    /// Start from already-owned paths, including namespace-detached mounts. # C: O(1)
    pub fn from_paths(current: VfsPath, root: VfsPath, flags: LookupFlags, cred: Cred) -> KResult<Self> {
        let root = if flags.in_root || flags.beneath_exdev { current.clone() } else { root };
        let rcu = flags.rcu;
        Ok(Self { current, root, depth: 0, total_link_count: 0, flags, cred, rcu })
    }

    /// Reset to the retained resolution root. # C: O(1)
    pub(super) fn to_root(&mut self) -> KResult<()> {
        self.current = self.root.clone();
        Ok(())
    }

    /// Ascend and clamp at the exact retained mount/dentry resolution root. # C: O(mount depth)
    pub(super) fn handle_dotdot(&mut self) -> KResult<bool> {
        loop {
            if self.current.mnt_id() == self.root.mnt_id()
                && Arc::ptr_eq(self.current.dentry(), self.root.dentry()) { return Ok(true); }
            if self.current.dentry().is_root() && self.current.mnt_id() != self.root.mnt_id() {
                if let Some((point, parent)) = crate::mount::mountpoint_of(self.current.mnt_id()) {
                    let inode = point.inode().ok_or(VfsError::Enoent)?;
                    self.current = VfsPath::new(parent, point, inode, None)?;
                    continue;
                }
            }
            break;
        }
        if let Some(parent) = self.current.dentry().parent() {
            if let Some(inode) = parent.inode() { self.current.set_dentry(parent, inode); }
        }
        Ok(false)
    }

    /// Leave lazy mode on error; retained paths are released by the resolver. # C: O(1)
    pub(super) fn terminate_walk(&mut self, error: VfsError) -> VfsError {
        self.rcu = false;
        error
    }

    /// Validate rename sequences before leaving lazy mode. # C: O(1)
    pub(super) fn unlazy_walk(&mut self, child: &Arc<Dentry>, seq: u32, global: u32) -> bool {
        if !self.rcu { return true; }
        self.rcu = false;
        !child.read_seqretry(seq) && !crate::dcache::rename_lock_retry(global)
    }

    /// Resolve with the existing bounded rename-restart policy. # C: O(restarts × components)
    pub fn walk(&mut self, path: &str) -> KResult<VfsPath> {
        let start = self.current.clone();
        let mut attempt = 0;
        loop {
            match self.walk_inner(path, attempt < MAX_WALK_RESTARTS) {
                Ok(WalkOutcome::Done(path)) => return Ok(path),
                Ok(WalkOutcome::Restart) => {
                    attempt += 1;
                    self.current = start.clone();
                    self.depth = 0;
                    self.total_link_count = 0;
                }
                Err(error) => return Err(self.terminate_walk(error)),
            }
        }
    }
}
