use alloc::sync::Arc;

mod mountfs;

use super::inode::{build_file_inode, build_stat_inode, ext4_wrap_ino};
use super::state::RootfsState;

pub use mountfs::Ext4Mount;

pub(crate) use crate::dir::dirent_dt;

/// Linux ext4 `PROJINHERIT` boundary check: hardlink/rename into a project
/// inheriting directory requires the moved inode's project id to match the
/// destination directory, otherwise `-EXDEV`. # C: O(1) inode reads
pub(crate) fn project_inherit_allows_child(
    mount: &crate::Mount,
    parent_ino: u32,
    child_ino: u32,
) -> Result<(), vfs::VfsError> {
    let parent = mount.read_inode(parent_ino).map_err(|_| vfs::VfsError::Eio)?;
    if parent.i_flags & vfs::inode::FS_PROJINHERIT_FL == 0 { return Ok(()); }
    let child = mount.read_inode(child_ino).map_err(|_| vfs::VfsError::Eio)?;
    if parent.i_projid == child.i_projid { Ok(()) } else { Err(vfs::VfsError::Exdev) }
}

pub(crate) fn namei_error_from_mount(e: crate::MountError) -> vfs::VfsError {
    match e {
        crate::MountError::JournalAborted => vfs::VfsError::Erofs,
        crate::MountError::Dir(crate::dir::DirError::Exists) => vfs::VfsError::Eexist,
        crate::MountError::NotFound | crate::MountError::Dir(crate::dir::DirError::NotFound) => vfs::VfsError::Enoent,
        crate::MountError::NotDir => vfs::VfsError::Enotdir,
        crate::MountError::NoSpace | crate::MountError::DirFull
            | crate::MountError::Dir(crate::dir::DirError::Full) => vfs::VfsError::Enospc,
        crate::MountError::Inode(crate::InodeError::BadLen)
            | crate::MountError::Dir(crate::dir::DirError::BadNameLen)
            | crate::MountError::UnsupportedFeature => vfs::VfsError::Einval,
        crate::MountError::Quota(e) => e,
        other => {
            #[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
            crate::rootfs::fserror::log_eio(b"namei", &other);
            let _ = other;
            vfs::VfsError::Eio
        }
    }
}

struct OrphanWriter(alloc::sync::Arc<vfs::SuperBlock>);

impl Drop for OrphanWriter {
    fn drop(&mut self) { self.0.sb_end_intwrite(); }
}

impl RootfsState {
    /// A freshly allocated ext4 inode number may have a stale VFS inode-cache
    /// slot from a prior unlinked object with the same ino. Drop it before
    /// wrapping the new on-disk type, or `iget` can return the old FileType.
    /// # C: O(log N_ino)
    pub(crate) fn forget_created_ino(&self, ino: u32) {
        if let Some(sb) = self.i_sb() { sb.iforget(ext4_wrap_ino(ino)); }
    }

    /// Wrap `ino` (any type): regular → writeable file inode; else
    /// stat-only inode. Both carry `self` (via `i_private`) so ops route
    /// through this mount.
    /// # C: O(1) inode read
    pub fn wrap_any_ino(self: &Arc<Self>, ino: u32) -> Option<vfs::InodeHold> {
        // Linux's iget fast path finds an already resident inode before
        // touching the inode table.  Preserve that ordering here: the VFS
        // inode cache is the identity owner, so a live hit is already the
        // authoritative object and its type is already known.
        if let Some(sb) = self.i_sb() {
            if let Some(cached) = sb.ilookup_hold(ext4_wrap_ino(ino)) {
                return Some(cached);
            }
        }
        let inode = self.mount.read_inode(ino).ok()?;
        // The type probe already fetched the authoritative inode image.  Keep
        // that image as the constructor input; routing regular files through
        // `wrap_file` here would read the same inode-table slot a second time
        // on every dcache miss.  Linux's ext4_lookup/iget path initializes the
        // cached inode from the one image it loaded for the lookup.
        if inode.is_reg() { return Some(self.wrap_file_from_inode(ino, &inode)); }
        // Map every ext4 `S_IFMT` type to its VFS `FileType` (not just
        // dir/link → Regular): a char/block node must surface as CharDev/
        // BlockDev so `getattr` reports `st_rdev`, and FIFO/SOCK so stat's
        // mode type-bits are correct.
        let ft = match inode.mode & crate::inode::S_IFMT {
            crate::inode::S_IFDIR  => vfs::FileType::Directory,
            crate::inode::S_IFLNK  => vfs::FileType::Symlink,
            crate::inode::S_IFCHR  => vfs::FileType::CharDev,
            crate::inode::S_IFBLK  => vfs::FileType::BlockDev,
            crate::inode::S_IFIFO  => vfs::FileType::Fifo,
            crate::inode::S_IFSOCK => vfs::FileType::Socket,
            _                     => vfs::FileType::Regular,
        };
        let size = inode.size as u64;
        let perm = inode.mode & 0o7777;
        // `st_rdev` is only meaningful for CHR/BLK; ext4 stores it inline.
        let rdev = if matches!(ft, vfs::FileType::CharDev | vfs::FileType::BlockDev) { inode.rdev() } else { 0 };
        let nlink = inode.links_count as u32;
        let (uid, gid, projid) = (inode.uid, inode.gid, inode.i_projid);
        let times = inode.times();
        let generation = inode.generation;
        let raw_flags = inode.i_flags;
        let blocks = inode.i_blocks;
        let raw = Arc::new(inode);
        let st = self.clone();
        let build = move || vfs::InodeHold::adopt(build_stat_inode(st, ino, ft, perm, size, nlink, rdev, uid, gid, projid, times, generation, raw_flags, blocks, raw));
        // Route through the SB inode cache so a repeated lookup of the same ino
        // returns the SAME `Arc` (shared inode identity, Linux `iget`). Before
        // the SB is back-stamped (during `fs.root()`) build directly.
        Some(match self.i_sb() {
            Some(sb) => sb.iget(ext4_wrap_ino(ino), build),
            None => build(),
        })
    }

    /// Wrap the regular file just written by `init_inode`, using the in-memory
    /// `Inode` the create returned instead of reading the slot back off disk.
    ///
    /// Linux never re-reads what it just allocated: a successful create
    /// instantiates the dentry directly from the live in-memory inode it just
    /// built. Round-tripping through the disk made every create depend on an
    /// inode-table read that
    /// can legitimately fail (`BadChecksum`, `BlockIo`, a torn group descriptor)
    /// and collapsed all of them into a bare `EIO` from a create that had in
    /// fact SUCCEEDED — the boot's
    /// `openat-create /var/log/journal/<id>/user-1000.journal err=5`. Infallible
    /// by construction, and one fewer metadata read per create.
    /// # C: O(1), no I/O
    pub fn wrap_created_file(self: &Arc<Self>, ino: u32, inode: &crate::inode::Inode) -> vfs::InodeHold {
        let st = self.clone();
        let (uid, gid, projid) = (inode.uid, inode.gid, inode.i_projid);
        let (size, mode, nlink, times) = (inode.size, inode.mode, inode.links_count as u32, inode.times());
        let blocks = inode.i_blocks as u64;
        let generation = inode.generation;
        let raw_flags = inode.i_flags;
        let build = move || vfs::InodeHold::adopt(build_file_inode(st, ino, mode, size, nlink, uid, gid, projid, times, blocks, generation, raw_flags));
        // Shared identity via the SB inode cache (Linux `iget`).
        match self.i_sb() {
            Some(sb) => sb.iget(ext4_wrap_ino(ino), build),
            None => build(),
        }
    }

    /// `wrap_any_ino` for an inode a create just wrote, from that struct rather
    /// than a read-back — the `mkdir` half of the same defect
    /// (`mkdir /var/log/journal/<id> err=5`). Regular files route to
    /// `wrap_created_file`; every other type builds the stat-only inode.
    /// # C: O(1), no I/O
    pub fn wrap_created_any(self: &Arc<Self>, ino: u32, inode: &crate::inode::Inode) -> vfs::InodeHold {
        if inode.is_reg() { return self.wrap_created_file(ino, inode); }
        let ft = match inode.mode & crate::inode::S_IFMT {
            crate::inode::S_IFDIR  => vfs::FileType::Directory,
            crate::inode::S_IFLNK  => vfs::FileType::Symlink,
            crate::inode::S_IFCHR  => vfs::FileType::CharDev,
            crate::inode::S_IFBLK  => vfs::FileType::BlockDev,
            crate::inode::S_IFIFO  => vfs::FileType::Fifo,
            crate::inode::S_IFSOCK => vfs::FileType::Socket,
            _                      => vfs::FileType::Regular,
        };
        let rdev = if matches!(ft, vfs::FileType::CharDev | vfs::FileType::BlockDev) { inode.rdev() } else { 0 };
        let (uid, gid, projid) = (inode.uid, inode.gid, inode.i_projid);
        let (perm, size, nlink, times) = (inode.mode & 0o7777, inode.size as u64,
                                          inode.links_count as u32, inode.times());
        let generation = inode.generation;
        let raw_flags = inode.i_flags;
        let blocks = inode.i_blocks;
        let raw = Arc::new(*inode);
        let st = self.clone();
        let build = move || vfs::InodeHold::adopt(build_stat_inode(st, ino, ft, perm, size, nlink, rdev, uid, gid, projid, times, generation, raw_flags, blocks, raw));
        match self.i_sb() {
            Some(sb) => sb.iget(ext4_wrap_ino(ino), build),
            None => build(),
        }
    }

    /// Wrap regular-file `ino` in a deferred-bytes file inode.
    /// # C: O(1) inode read
    pub fn wrap_file(self: &Arc<Self>, ino: u32) -> Option<vfs::InodeHold> {
        if let Some(sb) = self.i_sb() {
            if let Some(cached) = sb.ilookup_hold(ext4_wrap_ino(ino)) {
                if !matches!(cached.file_type(), vfs::FileType::Regular) { return None; }
                return Some(cached);
            }
        }
        let inode = self.mount.read_inode(ino).ok()?;
        if !inode.is_reg() { return None; }
        Some(self.wrap_file_from_inode(ino, &inode))
    }

    /// Build a regular-file VFS inode from an already-read ext4 inode image.
    /// Keeping this separate makes callers that have already performed the
    /// type probe share that image instead of issuing another metadata read.
    /// # C: O(1), no I/O
    fn wrap_file_from_inode(self: &Arc<Self>, ino: u32, inode: &crate::inode::Inode) -> vfs::InodeHold {
        let size = inode.size;
        let mode = inode.mode;
        let (uid, gid, projid) = (inode.uid, inode.gid, inode.i_projid);
        let times = inode.times();
        let nlink = inode.links_count as u32;
        let blocks = inode.i_blocks as u64;
        let generation = inode.generation;
        let raw_flags = inode.i_flags;
        let st = self.clone();
        let build = move || vfs::InodeHold::adopt(build_file_inode(st, ino, mode, size, nlink, uid, gid, projid, times, blocks, generation, raw_flags));
        // Shared identity via the SB inode cache (Linux `iget`).
        match self.i_sb() {
            Some(sb) => sb.iget(ext4_wrap_ino(ino), build),
            None => build(),
        }
    }

    /// Resolve `path` to a stat tuple for any file type.
    /// # C: O(path components × dir size)
    pub fn stat_path(&self, path: &[u8]) -> Option<(u32, vfs::FileType, u64)> {
        let ino = self.mount.lookup_path(path).ok()?;
        let inode = self.mount.read_inode(ino).ok()?;
        let ft = if inode.is_dir() { vfs::FileType::Directory }
                 else if inode.is_reg() { vfs::FileType::Regular }
                 else if inode.is_link() { vfs::FileType::Symlink }
                 else { vfs::FileType::Regular };
        Some((ino, ft, inode.size as u64))
    }

    /// Wrap any-type inode at `path` (stat consumers).
    /// # C: O(path components)
    pub fn lookup_inode_any(self: &Arc<Self>, path: &[u8]) -> Option<vfs::InodeHold> {
        let ino = self.lookup_path(path)?;
        self.wrap_any_ino(ino)
    }

    /// Wrap regular file at `path` (open path).
    /// # C: O(path components)
    pub fn lookup_inode(self: &Arc<Self>, path: &[u8]) -> Option<vfs::InodeHold> {
        let ino = self.mount.lookup_path(path).ok()?;
        let inode = self.mount.read_inode(ino).ok()?;
        if !inode.is_reg() { return None; }
        self.wrap_file(ino)
    }

    fn parent_inode<'a>(&self, path: &'a [u8]) -> Option<(u32, &'a [u8])> {
        let (parent, name) = split_parent_and_name(path)?;
        let pino = self.mount.lookup_path(parent).ok()?;
        Some((pino, name))
    }

    /// Create regular file at `path`.
    /// # C: O(N parent entries)
    pub fn create_at(self: &Arc<Self>, path: &[u8], mode_perm: u16) -> Option<vfs::InodeHold> {
        let (pino, name) = self.parent_inode(path)?;
        let parent = self.wrap_any_ino(pino)?;
        let ctx = vfs::CreateCtx::root();
        parent.create_child(&vfs::path_from_bytes(name), mode_perm as u32, &ctx).ok()
    }

    /// Create anonymous (O_TMPFILE) file in `dir_path`; tracked orphan.
    /// # C: O(1) inode alloc + 1 I/O
    pub fn create_anonymous_at(self: &Arc<Self>, dir_path: &[u8], mode_perm: u16) -> Option<vfs::InodeHold> {
        let dir = self.lookup_inode_any(dir_path)?;
        dir.tmpfile(mode_perm as u32, &vfs::CreateCtx::root()).ok()
    }

    /// Free orphan inode (nlink==0).
    /// # C: O(N_extents) block-free + 1 inode-free
    pub fn free_orphan_inode(&self, ino: u32) -> Result<(), vfs::VfsError> {
        let _writer = if self.mount.current_handle() { None } else if let Some(sb) = self.i_sb() {
            if !sb.sb_start_intwrite() {
                return Err(if sb.sb_rdonly() { vfs::VfsError::Erofs } else { vfs::VfsError::Ebusy });
            }
            Some(OrphanWriter(sb))
        } else { None };
        let raw = self.mount.read_inode(ino).map_err(|_| vfs::VfsError::Eio)?;
        if raw.links_count != 0 { return Ok(()); }
        let store = self.frame_stores.lock().get(&(ino, raw.generation)).and_then(alloc::sync::Weak::upgrade);
        if let Some(store) = store { store.discard_for_eviction()?; }
        self.mount.free_orphan_inode(ino).map_err(|_| vfs::VfsError::Eio)?;
        super::quota::drop_existing_inode_dquots(self, ino);
        Ok(())
    }

    /// Link an existing inode under `link_path` (linkat AT_EMPTY_PATH).
    /// # C: O(N parent entries)
    pub fn link_inode_at(&self, ino: u32, link_path: &[u8]) -> Result<(), vfs::VfsError> {
        let inode = self.mount.read_inode(ino).map_err(|_| vfs::VfsError::Eio)?;
        if inode.is_dir() { return Err(vfs::VfsError::Eperm); }
        let ftype = dirent_dt(&inode);
        let (parent_ino, name) = self.parent_inode(link_path).ok_or(vfs::VfsError::Enoent)?;
        if self.mount.lookup_path(link_path).is_ok() { return Err(vfs::VfsError::Eexist); }
        project_inherit_allows_child(&self.mount, parent_ino, ino)?;
        self.add_hard_link(parent_ino, name, ino, ftype, None).map_err(namei_error_from_mount)
    }

    /// Free-fn `unlink(2)` over this mount (no VFS dentry in play). Quota and
    /// the page cache are released by the eviction, not here — see
    /// `Mount::unlink` and `RootfsState::after_unlink`.
    /// # C: O(N parent entries) + (eviction cost when nothing holds the inode)
    pub fn unlink_at(self: &Arc<Self>, path: &[u8]) -> Result<(), vfs::VfsError> {
        let (pino, name) = self.parent_inode(path).ok_or(vfs::VfsError::Enoent)?;
        let target = self.lookup_child_ino_bytes_result(pino, name).map_err(namei_error_from_mount)?;
        let inode = self.mount.read_inode(target).map_err(|_| vfs::VfsError::Eio)?;
        if inode.is_dir() { return Err(vfs::VfsError::Eisdir); }
        let name = name.to_vec();
        let out = self.mount.run_journaled_deferred(self.mount.namespace_removal_credits(pino).map_err(namei_error_from_mount)?, |m| m.unlink(pino, &name)).map_err(namei_error_from_mount)?;
        self.after_unlink(out)
    }

    /// # C: O(N parent entries)
    pub fn symlink_at(self: &Arc<Self>, target: &[u8], link_path: &[u8]) -> Result<(), vfs::VfsError> {
        let (pino, name) = self.parent_inode(link_path).ok_or(vfs::VfsError::Enoent)?;
        let parent = self.wrap_any_ino(pino).ok_or(vfs::VfsError::Eio)?;
        parent.symlink_child(&vfs::path_from_bytes(name), target, &vfs::CreateCtx::root())
    }

    /// # C: O(N parent entries)
    pub fn mknod_at(self: &Arc<Self>, path: &[u8], mode: u16, rdev: u32) -> Result<(), vfs::VfsError> {
        let (pino, name) = self.parent_inode(path).ok_or(vfs::VfsError::Enoent)?;
        let parent = self.wrap_any_ino(pino).ok_or(vfs::VfsError::Eio)?;
        parent.mknod_child(&vfs::path_from_bytes(name), mode, rdev, &vfs::CreateCtx::root())
    }

    /// # C: O(N parent entries)
    pub fn mkdir_at(self: &Arc<Self>, path: &[u8], mode_perm: u16) -> Result<(), vfs::VfsError> {
        let (pino, name) = self.parent_inode(path).ok_or(vfs::VfsError::Enoent)?;
        let parent = self.wrap_any_ino(pino).ok_or(vfs::VfsError::Eio)?;
        parent.mkdir(&vfs::path_from_bytes(name), mode_perm as u32, &vfs::CreateCtx::root()).map(|_| ())
    }

    /// # C: O(N parent entries)
    pub fn rmdir_at(self: &Arc<Self>, path: &[u8]) -> Result<(), vfs::VfsError> {
        let (parent_path, name) = split_parent_and_name(path).ok_or(vfs::VfsError::Enoent)?;
        let pino = self.mount.lookup_path(parent_path).map_err(namei_error_from_mount)?;
        let parent = self.wrap_any_ino(pino).ok_or(vfs::VfsError::Eio)?;
        parent.rmdir(&vfs::path_from_bytes(name))
    }

    /// Hardlink `target_path` → `link_path`.
    /// # C: O(N parent entries)
    pub fn link_at(&self, target_path: &[u8], link_path: &[u8]) -> Result<(), vfs::VfsError> {
        let target = self.mount.lookup_path(target_path).map_err(|_| vfs::VfsError::Enoent)?;
        let inode = self.mount.read_inode(target).map_err(|_| vfs::VfsError::Eio)?;
        if inode.is_dir() { return Err(vfs::VfsError::Eperm); }
        let (parent_ino, name) = self.parent_inode(link_path).ok_or(vfs::VfsError::Enoent)?;
        if self.mount.lookup_path(link_path).is_ok() { return Err(vfs::VfsError::Eexist); }
        project_inherit_allows_child(&self.mount, parent_ino, target)?;
        self.add_hard_link(parent_ino, name, target, dirent_dt(&inode), None).map_err(namei_error_from_mount)
    }

    /// Publish the directory entry and updated target link metadata. # C: O(directory lookup + journal I/O)
    pub(crate) fn add_hard_link(
        &self, parent: u32, name: &[u8], ino: u32, ftype: u8, live: Option<&vfs::InodeRef>,
    ) -> Result<(), crate::MountError> {
        let sb = self.i_sb();
        let now = self.mount.current_time();
        let mut plan = crate::mount::budgets::CreditPlan::new(&self.mount);
        self.mount.plan_dir_insert(&mut plan, parent)?;
        plan.add_inode(ino)?;
        // First hard link to a tmpfile can splice its orphan predecessor.
        plan.add_unknown_metadata(1)?;
        plan.add_superblock()?;
        let result = self.mount.run_journaled_deferred(plan.finish()?, |m| {
            m.publish_namespace_link(parent, name, ino, ftype, now)
        });
        // Completed capacity growth is valid even if final insertion fails.
        if let Some(directory) = sb.as_ref().and_then(|sb| sb.ilookup(ext4_wrap_ino(parent))) {
            if let Some(data) = directory.private::<super::inode::Ext4StatData>() {
                data.invalidate_raw();
                data.refresh_namespace_size(&directory);
            }
        }
        let nlink = result?;
        if nlink == 1 { self.orphan_remove(ino); }
        if let Some(target) = live.cloned().or_else(|| sb.and_then(|sb| sb.ilookup(ext4_wrap_ino(ino)))) {
            target.set_nlink(u32::from(nlink));
            let _ = target.set_times(None, None, now);
        }
        Ok(())
    }

    /// Resolve the two pathnames of a path-based rename into the object
    /// identities the shared `ext4_rename2` core consumes. # C: O(path)
    fn rename_sides_at<'a>(self: &'a Arc<Self>, from: &[u8], to: &[u8])
        -> Result<(super::inode::RenameSides<'a>, alloc::vec::Vec<u8>, alloc::vec::Vec<u8>), vfs::VfsError>
    {
        let (parent_path, from_name) = split_parent_and_name(from).ok_or(vfs::VfsError::Enoent)?;
        let from_p = self.mount.lookup_path(parent_path).map_err(namei_error_from_mount)?;
        let (parent_path, to_name) = split_parent_and_name(to).ok_or(vfs::VfsError::Enoent)?;
        let to_p = self.mount.lookup_path(parent_path).map_err(namei_error_from_mount)?;
        let parent = self.mount.read_inode(from_p).map_err(namei_error_from_mount)?;
        let target = self.mount.lookup_in_dir(&parent, from_name).map_err(namei_error_from_mount)?;
        let dest_parent = self.mount.read_inode(to_p).map_err(namei_error_from_mount)?;
        let dest_victim = super::inode::optional_victim(self.mount.lookup_in_dir(&dest_parent, to_name))?;
        Ok((super::inode::RenameSides { st: self, from_p, to_p, target, dest_victim, ctx: None }, from_name.to_vec(), to_name.to_vec()))
    }

    /// Plain path-based rename. Shares `ext4_rename2`'s body with the
    /// `i_op->rename` entry, so ENOTEMPTY, the `..` repoint, the parent
    /// `i_links_count` fixups and the timestamp stamps cannot diverge between
    /// the two callers. # C: O(N parent entries) + 1 journaled tx
    pub fn rename_at(self: &Arc<Self>, from: &[u8], to: &[u8]) -> Result<(), vfs::VfsError> {
        let (s, from_name, to_name) = self.rename_sides_at(from, to)?;
        super::inode::rename_sides(&s, &from_name, &to_name, 0).map(|_| ())
    }

    /// `RENAME_EXCHANGE` (Linux `ext4_cross_rename`): swap the two existing
    /// entries ATOMICALLY in ONE journaled transaction — both names point at
    /// each other's inode after, neither inode's own link count moves, and a
    /// cross-parent swap repoints each directory's `..` and shifts the parent
    /// link counts by `ext4_update_dir_count`'s delta.
    /// # C: O(N parent entries) + 1 journaled tx
    pub fn exchange_at(self: &Arc<Self>, a: &[u8], b: &[u8]) -> Result<(), vfs::VfsError> {
        let (s, aname, bname) = self.rename_sides_at(a, b)?;
        if s.dest_victim.is_none() { return Err(vfs::VfsError::Enoent); }
        super::inode::rename_sides(&s, &aname, &bname, vfs::namei::RENAME_EXCHANGE).map(|_| ())
    }

    /// `RENAME_WHITEOUT` (the overlayfs lower-layer-delete primitive): rename
    /// `from`→`to` AND plant a whiteout at the vacated source — a character
    /// device with rdev 0:0 (`S_IFCHR | 0`), owner root — ATOMICALLY in ONE
    /// journaled transaction. # C: O(N parent entries) + 1 journaled tx
    pub fn whiteout_at(self: &Arc<Self>, from: &[u8], to: &[u8]) -> Result<(), vfs::VfsError> {
        let (s, from_name, to_name) = self.rename_sides_at(from, to)?;
        super::inode::rename_sides(&s, &from_name, &to_name, vfs::namei::RENAME_WHITEOUT).map(|_| ())
    }
}

/// Split `/a/b/c` into (`/a/b`, `c`). None for paths without a basename.
fn split_parent_and_name(path: &[u8]) -> Option<(&[u8], &[u8])> {
    if path.is_empty() || path[0] != b'/' { return None; }
    let pos = path.iter().rposition(|&c| c == b'/')?;
    let parent = if pos == 0 { &path[..1] } else { &path[..pos] };
    let name   = &path[pos + 1..];
    if name.is_empty() { return None; }
    Some((parent, name))
}
