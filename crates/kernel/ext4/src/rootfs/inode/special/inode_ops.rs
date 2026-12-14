use alloc::sync::Arc;
use alloc::string::String;
use alloc::vec::Vec;
use vfs::inode_ops::InodeOps;
use vfs::{FileType, Inode, InodeRef, KResult, VfsError};
use crate::rootfs::inode::data::{Ext4StatData, ext4_file_ino, get_inode_xattr, remove_inode_xattr, set_inode_xattr};
use crate::rootfs::inode::ids::ext4_wrap_ino;

/// `inode_operations` for any non-regular ext4 inode. Namespace ops gate on
/// the stored `FileType` (a non-directory rejects `lookup`/`mkdir`/... with
/// `Enotdir`, a non-symlink rejects `readlink` with `Einval`), matching the
/// old per-impl guards. Shared (ZST). # C: O(1)
pub(crate) struct Ext4StatInodeOps;

impl Ext4StatInodeOps {
    pub(super) fn data(inode: &Inode) -> KResult<&Ext4StatData> {
        inode.private::<Ext4StatData>().ok_or(VfsError::Eio)
    }

    pub(super) fn name_exists(d: &Ext4StatData, name: &[u8]) -> KResult<bool> {
        match d.st.lookup_child_ino_bytes_result(d.ino, name) {
            Ok(_) => Ok(true),
            Err(crate::MountError::NotFound) => Ok(false),
            Err(error) => Err(crate::rootfs::inode::regular::vfs_error_from_mount(error)),
        }
    }

    /// The VFS delete path has already resolved the victim under the parent's
    /// exclusive i_rwsem. Reuse that identity when it belongs to this mount,
    /// just as ext4's `->unlink`/`->rmdir` receives the dentry-selected inode.
    /// Name-only callers retain the authoritative directory lookup fallback.
    fn victim_ino(d: &Ext4StatData, victim: &InodeRef) -> Option<u32> {
        let (st, ino) = crate::rootfs::inode::data::ext4_state_of(victim)?;
        Arc::ptr_eq(&st.mount, &d.st.mount).then_some(ino)
    }

    fn create_impl(&self, inode: &Inode, name: &str, mode: u32, ctx: &vfs::CreateCtx,
                   check_existing: bool) -> KResult<vfs::InodeHold> {
        let d = Self::data(inode)?;
        if !matches!(d.ft, FileType::Directory) { return Err(VfsError::Enotdir); }
        let disk_name = crate::rootfs::inode::crypt::create_name(inode, name.as_bytes())?;
        let parent_raw = if inode.i_sb().is_some() { d.mutation_parent(inode) } else { None };
        if check_existing {
            let found = match parent_raw.as_ref() {
                Some(parent) => d.st.mount.lookup_in_dir(parent, &disk_name),
                None => d.st.lookup_child_ino_bytes_result(d.ino, &disk_name),
            };
            match found {
                Ok(_) => return Err(VfsError::Eexist),
                Err(crate::MountError::NotFound) => {}
                Err(error) => return Err(crate::rootfs::inode::regular::vfs_error_from_mount(error)),
            }
        }
        let (uid, gid, m) = d.st.mount.new_inode_owner(ctx, inode, mode as u16, 0o7777, vfs::types::S_IFREG);
        let acl = crate::acl::inherit(inode, m, ctx.umask, vfs::posix_acl::NewKind::Other)?;
        let crypt = crate::rootfs::inode::crypt::prepare_new(inode, FileType::Regular)?;
        let metadata = crate::ialloc::CreateMetadata::new(Some(&acl), crypt.as_ref().map(|v| v.context()));
        let parent_projid = inode.projid();
        let charge = || crate::rootfs::quota::charge_new_inode_with_projid(&d.st, parent_projid, uid, gid)
            .map_err(crate::MountError::Quota);
        let cleanup = || crate::rootfs::quota::rollback_new_inode_charge_with_projid(&d.st, parent_projid, uid, gid)
            .map_err(crate::MountError::Quota);
        // The mounted VFS inode is the same parent image that lookup used.
        // Standalone fixture helpers have no superblock lifetime owner.
        let created = match parent_raw.as_ref() {
            Some(parent) => d.st.mount.create_file_inode_with_metadata_parent(
                parent, &disk_name, acl.mode & 0o7777, uid, gid, &metadata, charge, cleanup),
            None => d.st.mount.create_file_inode_with_metadata(
                d.ino, &disk_name, acl.mode & 0o7777, uid, gid, &metadata, charge, cleanup),
        };
        let (ino, node) = match created {
            Ok(v) => v,
            Err(e) => {
                return Err(crate::rootfs::inode::regular::fs_err(&d.st, e));
            }
        };
        d.st.forget_created_ino(ino);
        d.refresh_namespace_size(inode);
        let child = d.st.wrap_created_file(ino, &node);
        if let Some(crypt) = crypt {
            crate::rootfs::inode::crypt::publish_new(child.inode(), crypt.finish(ino))?;
        }
        Ok(child)
    }

    fn mkdir_impl(&self, inode: &Inode, name: &str, mode: u32, ctx: &vfs::CreateCtx,
                  check_existing: bool) -> KResult<vfs::InodeHold> {
        let d = Self::data(inode)?;
        if !matches!(d.ft, FileType::Directory) { return Err(VfsError::Enotdir); }
        if !crate::rootfs::inode::links::dir_link_headroom(inode.nlink()) {
            let pdir = d.st.mount.read_inode(d.ino).map_err(crate::rootfs::inode::regular::vfs_error_from_mount)?;
            if crate::rootfs::inode::links::dir_link_max_reached(
                pdir.links_count, pdir.i_flags, d.st.mount.live_feature_ro_compat()) {
                return Err(VfsError::Emlink);
            }
        }
        let disk_name = crate::rootfs::inode::crypt::create_name(inode, name.as_bytes())?;
        let parent_raw = if inode.i_sb().is_some() { d.mutation_parent(inode) } else { None };
        if check_existing {
            let found = match parent_raw.as_ref() {
                Some(parent) => d.st.mount.lookup_in_dir(parent, &disk_name),
                None => d.st.lookup_child_ino_bytes_result(d.ino, &disk_name),
            };
            match found {
                Ok(_) => return Err(VfsError::Eexist),
                Err(crate::MountError::NotFound) => {}
                Err(error) => return Err(crate::rootfs::inode::regular::vfs_error_from_mount(error)),
            }
        }
        let (uid, gid, m) = d.st.mount.new_inode_owner(ctx, inode, mode as u16, 0o1777, vfs::types::S_IFDIR);
        let acl = crate::acl::inherit(inode, m, ctx.umask, vfs::posix_acl::NewKind::Dir)?;
        let crypt = crate::rootfs::inode::crypt::prepare_new(inode, FileType::Directory)?;
        let metadata = crate::ialloc::CreateMetadata::new(Some(&acl), crypt.as_ref().map(|v| v.context()));
        let parent_projid = inode.projid();
        let charge = || crate::rootfs::quota::charge_new_inode_with_projid(&d.st, parent_projid, uid, gid)
            .map_err(crate::MountError::Quota);
        let cleanup = || crate::rootfs::quota::rollback_new_inode_charge_with_projid(&d.st, parent_projid, uid, gid)
            .map_err(crate::MountError::Quota);
        let created = match parent_raw.as_ref() {
            Some(parent) => d.st.mount.create_dir_inode_with_metadata_parent(
                parent, &disk_name, acl.mode & 0o7777, uid, gid, &metadata, charge, cleanup),
            None => d.st.mount.create_dir_inode_with_metadata(
                d.ino, &disk_name, acl.mode & 0o7777, uid, gid, &metadata, charge, cleanup),
        };
        let (ino, node) = match created {
            Ok(v) => v,
            Err(e) => {
                return Err(crate::rootfs::inode::regular::fs_err(&d.st, e));
            }
        };
        // Linux ext4_mkdir increments both the serialized parent and the live
        // VFS inode while the parent's exclusive i_rwsem is held. Keep the
        // parsed ext4 image used by later creates/lookups in step as well.
        inode.inc_nlink();
        if let Some(parent) = parent_raw.as_ref() {
            let mut current = parent.clone();
            current.links_count = current.links_count.saturating_add(1);
            d.publish_raw(current);
        } else {
            d.invalidate_raw();
        }
        d.refresh_namespace_size(inode);
        d.st.forget_created_ino(ino);
        let child = d.st.wrap_created_any(ino, &node);
        if let Some(crypt) = crypt {
            crate::rootfs::inode::crypt::publish_new(child.inode(), crypt.finish(ino))?;
        }
        Ok(child)
    }

    fn rmdir_impl(&self, inode: &Inode, name: &str, victim: Option<&InodeRef>) -> KResult<()> {
        let d = Self::data(inode)?;
        if !matches!(d.ft, FileType::Directory) { return Err(VfsError::Enotdir); }
        let mount = &d.st.mount;
        let search = crate::rootfs::inode::crypt::search_name(inode, name.as_bytes())?;
        let parent = d.mutation_parent(inode).unwrap_or_else(|| d.raw.lock().as_ref().clone());
        let (found, _, disk_name) = mount.resolve_in_dir_search(&parent, &search, 0)
            .map_err(crate::rootfs::inode::regular::vfs_error_from_dir_entry)?;
        let target = victim.and_then(|v| Self::victim_ino(d, v)).unwrap_or(found);
        if target != found { return Err(VfsError::Enoent); }
        let i = mount.read_inode(target).map_err(|_| VfsError::Eio)?;
        if !i.is_dir() { return Err(VfsError::Enotdir); }
        if !crate::rootfs::inode::rename::ext4_empty_dir(mount, &i) { return Err(VfsError::Enotempty); }
        let out = mount.run_journaled_deferred(mount.namespace_removal_credits(d.ino).map_err(crate::rootfs::inode::regular::vfs_error_from_mount)?, |m| m.rmdir(d.ino, &disk_name))
            .map_err(crate::rootfs::inode::regular::vfs_error_from_mount)?;
        if let Some(victim) = d.st.i_sb().and_then(|sb| sb.ilookup(ext4_wrap_ino(out.ino))) {
            victim.set_size(0);
            if let Some(data) = victim.private::<Ext4StatData>() { data.invalidate_raw(); }
        }
        inode.drop_nlink();
        d.invalidate_raw();
        d.st.after_unlink(out)
    }

    fn unlink_impl(&self, inode: &Inode, name: &str, victim: Option<&InodeRef>) -> KResult<()> {
        let d = Self::data(inode)?;
        if !matches!(d.ft, FileType::Directory) { return Err(VfsError::Enotdir); }
        let mount = &d.st.mount;
        let search = crate::rootfs::inode::crypt::search_name(inode, name.as_bytes())?;
        let parent = d.mutation_parent(inode).unwrap_or_else(|| d.raw.lock().as_ref().clone());
        let (found, _, disk_name) = mount.resolve_in_dir_search(&parent, &search, 0)
            .map_err(crate::rootfs::inode::regular::vfs_error_from_dir_entry)?;
        let target = victim.and_then(|v| Self::victim_ino(d, v)).unwrap_or(found);
        if target != found { return Err(VfsError::Enoent); }
        if let Some(victim) = victim {
            // `vfs_unlink` already resolved this inode and ran the type gate;
            // Linux ext4 does not reread it merely to rediscover S_ISDIR.
            if victim.file_type() == FileType::Directory { return Err(VfsError::Eisdir); }
        } else if mount.read_inode(target).map_err(|_| VfsError::Eio)?.is_dir() {
            // Direct name-only callers have no resolved victim to trust.
            return Err(VfsError::Eisdir);
        }
        let out = mount.run_journaled_deferred(mount.namespace_removal_credits(d.ino).map_err(crate::rootfs::inode::regular::vfs_error_from_mount)?, |m| m.unlink(d.ino, &disk_name))
            .map_err(crate::rootfs::inode::regular::vfs_error_from_mount)?;
        d.st.after_unlink(out)?;
        // Removing a name changes contents, not the directory inode fields
        // used to select and verify its lookup blocks. Retain the parsed
        // in-core image as Linux does; the metadata block itself is coherent
        // through the mount cache/running_buffers owner.
        Ok(())
    }
}

impl InodeOps for Ext4StatInodeOps {
    fn lookup(&self, inode: &Inode, name: &str) -> KResult<vfs::InodeHold> {
        let d = Self::data(inode)?;
        if !matches!(d.ft, FileType::Directory) { return Err(VfsError::Enotdir); }
        let search = crate::rootfs::inode::crypt::search_name(inode, name.as_bytes())?;
        let raw = d.raw.lock().clone();
        // The snapshot belongs to the mounted inode identity. Standalone
        // path-helper users can run before VFS publishes a superblock, when
        // each wrapper is necessarily a fresh object and its snapshot cannot
        // be invalidated by another wrapper's namespace mutation.
        let cached = inode.i_sb().is_some()
            && d.raw_valid.load(core::sync::atomic::Ordering::Acquire)
            && raw.size == inode.size()
            && raw.i_flags == d.raw_flags.load(core::sync::atomic::Ordering::Relaxed);
        #[cfg(feature = "debug-resolve-cost")]
        let _dir_lookup_cost = vfs::resolve_cost::ext4_dir_lookup();
        let child = if cached {
            let start = d.dir_start_lookup.load(core::sync::atomic::Ordering::Relaxed);
            let found = d.st.mount.lookup_in_dir_search(&raw, &search, start);
            if let Ok((_, block)) = found {
                d.dir_start_lookup.store(block, core::sync::atomic::Ordering::Relaxed);
            }
            found.map(|(ino, _)| ino)
        } else {
            let (fresh, child) = d.st.lookup_child_search_with_inode(d.ino, &search)
                .map_err(|e| if matches!(e, crate::MountError::NotFound) {
                    VfsError::Enoent
                } else { crate::rootfs::inode::regular::vfs_error_from_mount(e) })?;
            d.publish_namespace_geometry(inode, &fresh);
            Ok(child)
        }.map_err(|e| if matches!(e, crate::MountError::NotFound) {
            VfsError::Enoent
        } else { crate::rootfs::inode::regular::vfs_error_from_mount(e) })?;
        #[cfg(feature = "debug-resolve-cost")]
        drop(_dir_lookup_cost);
        #[cfg(feature = "debug-resolve-cost")]
        let _inode_wrap_cost = vfs::resolve_cost::ext4_inode_wrap();
        let result = d.st.wrap_any_ino(child).ok_or(VfsError::Enoent);
        #[cfg(feature = "debug-resolve-cost")]
        drop(_inode_wrap_cost);
        result
    }

    /// Ask ext4's directory parser whether only `.` and `..` remain. The VFS
    /// default is optimistic for inode-operation implementations that do not
    /// own a directory format; ext4 must use its on-disk directory owner so
    /// NT reparse admission and VFS rmdir observe the same namespace.
    fn dir_is_empty(&self, inode: &Inode) -> bool {
        let Ok(d) = Self::data(inode) else { return false };
        if d.ft != FileType::Directory { return true; }
        let Ok(raw) = d.st.mount.read_inode(d.ino) else { return false; };
        crate::rootfs::inode::rename::ext4_empty_dir(&d.st.mount, &raw)
    }

    /// `ext4_getattr` for the non-regular inodes (directories, symlinks, device
    /// nodes): the same on-disk attribute report as the regular-file path.
    /// # C: O(1) + one inode read
    fn getattr(&self, inode: &Inode, idmap: &vfs::idmap::Idmap, sb: Option<&vfs::superblock::SuperBlock>,
               request_mask: u32, query_flags: u32) -> vfs::getattr::Kstat
    {
        let _ = (request_mask, query_flags);
        let mut k = vfs::getattr::generic_fillattr_with_super(inode, idmap, sb);
        if let Some(d) = inode.private::<Ext4StatData>() {
            // Same as the regular-file arm: the block count and the flags word
            // are in memory, and `ext4_getattr` reads no block to answer a stat.
            let raw = d.raw_flags.load(core::sync::atomic::Ordering::Relaxed);
            let (a, mask) = crate::inode::flags::statx_attributes(raw);
            k.attributes |= a;
            k.attributes_mask |= mask;
        }
        k
    }

    fn setattr(&self, inode: &Inode, idmap: &vfs::idmap::Idmap, ia: &vfs::Iattr) -> KResult<()> {
        crate::rootfs::inode::meta::ext4_setattr(inode, idmap, ia)
    }

    /// `FS_IOC_GETFLAGS` / `FS_IOC_SETFLAGS` on a directory / special inode.
    /// # C: O(1) [+ 1 journaled write on set]
    fn fileattr_get(&self, inode: &Inode) -> KResult<vfs::FileAttr> {
        crate::rootfs::inode::meta::ext4_fileattr_get(inode)
    }
    fn fileattr_set(&self, inode: &Inode, fa: &vfs::FileAttr) -> KResult<()> {
        crate::rootfs::inode::meta::ext4_fileattr_set(inode, fa)
    }

    fn getxattr(&self, inode: &Inode, name: &str) -> Result<Vec<u8>, vfs::XattrError> {
        get_inode_xattr(inode, name)
    }

    fn set_acl(&self, inode: &Inode, ty: vfs::posix_acl::AclType,
        acl: Option<Vec<vfs::posix_acl::AclEntry>>, ctx: &vfs::CreateCtx<'_>) -> KResult<()>
    {
        crate::rootfs::inode::data::set_inode_acl(inode, ty, acl, ctx)
    }

    fn setxattr(&self, inode: &Inode, name: &str, value: Vec<u8>, create: bool, replace: bool)
        -> Result<(), vfs::XattrError>
    {
        set_inode_xattr(inode, name, value, create, replace)
    }

    fn removexattr(&self, inode: &Inode, name: &str) -> Result<(), vfs::XattrError> {
        remove_inode_xattr(inode, name)
    }

    fn listxattr(&self, inode: &Inode) -> Result<Vec<String>, vfs::XattrError> {
        crate::rootfs::inode::data::list_inode_xattrs(inode)
    }

    fn readlink(&self, inode: &Inode) -> KResult<Vec<u8>> {
        super::symlink::read(inode)
    }

    fn mkdir(&self, inode: &Inode, name: &str, mode: u32, ctx: &vfs::CreateCtx) -> KResult<vfs::InodeHold> {
        self.mkdir_impl(inode, name, mode, ctx, true)
    }

    fn mkdir_unchecked(&self, inode: &Inode, name: &str, mode: u32, ctx: &vfs::CreateCtx) -> KResult<vfs::InodeHold> {
        self.mkdir_impl(inode, name, mode, ctx, false)
    }

    fn rmdir(&self, inode: &Inode, name: &str) -> KResult<()> {
        self.rmdir_impl(inode, name, None)
    }

    fn rmdir_with_victim(&self, inode: &Inode, name: &str, victim: &InodeRef) -> KResult<()> {
        self.rmdir_impl(inode, name, Some(victim))
    }

    fn create(&self, inode: &Inode, name: &str, mode: u32, ctx: &vfs::CreateCtx) -> KResult<vfs::InodeHold> {
        self.create_impl(inode, name, mode, ctx, true)
    }

    fn create_unchecked(&self, inode: &Inode, name: &str, mode: u32, ctx: &vfs::CreateCtx) -> KResult<vfs::InodeHold> {
        self.create_impl(inode, name, mode, ctx, false)
    }

    fn tmpfile(&self, inode: &Inode, mode: u32, ctx: &vfs::CreateCtx) -> KResult<vfs::InodeHold> {
        let d = Self::data(inode)?;
        if !matches!(d.ft, FileType::Directory) { return Err(VfsError::Enotdir); }
        let (uid, gid, m) = d.st.mount.new_inode_owner(ctx, inode, mode as u16, 0o7777, vfs::types::S_IFREG);
        let acl = crate::acl::inherit(inode, m, ctx.umask, vfs::posix_acl::NewKind::Other)?;
        let crypt = crate::rootfs::inode::crypt::prepare_new(inode, FileType::Regular)?;
        let metadata = crate::ialloc::CreateMetadata::new(Some(&acl), crypt.as_ref().map(|v| v.context()));
        let parent_projid = inode.projid();
        let charge = || crate::rootfs::quota::charge_new_inode_with_projid(&d.st, parent_projid, uid, gid)
            .map_err(crate::MountError::Quota);
        let cleanup = || crate::rootfs::quota::rollback_new_inode_charge_with_projid(&d.st, parent_projid, uid, gid)
            .map_err(crate::MountError::Quota);
        let (ino, node) = match d.st.mount.create_anonymous_inode_with_metadata(
            d.ino, acl.mode & 0o7777, uid, gid, &metadata, charge, cleanup) {
            Ok(v) => v,
            Err(e) => {
                return Err(crate::rootfs::inode::regular::fs_err(&d.st, e));
            }
        };
        d.st.orphan_insert(ino);
        d.st.forget_created_ino(ino);
        let child = d.st.wrap_created_file(ino, &node);
        if let Some(crypt) = crypt {
            crate::rootfs::inode::crypt::publish_new(child.inode(), crypt.finish(ino))?;
        }
        Ok(child)
    }

    fn unlink(&self, inode: &Inode, name: &str) -> KResult<()> {
        self.unlink_impl(inode, name, None)
    }

    fn unlink_with_victim(&self, inode: &Inode, name: &str, victim: &InodeRef) -> KResult<()> {
        self.unlink_impl(inode, name, Some(victim))
    }

    fn link(&self, inode: &Inode, target: &InodeRef, name: &str, _ctx: &vfs::CreateCtx) -> KResult<()> {
        let d = Self::data(inode)?;
        if !matches!(d.ft, FileType::Directory) { return Err(VfsError::Enotdir); }
        if target.file_type() == FileType::Directory { return Err(VfsError::Eperm); }
        let ino = ext4_file_ino(target).ok_or(VfsError::Exdev)?;
        let src = d.st.mount.read_inode(ino).map_err(crate::rootfs::inode::regular::vfs_error_from_mount)?;
        if src.is_dir() { return Err(VfsError::Eperm); }
        if !crate::rootfs::inode::crypt::permitted(inode, target)? { return Err(VfsError::Exdev); }
        // `ext4_link`'s own ceiling — ext4 publishes no `s_max_links`, so the
        // generic `vfs_link` ceiling never fires and this is the only one.
        if crate::rootfs::inode::links::link_max_reached(src.links_count) { return Err(VfsError::Emlink); }
        let disk_name = crate::rootfs::inode::crypt::create_name(inode, name.as_bytes())?;
        if Self::name_exists(d, &disk_name)? { return Err(VfsError::Eexist); }
        crate::rootfs::ops::project_inherit_allows_child(&d.st.mount, d.ino, ino)?;
        // Hardlinking a chardev/blockdev/FIFO/socket must plant ITS type, not
        // a blanket DT_REG that is then wrong on disk forever.
        let ftype = crate::rootfs::ops::dirent_dt(&src);
        d.st.add_hard_link(d.ino, &disk_name, ino, ftype, Some(target))
            .map_err(crate::rootfs::inode::regular::vfs_error_from_mount)?;
        d.invalidate_raw();
        // `ext4_append()` may have grown this directory. Publish the live
        // VFS i_size as well as invalidating the lookup image; Linux updates
        // both fields on the same in-core directory inode.
        d.refresh_namespace_size(inode);
        Ok(())
    }

    fn symlink(&self, inode: &Inode, name: &str, target: &[u8], ctx: &vfs::CreateCtx) -> KResult<()> {
        super::symlink::create(inode, name, target, ctx, true)
    }

    fn symlink_unchecked(&self, inode: &Inode, name: &str, target: &[u8], ctx: &vfs::CreateCtx) -> KResult<()> {
        super::symlink::create(inode, name, target, ctx, false)
    }

    fn mknod(&self, inode: &Inode, name: &str, mode: u16, rdev: u32, ctx: &vfs::CreateCtx) -> KResult<()> {
        self.mknod_impl(inode, name, mode, rdev, ctx, true)
    }

    fn mknod_unchecked(&self, inode: &Inode, name: &str, mode: u16, rdev: u32, ctx: &vfs::CreateCtx) -> KResult<()> {
        self.mknod_impl(inode, name, mode, rdev, ctx, false)
    }

    fn rename(&self, inode: &Inode, old_name: &str, new_dir: &Inode, new_name: &str, flags: u32, ctx: &vfs::CreateCtx)
        -> KResult<()>
    {
        crate::rootfs::inode::rename::ext4_rename2(inode, old_name, new_dir, new_name, flags, ctx)
    }
}

impl Ext4StatInodeOps {
    fn mknod_impl(&self, inode: &Inode, name: &str, mode: u16, rdev: u32, ctx: &vfs::CreateCtx,
                  check_existing: bool) -> KResult<()> {
        let d = Self::data(inode)?;
        if !matches!(d.ft, FileType::Directory) { return Err(VfsError::Enotdir); }
        let disk_name = crate::rootfs::inode::crypt::create_name(inode, name.as_bytes())?;
        if check_existing && Self::name_exists(d, &disk_name)? { return Err(VfsError::Eexist); }
        let (uid, gid, m) = d.st.mount.new_inode_owner(ctx, inode, mode, mode, mode);
        let acl = crate::acl::inherit(inode, m, ctx.umask, vfs::posix_acl::NewKind::Other)?;
        let metadata = crate::ialloc::CreateMetadata::new(Some(&acl), None);
        let parent_projid = inode.projid();
        let charge = || crate::rootfs::quota::charge_new_inode_with_projid(&d.st, parent_projid, uid, gid)
            .map_err(crate::MountError::Quota);
        let cleanup = || crate::rootfs::quota::rollback_new_inode_charge_with_projid(&d.st, parent_projid, uid, gid)
            .map_err(crate::MountError::Quota);
        let parent_raw = d.mutation_parent(inode);
        let created = match parent_raw.as_ref() {
            Some(parent) => d.st.mount.create_mknod_with_metadata_parent(
                parent, &disk_name, acl.mode, rdev, uid, gid, &metadata, charge, cleanup),
            None => d.st.mount.create_mknod_with_metadata(
                d.ino, &disk_name, acl.mode, rdev, uid, gid, &metadata, charge, cleanup),
        };
        let ino = match created {
            Ok(ino) => ino,
            Err(e) => {
                return Err(crate::rootfs::inode::regular::fs_err(&d.st, e));
            }
        };
        d.st.forget_created_ino(ino);
        d.refresh_namespace_size(inode);
        Ok(())
    }
}
