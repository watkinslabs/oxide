//! The namespace and metadata operations the VFS calls on a merged object.
//!
//! Every one that WRITES begins the same way: the object, and every ancestor
//! of it, is copied into the writable layer first. That is not an optimisation
//! detail — a create in a directory that exists only below has nowhere to put
//! the new name until the directory itself is there.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use syscall::errno::Errno;
use vfs::inode_ops::{CreateCtx, InodeOps};
use vfs::setattr::Iattr;
use vfs::types::{FileType, S_IFMT};
use vfs::xattr::XattrError;
use vfs::{Idmap, Inode, InodeHold, InodeRef, KResult, VfsError, MAY_READ, MAY_WRITE};

use crate::copyup;
use crate::dirops::create::{create, creating_whiteout_refused, New};
use crate::dirops::remove::remove_name;
use crate::dirops::rename::rename;
use crate::err::{to_errno, to_vfs};
use crate::lookup::lookup;
use crate::marker;
use crate::xattr;

use super::node::{make_inode, ovl_of, refresh, OvlInode};
use crate::layers::OvlEntry;

/// Both vtables of an overlay inode.
pub struct OvlOps;

/// The overlay state of an inode, or `EIO` — an overlay inode always has one,
/// so its absence is a bug rather than a caller error. # C: O(1)
fn ovl(inode: &Inode) -> KResult<&OvlInode> { ovl_of(inode).ok_or(VfsError::Eio) }

/// Copy this object and every ancestor of it into the writable layer.
///
/// Walks up to the topmost ancestor that is not there yet and copies down, so
/// each copy has a destination directory to be moved into.
/// # C: O(depth)
pub fn copy_up_chain(inode: &Inode) -> Result<(), Errno> {
    {
        let this = ovl(inode).map_err(to_errno)?;
        if this.entry().upper.is_some() { return Ok(()); }
    }
    // Every ancestor that is not in the writable layer yet, deepest first.
    let mut chain: Vec<Arc<OvlInode>> = Vec::new();
    let mut cur = ovl(inode).map_err(to_errno)?.parent.clone();
    while let Some(p) = cur {
        let has_upper = p.entry().upper.is_some();
        let next = p.parent.clone();
        chain.push(p);
        if has_upper { break; }
        cur = next;
    }
    // Shallowest first: each copy needs its parent already present.
    for i in (0..chain.len()).rev() {
        let child = &chain[i];
        if child.entry().upper.is_some() { continue; }
        let Some(parent) = chain.get(i + 1).map(|p| p.entry()) else { return Err(Errno::Eio) };
        let mut e = child.entry();
        copyup::copy_up(&child.stack, &parent, &mut e, &child.name, 0)?;
        child.set_entry(e);
    }
    let this = ovl(inode).map_err(to_errno)?;
    let Some(parent) = chain.first().map(|p| p.entry()) else { return Err(Errno::Eio) };
    let mut e = this.entry();
    copyup::copy_up(&this.stack, &parent, &mut e, &this.name, 0)?;
    this.set_entry(e);
    Ok(())
}

/// Copy up so the object's DATA is in the writable layer, not only its
/// metadata. # C: O(size)
pub(crate) fn copy_up_with_data(inode: &Inode) -> Result<(), Errno> {
    copy_up_chain(inode)?;
    let this = ovl(inode).map_err(to_errno)?;
    let mut e = this.entry();
    if e.metacopy { copyup::copy_up_data(&this.stack, &mut e)?; this.set_entry(e); }
    Ok(())
}

impl OvlOps {
    /// Resolve `name` and build its overlay inode. # C: O(layers)
    fn child(&self, name: &str, this: &OvlInode) -> KResult<InodeHold> {
        let parent = this.entry();
        let found = lookup(&this.stack, &parent, &this.stack.root, name).map_err(to_vfs)?;
        let entry = found.ok_or(VfsError::Enoent)?;
        Ok(make_inode(&this.stack, entry, this.shared(), name))
    }

    /// Create one object of any kind, having first put the parent in the
    /// writable layer. # C: O(depth)
    fn make(&self, inode: &Inode, name: &str, what: New, ctx: &CreateCtx) -> KResult<InodeHold> {
        copy_up_chain(inode).map_err(to_vfs)?;
        let this = ovl(inode)?;
        let parent = this.entry();
        let merges = !parent.lower.is_empty();
        let made = match what.mode() {
            Some(mode) => this.stack.with_create_ctx(inode, mode, ctx, |real|
                create(&this.stack, &parent, name, what, merges, real)),
            None => this.stack.with_access_ctx(|real| create(&this.stack, &parent, name, what, merges, real)),
        };
        drop(made.map_err(to_vfs)?);
        refresh(inode);
        self.child(name, this)
    }
}

impl InodeOps for OvlOps {
    fn get_inode_acl(&self, inode: &Inode, ty: vfs::posix_acl::AclType)
        -> KResult<Option<Vec<vfs::posix_acl::AclEntry>>> {
        let this = ovl(inode)?;
        let real = this.real().ok_or(VfsError::Eio)?;
        let map = this.real_idmap().ok_or(VfsError::Eio)?;
        let Some(acl) = real.get_inode_acl(ty)? else { return Ok(None); };
        let mut acl = acl.to_vec();
        for entry in &mut acl {
            entry.id = match entry.tag {
                vfs::posix_acl::ACL_USER => map.map_out_uid(entry.id),
                vfs::posix_acl::ACL_GROUP => map.map_out_gid(entry.id),
                _ => continue,
            };
        }
        Ok(Some(acl))
    }

    fn set_acl(&self, inode: &Inode, ty: vfs::posix_acl::AclType,
        acl: Option<Vec<vfs::posix_acl::AclEntry>>, ctx: &CreateCtx<'_>) -> KResult<()> {
        copy_up_chain(inode).map_err(|_| VfsError::Eio)?;
        let this = ovl_of(inode).ok_or(VfsError::Eio)?;
        let real = this.entry().upper.ok_or(VfsError::Eio)?;
        let map = this.stack.upper.as_ref().ok_or(VfsError::Erofs)?.root.idmap();
        let mut acl = acl;
        if let Some(entries) = acl.as_mut() {
            for entry in entries {
                entry.id = match entry.tag {
                    vfs::posix_acl::ACL_USER => map.map_in_uid(entry.id),
                    vfs::posix_acl::ACL_GROUP => map.map_in_gid(entry.id),
                    _ => continue,
                };
                if entry.id == u32::MAX { return Err(VfsError::Eoverflow); }
            }
        }
        let real_ctx = CreateCtx { idmap: &map, cred: ctx.cred, umask: ctx.umask };
        let result = real.set_posix_acl(ty, acl, &real_ctx);
        refresh(inode);
        result
    }

    fn lookup(&self, inode: &Inode, name: &str) -> KResult<InodeHold> {
        self.child(name, ovl(inode)?)
    }

    /// Linux checks the overlay inode with the requesting task, then the real
    /// inode with the mount owner retained by `override_creds`. A lower file
    /// opened for write also has to be readable by that owner because copy-up
    /// may need to read its contents first. # C: O(ngroups)
    fn permission(&self, idmap: &Idmap, inode: &Inode, mask: u32, cred: &vfs::Cred) -> KResult<()> {
        let this = ovl(inode)?;
        vfs::generic_permission_idmapped(idmap, inode, mask, cred)?;
        let real = this.real().ok_or(VfsError::Eio)?;
        let mut real_mask = mask;
        if this.entry().upper.is_none()
            && !matches!(real.file_type(), FileType::CharDev | FileType::BlockDev | FileType::Fifo | FileType::Socket)
            && mask & MAY_WRITE != 0
        {
            real_mask &= !MAY_WRITE;
            real_mask |= MAY_READ;
        }
        let owner = if this.stack.config.override_creds { this.stack.creator_cred.clone() }
            else { cred.clone() };
        let entry = this.entry();
        let layer = if entry.upper.is_some() { this.stack.upper.clone() }
            else { entry.lower_top().map(|path| path.layer.clone()) }.ok_or(VfsError::Eio)?;
        let map = layer.root.idmap();
        vfs::inode_permission_idmapped(&map, &real, real_mask, &owner)
    }

    fn create(&self, inode: &Inode, name: &str, mode: u32, c: &CreateCtx) -> KResult<InodeHold> {
        self.make(inode, name, New::File(mode), c)
    }

    fn tmpfile(&self, inode: &Inode, mode: u32, ctx: &CreateCtx) -> KResult<InodeHold> {
        copy_up_chain(inode).map_err(to_vfs)?;
        let this = ovl(inode)?;
        let upper_dir = this.entry().upper.ok_or(VfsError::Erofs)?;
        let new_mode = New::File(mode).mode().ok_or(VfsError::Einval)?;
        let upper = this.stack.with_create_ctx(inode, new_mode, ctx, |real| upper_dir.tmpfile(mode, real))?;
        let entry = OvlEntry { upper: Some(upper), upper_alias: true, ..OvlEntry::default() };
        Ok(make_inode(&this.stack, entry, this.shared(), ""))
    }

    fn fallocate(&self, inode: &Inode, mode: u32, offset: u64, len: u64) -> KResult<()> {
        copy_up_with_data(inode).map_err(to_vfs)?;
        let real = ovl(inode)?.entry().upper.ok_or(VfsError::Erofs)?;
        real.fallocate(mode, offset, len)?;
        refresh(inode);
        Ok(())
    }

    fn fiemap(&self, inode: &Inode, start: u64, len: u64,
              emit: &mut dyn FnMut(vfs::FiemapExtent) -> bool) -> KResult<()> {
        let real = real_of(inode, true).ok_or(VfsError::Eio)?;
        real.fiemap(start, len, emit)
    }

    fn mkdir(&self, inode: &Inode, name: &str, mode: u32, c: &CreateCtx) -> KResult<InodeHold> {
        self.make(inode, name, New::Dir(mode & !(S_IFMT as u32)), c)
    }

    fn mknod(&self, inode: &Inode, name: &str, mode: u16, rdev: u32, c: &CreateCtx)
        -> KResult<()> {
        // The object that stands for a deleted name is the overlay's own; a
        // caller making one by hand would make an arbitrary lower file vanish.
        if creating_whiteout_refused(mode as u32, rdev) { return Err(VfsError::Eperm); }
        self.make(inode, name, New::Node(mode as u32, rdev), c).map(|_| ())
    }

    fn symlink(&self, inode: &Inode, name: &str, target: &[u8], c: &CreateCtx) -> KResult<()> {
        self.make(inode, name, New::Symlink(target.to_vec()), c).map(|_| ())
    }

    fn link(&self, inode: &Inode, target: &InodeRef, name: &str, c: &CreateCtx) -> KResult<()> {
        copy_up_chain(target).map_err(to_vfs)?;
        let real = ovl_of(target).ok_or(VfsError::Exdev)?.entry().upper.ok_or(VfsError::Eio)?;
        self.make(inode, name, New::Hardlink(real), c).map(|_| ())
    }

    fn unlink(&self, inode: &Inode, name: &str) -> KResult<()> {
        copy_up_chain(inode).map_err(to_vfs)?;
        let this = ovl(inode)?;
        let r = remove_name(&this.stack, &this.entry(), &this.stack.root, name, false)
            .map_err(to_vfs);
        refresh(inode);
        r
    }

    fn unlink_with_ctx(&self, inode: &Inode, name: &str, _ctx: &vfs::CreateCtx) -> KResult<()> {
        self.unlink(inode, name)
    }

    fn rmdir(&self, inode: &Inode, name: &str) -> KResult<()> {
        copy_up_chain(inode).map_err(to_vfs)?;
        let this = ovl(inode)?;
        let r = remove_name(&this.stack, &this.entry(), &this.stack.root, name, true)
            .map_err(to_vfs);
        refresh(inode);
        r
    }

    fn rmdir_with_ctx(&self, inode: &Inode, name: &str, _ctx: &vfs::CreateCtx) -> KResult<()> {
        self.rmdir(inode, name)
    }

    fn rename(&self, inode: &Inode, old: &str, new_dir: &Inode, new: &str, flags: u32,
              _c: &CreateCtx) -> KResult<()> {
        copy_up_chain(inode).map_err(to_vfs)?;
        copy_up_chain(new_dir).map_err(to_vfs)?;
        let this = ovl(inode)?;
        let dest = ovl(new_dir)?;
        let old_parent = this.entry();
        let new_parent = dest.entry();
        let old_entry = lookup(&this.stack, &old_parent, &this.stack.root, old)
            .map_err(to_vfs)?.ok_or(VfsError::Enoent)?;
        // The source has to be in the writable layer before it can be moved
        // there; its lower half stays where it is either way.
        let mut src = old_entry.clone();
        if src.upper.is_none() {
            copyup::copy_up(&this.stack, &old_parent, &mut src, old, 0).map_err(to_vfs)?;
        }
        let new_entry = lookup(&this.stack, &new_parent, &this.stack.root, new).map_err(to_vfs)?;
        rename(&this.stack, &old_parent, old, &src, &new_parent, new, new_entry.as_ref(), flags,
               &[old]).map_err(to_vfs)
    }

    fn readlink(&self, inode: &Inode) -> KResult<Vec<u8>> {
        ovl(inode)?.real().ok_or(VfsError::Einval)?.get_link()
    }

    fn getattr(&self, inode: &Inode, idmap: &Idmap, _sb: Option<&vfs::superblock::SuperBlock>, mask: u32, flags: u32) -> vfs::getattr::Kstat {
        let Some(this) = ovl_of(inode) else { return vfs::getattr::Kstat::default(); };
        let Some(real) = this.real() else { return vfs::getattr::Kstat::default(); };
        let Some(real_map) = this.real_idmap() else { return vfs::getattr::Kstat::default(); };
        let mut st = real.getattr_mask(&vfs::IDENTITY, mask, flags);
        st.uid = idmap.map_out_uid_munged(real_map.map_out_uid(real.uid().unwrap_or(0)));
        st.gid = idmap.map_out_gid_munged(real_map.map_out_gid(real.gid().unwrap_or(0)));
        // The merge is invisible to `stat` except here: the identity is the
        // overlay's, so a copy-up does not change it.
        st.ino = inode.ino();
        st
    }

    fn setattr(&self, inode: &Inode, idmap: &Idmap, ia: &Iattr) -> KResult<()> {
        if ia.valid & vfs::setattr::ATTR_SIZE != 0 {
            copy_up_with_data(inode).map_err(to_vfs)?;
        } else {
            copy_up_chain(inode).map_err(to_vfs)?;
        }
        let this = ovl(inode)?;
        let real = this.entry().upper.ok_or(VfsError::Erofs)?;
        let map = this.stack.upper.as_ref().ok_or(VfsError::Erofs)?.root.idmap();
        let mut actual = *ia;
        if ia.valid & vfs::ATTR_UID != 0 { actual.uid = idmap.map_in_uid(ia.uid); }
        if ia.valid & vfs::ATTR_GID != 0 { actual.gid = idmap.map_in_gid(ia.gid); }
        if (ia.valid & vfs::ATTR_UID != 0 && map.map_in_uid(actual.uid) == u32::MAX)
            || (ia.valid & vfs::ATTR_GID != 0 && map.map_in_gid(actual.gid) == u32::MAX) { return Err(VfsError::Eoverflow); }
        // The writable layer owns its setattr/ACL contract. Enter its normal
        // VFS boundary under the overlay access credential, rather than
        // bypassing it through the raw inode callback. The upper inode lock
        // serializes the attribute and ACL publication as one operation.
        let _real_lock = real.inode_lock();
        this.stack.with_access_ctx(|ctx|
            vfs::notify_change(ctx.idmap, &real, &mut actual, ctx.cred))?;
        refresh(inode);
        Ok(())
    }

    fn truncate(&self, inode: &Inode, len: u64) -> KResult<()> {
        copy_up_with_data(inode).map_err(to_vfs)?;
        let real = ovl(inode)?.entry().upper.ok_or(VfsError::Erofs)?;
        real.truncate(len)?;
        refresh(inode);
        Ok(())
    }

    fn getxattr(&self, inode: &Inode, name: &str) -> Result<Vec<u8>, XattrError> {
        let this = ovl_of(inode).ok_or(XattrError::NotSup)?;
        // The overlay's own markers are its bookkeeping, not the object's.
        if xattr::is_private(&this.stack.config, name) { return Err(XattrError::NotFound); }
        this.real().ok_or(XattrError::NotSup)?.getxattr(name)
    }

    fn getxattr_with_ctx(&self, inode: &Inode, name: &str, ctx: &vfs::CreateCtx)
        -> Result<Vec<u8>, XattrError> {
        let this = ovl_of(inode).ok_or(XattrError::NotSup)?;
        if xattr::is_private(&this.stack.config, name) { return Err(XattrError::NotFound); }
        let map = this.real_idmap().ok_or(XattrError::NotSup)?;
        let actual = CreateCtx { idmap: &map, cred: ctx.cred, umask: ctx.umask };
        this.real().ok_or(XattrError::NotSup)?.getxattr_with_ctx(name, &actual)
    }

    fn setxattr(&self, inode: &Inode, name: &str, value: Vec<u8>, create: bool, replace: bool)
        -> Result<(), XattrError> {
        let this = ovl_of(inode).ok_or(XattrError::NotSup)?;
        if xattr::is_private(&this.stack.config, name) { return Err(XattrError::NotSup); }
        copy_up_chain(inode).map_err(|_| XattrError::NotSup)?;
        let real = this.entry().upper.ok_or(XattrError::NotSup)?;
        let r = real.setxattr(name, value, create, replace);
        refresh(inode);
        r
    }

    fn setxattr_with_ctx(&self, inode: &Inode, name: &str, value: Vec<u8>, create: bool,
                         replace: bool, ctx: &vfs::CreateCtx) -> Result<(), XattrError> {
        let this = ovl_of(inode).ok_or(XattrError::NotSup)?;
        if xattr::is_private(&this.stack.config, name) { return Err(XattrError::NotSup); }
        copy_up_chain(inode).map_err(|_| XattrError::NotSup)?;
        let real = this.entry().upper.ok_or(XattrError::NotSup)?;
        let map = this.stack.upper.as_ref().ok_or(XattrError::NotSup)?.root.idmap();
        let real_ctx = CreateCtx { idmap: &map, cred: ctx.cred, umask: ctx.umask };
        let r = real.setxattr_with_ctx(name, value, create, replace, &real_ctx);
        refresh(inode);
        r
    }

    fn removexattr(&self, inode: &Inode, name: &str) -> Result<(), XattrError> {
        let this = ovl_of(inode).ok_or(XattrError::NotSup)?;
        if xattr::is_private(&this.stack.config, name) { return Err(XattrError::NotFound); }
        copy_up_chain(inode).map_err(|_| XattrError::NotSup)?;
        this.entry().upper.ok_or(XattrError::NotSup)?.removexattr(name)
    }

    fn removexattr_with_ctx(&self, inode: &Inode, name: &str, ctx: &vfs::CreateCtx)
        -> Result<(), XattrError> {
        let this = ovl_of(inode).ok_or(XattrError::NotSup)?;
        if xattr::is_private(&this.stack.config, name) { return Err(XattrError::NotFound); }
        copy_up_chain(inode).map_err(|_| XattrError::NotSup)?;
        let map = this.stack.upper.as_ref().ok_or(XattrError::NotSup)?.root.idmap();
        let real_ctx = CreateCtx { idmap: &map, cred: ctx.cred, umask: ctx.umask };
        this.entry().upper.ok_or(XattrError::NotSup)?.removexattr_with_ctx(name, &real_ctx)
    }

    fn listxattr(&self, inode: &Inode) -> Result<Vec<String>, XattrError> {
        let this = ovl_of(inode).ok_or(XattrError::NotSup)?;
        let real = this.real().ok_or(XattrError::NotSup)?;
        let names = real.listxattr()?;
        // Listing a marker would make a `tar` of the overlay carry it into the
        // archive, and restoring that produces a file nothing can see.
        Ok(names.into_iter().filter(|n| !xattr::is_private(&this.stack.config, n)).collect())
    }

    fn listxattr_with_ctx(&self, inode: &Inode, ctx: &vfs::CreateCtx)
        -> Result<Vec<String>, XattrError> {
        let this = ovl_of(inode).ok_or(XattrError::NotSup)?;
        let real = this.real().ok_or(XattrError::NotSup)?;
        let map = this.real_idmap().ok_or(XattrError::NotSup)?;
        let actual = CreateCtx { idmap: &map, cred: ctx.cred, umask: ctx.umask };
        let names = real.listxattr_with_ctx(&actual)?;
        Ok(names.into_iter().filter(|n| !xattr::is_private(&this.stack.config, n)).collect())
    }

    fn dir_is_empty(&self, inode: &Inode) -> bool {
        match ovl_of(inode) {
            Some(o) => crate::readdir::is_empty(&o.stack, &o.entry()).unwrap_or(false),
            None => true,
        }
    }
}

/// Whether the object has any marker at all, for the few callers that only
/// need to know it was produced by an overlay. # C: O(log n)
pub fn has_marker(inode: &Inode, m: crate::uapi::Marker) -> bool {
    match ovl_of(inode).and_then(|o| o.real().map(|r| (o.stack.clone(), r))) {
        Some((s, r)) => marker::present(&s.config, &r, m),
        None => false,
    }
}

/// The real object an operation on `inode` reaches, for a caller outside this
/// module. `data` selects the one holding the contents rather than the
/// metadata, which differ on a metadata-only object. # C: O(1)
pub fn real_of(inode: &Inode, data: bool) -> Option<InodeHold> {
    let o = ovl_of(inode)?;
    if data { o.realdata() } else { o.real() }
}

/// Errno as this module's failures, for the file operations beside it. # C: O(1)
pub fn err(e: Errno) -> VfsError { to_vfs(e) }
