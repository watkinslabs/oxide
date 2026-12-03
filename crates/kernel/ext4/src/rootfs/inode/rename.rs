use crate::mount::namespace_publication as publication;

// Shared ext4 rename owner for syscall and direct-path callers.

use alloc::sync::Arc;

use vfs::{FileType, Inode, KResult, VfsError};
use vfs::namei::{RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT};

use super::data::Ext4StatData;
use super::super::ops::{dirent_dt, project_inherit_allows_child};
use super::super::state::RootfsState;
use crate::mount::Mount;

/// ext4 whiteout inode: `S_IFCHR` with `WHITEOUT_MODE` (0) permission bits and
/// `WHITEOUT_DEV` (0) — Linux `ext4_whiteout_for_rename`.
const WHITEOUT_MODE: u16 = crate::inode::S_IFCHR;

/// `ext4_empty_dir`: true when `dir` holds nothing but `.` and `..`.
/// # C: O(dir blocks)
pub(crate) fn ext4_empty_dir(mount: &Mount, dir: &crate::inode::Inode) -> bool {
    if dir.i_flags & crate::inode::EXT4_INLINE_DATA_FL != 0 {
        return crate::mount::inline::read_inline_dir_entries(mount, dir)
            .is_ok_and(|entries| entries.len() == 2 && entries[1].0 != 0);
    }
    let blocks = dir.size.div_ceil(u64::from(mount.sb.block_size));
    let mut dots = 0;
    for index in 0..blocks {
        let Ok(index) = u32::try_from(index) else { return false };
        let block = match mount.read_file_block_meta_shared(dir, index) {
            Ok(block) => block,
            Err(crate::MountError::NotFound) if index != 0 => continue,
            Err(_) => return false,
        };
        if dir.i_flags & crate::EXT4_INDEX_FL == 0
            && !crate::csum::verify_dirent_tail(&mount.sb, dir.ino, dir.generation, &block) { return false; }
        let mut empty = true;
        let walk = crate::iter_active(&block, |entry| {
            match (index, dots, entry.name) {
                (0, 0, b".") if entry.inode == dir.ino => dots = 1,
                (0, 1, b"..") => dots = 2,
                _ => empty = false,
            }
            empty
        });
        if walk.is_err() || !empty || dots != 2 { return false; }
    }
    dots == 2
}

pub(crate) fn optional_victim(found: Result<u32, crate::MountError>) -> KResult<Option<u32>> {
    match found.map_err(super::super::ops::namei_error_from_mount) {
        Ok(ino) => Ok(Some(ino)),
        Err(VfsError::Enoent) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Resolved sides of one ext4 rename: both parents live on the same mount
/// (the VFS layer already enforced EXDEV) so a single `Mount` serves both.
/// Built by the `i_op->rename` entry AND by the path-based
/// `RootfsState::rename_at`, so both reach the same `..`/nlink/ENOTEMPTY
/// handling instead of maintaining two divergent copies.
pub(crate) struct RenameSides<'a> {
    pub(crate) st: &'a alloc::sync::Arc<RootfsState>,
    pub(crate) from_p: u32,
    pub(crate) to_p: u32,
    pub(crate) target: u32,
    pub(crate) dest_victim: Option<u32>,
    pub(crate) ctx: Option<vfs::CreateCtx<'a>>,
}

impl RenameSides<'_> {
    fn mount(&self) -> &Mount { &self.st.mount }
}

/// `ext4_rename2` entry: validate the flag set this filesystem implements,
/// then split plain / EXCHANGE. `RENAME_NOREPLACE` and `RENAME_WHITEOUT` are
/// genuinely supported (the VFS layer resolved NOREPLACE before reaching a
/// backend; WHITEOUT materialises the char-dev marker below).
/// # C: O(dir entries)
pub(crate) fn ext4_rename2(
    inode: &Inode, old_name: &str, new_dir: &Inode, new_name: &str, flags: u32, ctx: &vfs::CreateCtx<'_>,
) -> KResult<()> {
    if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT) != 0 {
        return Err(VfsError::Einval);
    }
    let d = inode.private::<Ext4StatData>().ok_or(VfsError::Eio)?;
    if !matches!(d.ft, FileType::Directory) { return Err(VfsError::Enotdir); }
    let nd = new_dir.private::<Ext4StatData>().ok_or(VfsError::Eio)?;
    if !matches!(nd.ft, FileType::Directory) { return Err(VfsError::Enotdir); }
    if !Arc::ptr_eq(&d.st, &nd.st) { return Err(VfsError::Exdev); }

    let (from_p, to_p) = (d.ino, nd.ino);
    let old_search = super::crypt::search_name(inode, old_name.as_bytes())?;
    let new_search = super::crypt::search_name(new_dir, new_name.as_bytes())?;
    if old_search.is_nokey() || new_search.is_nokey() { return Err(VfsError::Enokey); }
    let old_parent = d.mutation_parent(inode).unwrap_or_else(|| d.raw.lock().as_ref().clone());
    let new_parent = nd.mutation_parent(new_dir).unwrap_or_else(|| nd.raw.lock().as_ref().clone());
    let (target, _, from_name) = d.st.mount.resolve_in_dir_search(&old_parent, &old_search, 0)
        .map_err(super::regular::vfs_error_from_dir_entry)?;
    let (dest_victim, to_name) = match d.st.mount.resolve_in_dir_search(&new_parent, &new_search, 0) {
        Ok((ino, _, name)) => (Some(ino), name),
        Err(crate::MountError::NotFound) => (None,
            alloc::vec::Vec::from(new_search.disk_name().ok_or(VfsError::Enokey)?)),
        Err(error) => return Err(super::regular::vfs_error_from_mount(error)),
    };
    let source = d.st.wrap_any_ino(target).ok_or(VfsError::Eio)?;
    if !super::crypt::permitted(new_dir, source.inode())? { return Err(VfsError::Exdev); }
    if flags & RENAME_EXCHANGE != 0 {
        let victim = d.st.wrap_any_ino(dest_victim.ok_or(VfsError::Enoent)?).ok_or(VfsError::Eio)?;
        if !super::crypt::permitted(inode, victim.inode())? { return Err(VfsError::Exdev); }
    }
    let s = RenameSides { st: &d.st, from_p, to_p, target, dest_victim,
        ctx: Some(vfs::CreateCtx { idmap: ctx.idmap, cred: ctx.cred, umask: ctx.umask }) };
    let (moved_is_dir, swapped_is_dir) = rename_sides(&s, &from_name, &to_name, flags)?;
    // Mirror the on-disk `..` accounting into the two cached VFS directory
    // inodes so `stat(2)`'s `st_nlink` agrees with the image without a
    // re-read (Linux `ext4_dec_count`/`ext4_inc_count` act on the live
    // inodes). EXCHANGE of a mixed pair moves one link the other way.
    if flags & RENAME_EXCHANGE != 0 {
        if from_p != to_p {
            if moved_is_dir && !swapped_is_dir { inode.drop_nlink(); new_dir.inc_nlink(); }
            if !moved_is_dir && swapped_is_dir { new_dir.drop_nlink(); inode.inc_nlink(); }
        }
    } else if moved_is_dir {
        // The same namespace publication retires the victim directory's
        // incoming parent link, balancing the arriving moved-directory link.
        if dest_victim.is_some() { inode.drop_nlink(); }
        else if from_p != to_p { inode.drop_nlink(); new_dir.inc_nlink(); }
    }
    d.invalidate_raw();
    if !core::ptr::eq(inode, new_dir) { nd.invalidate_raw(); }
    // A rename can append a destination leaf (or a whiteout can append in the
    // source directory). Keep the live VFS directory sizes aligned with the
    // journaled ext4 inode images, as ext4_append() does for Linux inodes.
    d.refresh_namespace_size(inode);
    if !core::ptr::eq(inode, new_dir) { nd.refresh_namespace_size(new_dir); }
    Ok(())
}

/// Flag-dispatched body shared by `i_op->rename` and the path-based
/// `rename_at`. # C: O(dir entries)
pub(crate) fn rename_sides(s: &RenameSides<'_>, old_name: &[u8], new_name: &[u8], flags: u32) -> KResult<(bool, bool)> {
    if s.from_p == s.to_p && old_name == new_name { return Ok((false, false)); }
    if s.dest_victim == Some(s.target) { return Ok((false, false)); }
    project_inherit_allows_child(s.mount(), s.to_p, s.target)?;
    let source = s.mount().read_inode(s.target).map_err(|_| VfsError::Eio)?;
    let victim = s.dest_victim.map(|ino| s.mount().read_inode(ino)).transpose().map_err(|_| VfsError::Eio)?;
    if flags & RENAME_EXCHANGE != 0 {
        cross_rename(s, old_name, new_name, &source, victim.as_ref().ok_or(VfsError::Enoent)?)?;
    } else {
        plain_rename(s, old_name, new_name, flags & RENAME_WHITEOUT != 0, &source, victim.as_ref())?;
    }
    Ok((source.is_dir(), victim.as_ref().is_some_and(|node| node.is_dir())))
}

/// `ext4_rename`: move `old_name` onto `new_name`, replacing whatever is
/// there. # C: O(dir entries)
fn plain_rename(s: &RenameSides<'_>, from_name: &[u8], to_name: &[u8], whiteout: bool,
    src: &crate::Inode, dest_raw: Option<&crate::Inode>) -> KResult<()> {
    let mount = s.mount();
    let src_is_dir = src.is_dir();
    let dest_is_dir = dest_raw.as_ref().map(|i| i.is_dir()).unwrap_or(false);
    if dest_raw.is_some_and(|inode| inode.links_count == 0) { return Err(VfsError::Eio); }
    if src_is_dir && dest_raw.is_some() && !dest_is_dir { return Err(VfsError::Enotdir); }
    if !src_is_dir && dest_is_dir { return Err(VfsError::Eisdir); }

    // Type agreement precedes directory emptiness and allocation admission.
    if dest_is_dir {
        if let Some(dst) = dest_raw.as_ref() {
            if !ext4_empty_dir(mount, dst) { return Err(VfsError::Enotempty); }
        }
    } else if src_is_dir && dest_raw.is_none() && s.to_p != s.from_p {
        // A directory gaining a new parent adds a `..` back-reference to it.
        let to_dir = mount.read_inode(s.to_p).map_err(|_| VfsError::Eio)?;
        if super::links::dir_link_max_reached(
            to_dir.links_count, to_dir.i_flags, mount.live_feature_ro_compat()) {
            return Err(VfsError::Emlink);
        }
    }

    // Linux's auto_da_alloc flushes delayed data before a rename replaces an
    // existing name. The flush belongs after both directory lookups and
    // before the rename transaction, so recovery cannot publish the new name
    // while the source inode's data is still only in the page cache.
    if s.dest_victim.is_some() && mount.behaviour().auto_da_alloc
        && crate::rootfs::framecache::writeback_inode(&s.st, s.target).is_err() {
        return Err(VfsError::Eio);
    }

    let now = mount.current_time();
    // SAFETY: whiteout owns a new inode lifetime; admission follows this guard.
    let _quota_activation = if whiteout { Some(unsafe { mount.quota_activation.read() }) } else { None };
    let marker = if whiteout {
        let parent = s.st.wrap_any_ino(s.from_p).ok_or(VfsError::Eio)?;
        let root_ctx = vfs::CreateCtx::root();
        let ctx = s.ctx.as_ref().unwrap_or(&root_ctx);
        let (uid, gid, mode) = mount.new_inode_owner(ctx, &parent, WHITEOUT_MODE, 0o7777, crate::inode::S_IFCHR);
        let acl = crate::acl::inherit(&parent, mode, 0, vfs::posix_acl::NewKind::Other)?;
        let metadata = crate::ialloc::CreateMetadata::new(Some(&acl), None);
        Some((uid, gid, acl, metadata))
    } else { None };
    let credits = (|| {
        let mut plan = crate::mount::budgets::CreditPlan::new(mount);
        for ino in [s.from_p, s.to_p, s.target] { plan.add_inode(ino)?; }
        // Source leaf and, on a cross-parent directory move, its dotdot leaf.
        plan.add_unknown_metadata(1 + usize::from(src_is_dir && s.from_p != s.to_p))?;
        if let Some(victim) = s.dest_victim {
            plan.add_inode(victim)?;
            plan.add_unknown_metadata(2)?; // Destination leaf and orphan slot.
            plan.add_superblock()?;
        } else { mount.plan_dir_insert(&mut plan, s.to_p)?; }
        if let Some((_, _, _, metadata)) = &marker {
            mount.plan_new_namespace_inode(&mut plan, 0, metadata)?;
        }
        plan.finish()
    })().map_err(super::regular::vfs_error_from_mount)?;
    let rename = mount.run_journaled_deferred(credits, |m| {
        if let Some((uid, gid, acl, metadata)) = marker {
            let group = (s.from_p - 1) / m.sb.inodes_per_group;
            m.with_new_inode_cleanup(group, false, |new| {
                let mut node = m.init_inode(s.from_p, new.ino, acl.mode, 1, uid, gid)?;
                new.initialized();
                metadata.store(m, new.ino, &mut node)?;
                let result = publish_plain(s, from_name, to_name, src, dest_raw, Some(new.ino), now)?;
                new.published();
                Ok(result)
            }, || super::super::quota::charge_new_inode(s.st, s.from_p, acl.mode, uid, gid)
                .map_err(crate::MountError::Quota),
            || super::super::quota::rollback_new_inode_charge(s.st, s.from_p, acl.mode, uid, gid)
                .map_err(|_| crate::MountError::BlockIo))
        } else { publish_plain(s, from_name, to_name, src, dest_raw, None, now) }
    });
    // Preparation may complete harmless capacity growth even when the final
    // rename fails. Keep canonical parent geometry current on both outcomes.
    refresh_parent_geometry(s);
    let out = rename.map_err(super::regular::vfs_error_from_mount)?;
    if let Some(out) = out { s.st.after_unlink(out)?; }
    Ok(())
}

fn publish_plain(s: &RenameSides<'_>, from_name: &[u8], to_name: &[u8], src: &crate::Inode,
    dest: Option<&crate::Inode>, whiteout: Option<u32>, now: vfs::Timespec64)
    -> Result<Option<crate::ialloc::UnlinkOutcome>, crate::MountError>
{
    let m = s.mount();
    let ftype = dirent_dt(src);
    let parent = m.read_inode(s.to_p)?;
    let insertion = if s.dest_victim.is_none() {
        Some(m.prepare_dir_insert(&parent, to_name, s.target, ftype)?)
    } else { None };
    // Capacity growth can move the source name; resolve existing entries only
    // after insertion preparation has completed its structural mutation.
    let mut edits = alloc::vec::Vec::new();
    if let Some(victim) = s.dest_victim {
        edits.push(crate::mount::DirReplacement { parent: s.to_p, name: to_name,
            expected: victim, inode: s.target, file_type: ftype });
    }
    edits.push(crate::mount::DirReplacement { parent: s.from_p, name: from_name,
        expected: s.target, inode: whiteout.unwrap_or(0),
        file_type: if whiteout.is_some() { crate::dir::DT_CHR } else { ftype } });
    let cross = s.from_p != s.to_p;
    if cross && src.is_dir() {
        edits.push(crate::mount::DirReplacement { parent: s.target, name: b"..",
            expected: s.from_p, inode: s.to_p, file_type: crate::dir::DT_DIR });
    }
    let prepared = m.prepare_dir_entries(&edits)?;
    let mut changes = alloc::vec::Vec::new();
    publication::change(&mut changes, s.target, 0, false, false);
    let cross_link = i32::from(cross && src.is_dir());
    publication::change(&mut changes, s.from_p, -cross_link, false, true);
    publication::change(&mut changes, s.to_p, cross_link - i32::from(dest.is_some_and(|d| d.is_dir())), false, true);
    if let Some(victim) = dest {
        publication::change(&mut changes, victim.ino, -1, victim.is_dir(), false);
    }
    if let Some(marker) = whiteout { publication::change(&mut changes, marker, 0, false, false); }
    publication::publish(m, insertion.as_ref(), &prepared, &changes,
        s.dest_victim.map(|ino| (ino, s.to_p)), now)
}

fn refresh_parent_geometry(s: &RenameSides<'_>) {
    let Some(sb) = s.st.i_sb() else { return; };
    for ino in [s.from_p, s.to_p] {
        if let Some(inode) = sb.ilookup(super::ids::ext4_wrap_ino(ino)) {
            if let Some(data) = inode.private::<Ext4StatData>() { data.refresh_namespace_size(&inode); }
        }
        if s.from_p == s.to_p { break; }
    }
}

/// `ext4_cross_rename` (`RENAME_EXCHANGE`): swap the two existing entries in
/// ONE journaled transaction. Neither inode's link count changes; only the
/// PARENTS' counts move, and only when exactly one of the pair is a directory
/// crossing between different parents (Linux `dir_nlink_delta`).
/// # C: O(dir entries)
fn cross_rename(s: &RenameSides<'_>, from_name: &[u8], to_name: &[u8], src: &crate::Inode, dst: &crate::Inode) -> KResult<()> {
    let mount = s.mount();
    let bino = s.dest_victim.ok_or(VfsError::Enoent)?;
    project_inherit_allows_child(mount, s.from_p, bino)?;
    let (src_is_dir, dst_is_dir) = (src.is_dir(), dst.is_dir());
    let now = mount.current_time();
    let cross = s.from_p != s.to_p;
    if cross && src_is_dir != dst_is_dir {
        let gaining = if src_is_dir { s.to_p } else { s.from_p };
        let parent = mount.read_inode(gaining).map_err(|_| VfsError::Eio)?;
        if super::links::dir_link_max_reached(parent.links_count, parent.i_flags, mount.live_feature_ro_compat()) {
            return Err(VfsError::Emlink);
        }
    }
    let mut plan = crate::mount::budgets::CreditPlan::new(mount);
    for ino in [s.from_p, s.to_p, s.target, bino] {
        plan.add_inode(ino).map_err(super::regular::vfs_error_from_mount)?;
    }
    // Two selected name leaves and the dotdot leaves of directories crossing
    // parents. Inline entries alias already counted inode-table slots.
    plan.add_unknown_metadata(2 + usize::from(cross && src_is_dir) + usize::from(cross && dst_is_dir))
        .map_err(super::regular::vfs_error_from_mount)?;
    let credits = plan.finish().map_err(super::regular::vfs_error_from_mount)?;
    mount.run_journaled_deferred(credits, |m| {
        let mut edits = alloc::vec![
            crate::mount::DirReplacement { parent: s.from_p, name: from_name, expected: s.target,
                inode: bino, file_type: dirent_dt(dst) },
            crate::mount::DirReplacement { parent: s.to_p, name: to_name, expected: bino,
                inode: s.target, file_type: dirent_dt(src) },
        ];
        if cross && src_is_dir {
            edits.push(crate::mount::DirReplacement { parent: s.target, name: b"..",
                expected: s.from_p, inode: s.to_p, file_type: crate::dir::DT_DIR });
        }
        if cross && dst_is_dir {
            edits.push(crate::mount::DirReplacement { parent: bino, name: b"..",
                expected: s.to_p, inode: s.from_p, file_type: crate::dir::DT_DIR });
        }
        let prepared = m.prepare_dir_entries(&edits)?;
        let mut changes = alloc::vec::Vec::new();
        publication::change(&mut changes, s.target, 0, false, false);
        publication::change(&mut changes, bino, 0, false, false);
        let delta = if cross { i32::from(dst_is_dir) - i32::from(src_is_dir) } else { 0 };
        publication::change(&mut changes, s.from_p, delta, false, true);
        publication::change(&mut changes, s.to_p, -delta, false, true);
        publication::publish(m, None, &prepared, &changes, None, now).map(|_| ())
    }).map_err(|_| VfsError::Eio)
}
