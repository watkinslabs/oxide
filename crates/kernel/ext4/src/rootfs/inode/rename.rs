// ext4 `i_op->rename` — same-dir and cross-dir rename, plus the RENAME_EXCHANGE
// and RENAME_WHITEOUT variants. Split out of `special.rs` per `08§7`.
//
// What lives here that did not exist before: the ENOTEMPTY gate on a
// directory destination (without it a rename over a populated directory ran
// `Mount::rmdir`, whose contract is "caller-verified-empty", and freed the
// destination's blocks with its children still linked), the cross-parent `..`
// repoint + parent `i_links_count` fixups for a moved directory, the EMLINK
// ceiling, and the four Linux timestamp stamps.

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
    inode: &Inode, old_name: &str, new_dir: &Inode, new_name: &str, flags: u32,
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
    let target = d.st.lookup_child_ino_result(from_p, old_name).map_err(super::super::ops::namei_error_from_mount)?;
    let dest_victim = optional_victim(d.st.lookup_child_ino_result(to_p, new_name))?;
    let s = RenameSides { st: &d.st, from_p, to_p, target, dest_victim };
    let (moved_is_dir, swapped_is_dir) = rename_sides(&s, old_name.as_bytes(), new_name.as_bytes(), flags)?;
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
        // A replaced directory victim surrendered the destination's incoming
        // link inside `Mount::rmdir`, so the destination's count already
        // balances the arriving `..` and only the source parent drops one
        // (Linux `simple_rename`'s `drop_nlink(old_dir)` in both branches).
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
    if s.dest_victim == Some(s.target) && flags & RENAME_WHITEOUT == 0 { return Ok((false, false)); }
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
    let ftype = dirent_dt(src);
    let src_is_dir = src.is_dir();
    let dest_is_dir = dest_raw.as_ref().map(|i| i.is_dir()).unwrap_or(false);

    // Linux `ext4_rename`: `if (!ext4_empty_dir(new.inode)) return -ENOTEMPTY`.
    // Linux reaches that test only for a directory SOURCE because `may_delete`
    // already answered EISDIR for a non-directory source onto a directory
    // victim; the emptiness test is keyed on the VICTIM here so the path-based
    // `rename_at` API — which has no VFS layer above it — cannot hand a
    // populated directory to `Mount::rmdir`, whose contract is
    // "caller-verified-empty" and which would otherwise free the victim's
    // blocks and inode with its children still linked.
    if dest_is_dir {
        if let Some(dst) = dest_raw.as_ref() {
            if !ext4_empty_dir(mount, dst) { return Err(VfsError::Enotempty); }
        }
    } else if src_is_dir && dest_raw.is_none() && s.to_p != s.from_p {
        // A directory gaining a new parent adds a `..` back-reference to it.
        let to_dir = mount.read_inode(s.to_p).map_err(|_| VfsError::Eio)?;
        if super::links::dir_link_max_reached(
            to_dir.links_count, to_dir.i_flags, mount.sb.feature_ro_compat) {
            return Err(VfsError::Emlink);
        }
    }

    // Linux's auto_da_alloc flushes delayed data before a rename replaces an
    // existing name. The flush belongs after both directory lookups and
    // before the rename transaction, so recovery cannot publish the new name
    // while the source inode's data is still only in the page cache.
    if s.dest_victim.is_some() && mount.behaviour().auto_da_alloc
        && crate::rootfs::framecache::writeback_inode(mount, s.target).is_err() {
        return Err(VfsError::Eio);
    }

    // A whiteout is a freshly allocated character device in the source
    // directory, so it receives that directory's default ACL before the
    // rename transaction links the marker at the vacated name.
    let whiteout_acl = if whiteout {
        let parent = s.st.wrap_any_ino(s.from_p).ok_or(VfsError::Eio)?;
        Some(crate::acl::inherit(&parent, WHITEOUT_MODE, 0, vfs::posix_acl::NewKind::Other)?)
    } else {
        None
    };

    if let Some(acl) = whiteout_acl.as_ref() {
        super::super::quota::charge_new_inode(s.st, s.from_p, acl.mode, 0, 0)?;
    }
    let now = mount.current_time();
    let cross_dir_move = src_is_dir && s.from_p != s.to_p;
    let mut dest_out = None;
    let rename = mount.run_journaled_deferred(|m| {
        // Existing destinations are rewritten in place: removal would lose
        // the victim name before the replacement has passed preparation.
        if let Some(victim) = s.dest_victim {
            let mut edits = alloc::vec![crate::mount::DirReplacement {
                parent: s.to_p, name: to_name, expected: victim, inode: s.target, file_type: ftype,
            }, crate::mount::DirReplacement {
                parent: s.from_p, name: from_name, expected: s.target, inode: 0, file_type: ftype,
            }];
            if cross_dir_move {
                edits.push(crate::mount::DirReplacement { parent: s.target, name: b"..",
                    expected: s.from_p, inode: s.to_p, file_type: crate::dir::DT_DIR });
            }
            m.replace_dir_entries(&edits)?;
        } else {
            m.dir_link_in_transaction(s.to_p, to_name, s.target, ftype)?;
        }
        if s.dest_victim.is_none() { m.dir_unlink_in_transaction(s.from_p, from_name)?; }
        if let Some(acl) = whiteout_acl.as_ref() {
            m.create_mknod_in_transaction(s.from_p, from_name, acl.mode, 0, 0, 0, Some(acl))?;
        }
        if let Some(victim) = s.dest_victim {
            let links = if dest_is_dir {
                // Replacement retires the victim inode, never the new name.
                m.adjust_nlink_ctime_in_transaction(victim, -i32::from(dest_raw.unwrap().links_count), Some(now))?
            } else { m.adjust_nlink_ctime_in_transaction(victim, -1, Some(now))? };
            if links == 0 { m.orphan_add(victim)?; }
            if dest_is_dir { m.adjust_nlink_in_transaction(s.to_p, -1)?; }
            dest_out = Some(crate::ialloc::UnlinkOutcome { parent: s.to_p, ino: victim, links, ctime: now });
        }
        if cross_dir_move {
            if s.dest_victim.is_none() { m.set_dotdot_in_transaction(s.target, s.to_p)?; }
            m.adjust_nlink_in_transaction(s.from_p, -1)?;
            m.adjust_nlink_in_transaction(s.to_p, 1)?;
        }
        m.touch_inode_ctime_in_transaction(s.target, now)?;
        m.touch_inode_mtime_ctime_in_transaction(s.from_p, now)?;
        if s.from_p != s.to_p { m.touch_inode_mtime_ctime_in_transaction(s.to_p, now)?; }
        Ok(())
    });
    if let Err(e) = rename {
        mount.refresh_cached_meta();
        if let Some(acl) = whiteout_acl.as_ref() {
            let _ = super::super::quota::rollback_new_inode_charge(s.st, s.from_p, acl.mode, 0, 0);
        }
        return Err(super::regular::vfs_error_from_mount(e));
    }
    if let Some(out) = dest_out { s.st.after_unlink(out)?; }
    Ok(())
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
        if super::links::dir_link_max_reached(parent.links_count, parent.i_flags, mount.sb.feature_ro_compat) {
            return Err(VfsError::Emlink);
        }
    }
    mount.run_journaled_deferred(|m| {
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
        m.replace_dir_entries(&edits)?;
        if cross {
            // `ext4_update_dir_count`: a delta only exists when the pair is
            // mixed — swapping two directories leaves both counts intact.
            if src_is_dir && !dst_is_dir { m.adjust_nlink_in_transaction(s.from_p, -1)?; m.adjust_nlink_in_transaction(s.to_p, 1)?; }
            if !src_is_dir && dst_is_dir { m.adjust_nlink_in_transaction(s.from_p, 1)?; m.adjust_nlink_in_transaction(s.to_p, -1)?; }
        }
        m.touch_inode_ctime_in_transaction(s.target, now)?;
        m.touch_inode_ctime_in_transaction(bino, now)?;
        m.touch_inode_mtime_ctime_in_transaction(s.from_p, now)?;
        if cross { m.touch_inode_mtime_ctime_in_transaction(s.to_p, now)?; }
        Ok(())
    }).map_err(|_| VfsError::Eio)
}
