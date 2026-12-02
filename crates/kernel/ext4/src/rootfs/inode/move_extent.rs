use alloc::sync::Arc;

use vfs::{File, FileType, MoveExtentOutcome, MoveExtentRequest, VfsError};
use vfs::inode::{S_DAX, S_ENCRYPTED};

use super::data::Ext4FileData;

const EXT_MAX_BLOCKS: u64 = u32::MAX as u64;

#[derive(Clone, Copy, Default)]
struct Validity {
    bigalloc: bool,
    dax: bool,
    data_journal: bool,
    encrypted: bool,
    extents: bool,
    donor_setid: bool,
    donor_immutable_append: bool,
    swapfile: bool,
    quota: bool,
    empty: bool,
}

fn validity_error(f: Validity) -> Option<VfsError> {
    if f.bigalloc || f.dax || f.data_journal || f.encrypted || !f.extents { return Some(VfsError::Eopnotsupp); }
    if f.donor_setid { return Some(VfsError::Einval); }
    if f.donor_immutable_append { return Some(VfsError::Eperm); }
    if f.swapfile { return Some(VfsError::Etxtbsy); }
    if f.quota { return Some(VfsError::Eopnotsupp); }
    if f.empty { return Some(VfsError::Einval); }
    None
}

fn error(error: VfsError) -> MoveExtentOutcome { MoveExtentOutcome::error(error) }

fn validity(orig: &File, donor: &File, a: &Ext4FileData, b: &Ext4FileData)
    -> Result<(crate::Inode, crate::Inode), VfsError> {
    if Arc::ptr_eq(orig.inode(), donor.inode()) { return Err(VfsError::Einval); }
    if !Arc::ptr_eq(&a.st, &b.st) { return Err(VfsError::Einval); }
    if orig.inode().file_type() != FileType::Regular || donor.inode().file_type() != FileType::Regular {
        return Err(VfsError::Einval);
    }
    let mount = &a.st.mount;
    let orig_raw = mount.read_inode(a.ino).map_err(|e| crate::rootfs::fserror::report(&a.st, e))?;
    let donor_raw = mount.read_inode(b.ino).map_err(|e| crate::rootfs::fserror::report(&a.st, e))?;
    let facts = Validity {
        bigalloc: mount.sb.has_bigalloc(),
        dax: orig.inode().i_flags() & S_DAX != 0,
        data_journal: mount.inode_data_mode(orig_raw.mode, orig_raw.i_flags).journals_data()
            || mount.inode_data_mode(donor_raw.mode, donor_raw.i_flags).journals_data(),
        encrypted: orig.inode().i_flags() & S_ENCRYPTED != 0 || donor.inode().i_flags() & S_ENCRYPTED != 0,
        extents: orig_raw.i_flags & crate::inode::EXT4_EXTENTS_FL != 0
            && donor_raw.i_flags & crate::inode::EXT4_EXTENTS_FL != 0,
        donor_setid: donor.inode().i_mode() & (vfs::S_ISUID | vfs::S_ISGID) != 0,
        donor_immutable_append: donor.inode().i_flags() & (vfs::S_IMMUTABLE | vfs::S_APPEND) != 0,
        swapfile: orig.inode().is_swapfile() || donor.inode().is_swapfile(),
        quota: mount.sb.is_quota_inode(a.ino) || mount.sb.is_quota_inode(b.ino),
        empty: orig.inode().size() == 0 || donor.inode().size() == 0,
    };
    if let Some(error) = validity_error(facts) { return Err(error); }
    Ok((orig_raw, donor_raw))
}

fn adjusted_len(orig_size: u64, donor_size: u64, request: MoveExtentRequest, bs: u64) -> Result<u64, VfsError> {
    let page_blocks = (hal::PAGE_SIZE_BYTES / bs).max(1);
    if request.orig_start % page_blocks != request.donor_start % page_blocks { return Err(VfsError::Einval); }
    let orig_end = request.orig_start.checked_add(request.len).ok_or(VfsError::Einval)?;
    let donor_end = request.donor_start.checked_add(request.len).ok_or(VfsError::Einval)?;
    if request.orig_start >= EXT_MAX_BLOCKS || request.donor_start >= EXT_MAX_BLOCKS
        || request.len > EXT_MAX_BLOCKS || orig_end >= EXT_MAX_BLOCKS || donor_end >= EXT_MAX_BLOCKS {
        return Err(VfsError::Einval);
    }
    let orig_eof = orig_size.div_ceil(bs);
    let donor_eof = donor_size.div_ceil(bs);
    let len = request.len.min(orig_eof.saturating_sub(request.orig_start))
        .min(donor_eof.saturating_sub(request.donor_start));
    if len == 0 { Err(VfsError::Einval) } else { Ok(len) }
}

/// Ordered two-inode move owner. # C: O(extents + moved blocks)
pub(crate) fn move_extents(orig: &File, donor: &File, request: MoveExtentRequest) -> MoveExtentOutcome {
    let Some(a) = orig.inode().private::<Ext4FileData>() else { return error(VfsError::Enotty); };
    let Some(b) = donor.inode().private::<Ext4FileData>() else { return error(VfsError::Enotty); };
    let _inodes = vfs::lock_two_nondirectories(orig.inode(), donor.inode());
    if let Err(error) = validity(orig, donor, a, b) { return MoveExtentOutcome::error(error); }
    let bs = u64::from(a.st.mount.sb.block_size);
    let len = match adjusted_len(orig.inode().size(), donor.inode().size(), request, bs) {
        Ok(len) => len, Err(error) => return MoveExtentOutcome::error(error),
    };
    let _a_mutation = match a.begin_swap_mutation(orig.inode()) {
        Ok(guard) => guard, Err(error) => return MoveExtentOutcome::error(error),
    };
    let _b_mutation = match b.begin_swap_mutation(donor.inode()) {
        Ok(guard) => guard, Err(error) => return MoveExtentOutcome::error(error),
    };
    let a_first = core::ptr::from_ref(orig.inode().as_ref()) <= core::ptr::from_ref(donor.inode().as_ref());
    let (first, second) = if a_first { (a, b) } else { (b, a) };
    let _first_dio = first.exclude_dio();
    let _second_dio = second.exclude_dio();
    let orig_start = request.orig_start * bs;
    let donor_start = request.donor_start * bs;
    let bytes = len * bs;
    let (_first_mapping, _second_mapping) = if a_first {
        let first = match a.frames.lock_clean_range(orig_start, orig_start + bytes) {
            Ok(guard) => guard, Err(()) => return error(VfsError::Eio),
        };
        let second = match b.frames.lock_clean_range(donor_start, donor_start + bytes) {
            Ok(guard) => guard, Err(()) => return error(VfsError::Eio),
        };
        (first, second)
    } else {
        let first = match b.frames.lock_clean_range(donor_start, donor_start + bytes) {
            Ok(guard) => guard, Err(()) => return error(VfsError::Eio),
        };
        let second = match a.frames.lock_clean_range(orig_start, orig_start + bytes) {
            Ok(guard) => guard, Err(()) => return error(VfsError::Eio),
        };
        (second, first)
    };
    let result = a.st.mount.move_extents(a.ino, b.ino, request.orig_start, request.donor_start, len);
    let (moved, final_error) = match result {
        Ok(moved) => (moved, None),
        Err((error, moved)) => (moved, Some(crate::rootfs::fserror::report(&a.st, error))),
    };
    if moved != 0 {
        let donor_end = donor_start + moved * bs;
        if let Err(error) = b.frames.zero_cached_range(donor_start, donor_end) {
            return MoveExtentOutcome { moved_len: moved, error: Some(error) };
        }
        a.refresh_inode_usage(orig.inode());
        b.refresh_inode_usage(donor.inode());
    }
    MoveExtentOutcome { moved_len: moved, error: final_error }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(orig_start: u64, donor_start: u64, len: u64) -> MoveExtentRequest {
        MoveExtentRequest { orig_start, donor_start, len }
    }

    #[test]
    fn range_requires_matching_page_offset_and_ext4_bounds() {
        assert_eq!(adjusted_len(64 << 10, 64 << 10, request(1, 2, 1), 1024), Err(VfsError::Einval));
        assert_eq!(adjusted_len(u64::MAX, u64::MAX,
            request(EXT_MAX_BLOCKS - 1, EXT_MAX_BLOCKS - 1, 1), 4096), Err(VfsError::Einval));
    }

    #[test]
    fn range_clamps_to_both_eofs_and_rejects_empty_result() {
        assert_eq!(adjusted_len(5 * 4096, 4 * 4096, request(2, 2, 8), 4096), Ok(2));
        assert_eq!(adjusted_len(4096, 4096, request(1, 1, 1), 4096), Err(VfsError::Einval));
    }

    #[test]
    fn validity_rejections_keep_linux_order_and_errno() {
        let valid = Validity { extents: true, ..Default::default() };
        assert_eq!(validity_error(valid), None);
        for (facts, expected) in [
            (Validity { bigalloc: true, ..valid }, VfsError::Eopnotsupp),
            (Validity { dax: true, ..valid }, VfsError::Eopnotsupp),
            (Validity { data_journal: true, ..valid }, VfsError::Eopnotsupp),
            (Validity { encrypted: true, ..valid }, VfsError::Eopnotsupp),
            (Validity { extents: false, ..valid }, VfsError::Eopnotsupp),
            (Validity { donor_setid: true, ..valid }, VfsError::Einval),
            (Validity { donor_immutable_append: true, ..valid }, VfsError::Eperm),
            (Validity { swapfile: true, ..valid }, VfsError::Etxtbsy),
            (Validity { quota: true, ..valid }, VfsError::Eopnotsupp),
            (Validity { empty: true, ..valid }, VfsError::Einval),
        ] { assert_eq!(validity_error(facts), Some(expected)); }
        assert_eq!(validity_error(Validity { donor_setid: true,
            donor_immutable_append: true, ..valid }), Some(VfsError::Einval));
    }
}
