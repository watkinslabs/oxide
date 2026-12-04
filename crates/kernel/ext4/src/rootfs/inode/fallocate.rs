// `ext4_fallocate` — the mode dispatch and the
// ext4-side `inode_newsize_ok` policy, split out of `regular.rs` so the
// inode-ops manifest stays under the file cap.
//
// Module manifest:
// - range: COLLAPSE_RANGE / INSERT_RANGE argument admission (pure, hosted).

mod range;

use core::sync::atomic::Ordering;
use vfs::uapi::{FALLOC_FL_ALLOCATE_RANGE, FALLOC_FL_COLLAPSE_RANGE, FALLOC_FL_INSERT_RANGE,
    FALLOC_FL_KEEP_SIZE, FALLOC_FL_MODE_MASK, FALLOC_FL_PUNCH_HOLE, FALLOC_FL_WRITE_ZEROES,
    FALLOC_FL_ZERO_RANGE};
use vfs::{Inode, KResult, VfsError};

use super::data::Ext4FileData;
use super::regular::fs_err;

/// Every mode `ext4_fallocate` admits. `FALLOC_FL_UNSHARE_RANGE` is absent —
/// ext4 has no shared (reflinked) blocks to unshare, so it reports
/// `EOPNOTSUPP` for a mode the VFS ladder itself accepts.
const EXT4_SUPPORTED_MODES: u32 = FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE
    | FALLOC_FL_ZERO_RANGE | FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_INSERT_RANGE
    | FALLOC_FL_WRITE_ZEROES;

/// Page mask used to align the frame-cache invalidation to the containing page.
const PAGE_MASK: u64 = !(hal::PAGE_SIZE_BYTES - 1);

/// `ext4_fallocate` — decode `mode` and run the matching extent operation.
///
/// COLLAPSE_RANGE and INSERT_RANGE both re-index every extent past the range —
/// logical block numbers move down or up across the whole tree — so both are
/// served by the extent shift primitive rather than by the in-place edits the
/// other modes use. Their extra argument rules live in `range`.
/// # C: O(len/blocksize)
pub(crate) fn ext4_fallocate(inode: &Inode, mode: u32, off: u64, len: u64) -> KResult<()> {
    if mode & !EXT4_SUPPORTED_MODES != 0 { return Err(VfsError::Eopnotsupp); }
    if inode.i_flags() & vfs::inode::S_VERITY != 0 { return Err(VfsError::Eperm); }
    let d = inode.private::<Ext4FileData>().ok_or(VfsError::Eio)?;
    let _mutation = d.begin_swap_mutation(inode)?;
    let operation = mode & FALLOC_FL_MODE_MASK;
    if encrypted_shift_unsupported(inode.i_flags(), operation) { return Err(VfsError::Eopnotsupp); }
    if operation == FALLOC_FL_WRITE_ZEROES
        && !d.st.mount.dev.queue_limits().is_ok_and(|limits|
            limits.max_write_zeroes_unmap_sectors() != 0)
    {
        return Err(VfsError::Eopnotsupp);
    }
    let _admission = d.exclude_dio();
    let keep_size = mode & FALLOC_FL_KEEP_SIZE != 0;
    match operation {
        // Preallocation: map the range as UNWRITTEN extents (no data I/O).
        FALLOC_FL_ALLOCATE_RANGE => {
            // SAFETY: reserving storage preserves buffered bytes; DIO has drained.
            let _invalidate = unsafe { d.frames.invalidate_lock.write() };
            // SAFETY: DIO has drained, so queued quota activation cannot prevent
            // an older completion from taking its own quota read and releasing DIO.
            let activation = unsafe { d.st.mount.quota_activation.read() };
            let raw = d.st.mount.preallocation_inode(d.ino).map_err(|e| fs_err(&d.st, e))?;
            grow_check(inode, d, keep_size, off, len)?;
            let result = d.st.mount.preallocate_extents(raw, off, len, keep_size,
                Some((d.frames.as_ref(), &activation)));
            // Reserving storage leaves buffered bytes and mapped folios live.
            // The persistent size can still lag a previous delayed write.
            let raw = d.st.mount.read_inode(d.ino).map_err(|e| fs_err(&d.st, e))?;
            inode.set_blocks(raw.i_blocks);
            super::data::publish_size_max(inode, raw.size);
            return result.map_err(|e| fs_err(&d.st, e));
        }
        // Deallocate the range → holes, which read as zeros. Size unchanged
        // (the VFS ladder already required KEEP_SIZE for this mode).
        FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE | FALLOC_FL_WRITE_ZEROES => {
            let punch = mode & FALLOC_FL_PUNCH_HOLE != 0;
            let write_zeroes = mode & FALLOC_FL_WRITE_ZEROES != 0;
            let crypt = if write_zeroes { crate::rootfs::inode::crypt::require_key(inode)? }
                else { None };
            if !punch { grow_check(inode, d, keep_size, off, len)?; }
            let end = off.checked_add(len).ok_or(VfsError::Einval)?;
            // A dirty delayed extension can be the only owner of the live EOF
            // passed to punch. Settle that EOF before reading the disk inode.
            let mut invalidate = d.frames.lock_clean_range(0, u64::MAX).map_err(|_| VfsError::Eio)?;
            let mut done = crate::extent_rw::ZeroedBytes::default();
            let result = if punch {
                let raw = d.st.mount.read_inode(d.ino).map_err(|e| fs_err(&d.st, e))?;
                let first = off.div_ceil(hal::PAGE_SIZE_BYTES);
                let after = end / hal::PAGE_SIZE_BYTES;
                if first < after {
                    // The extent tree is the DAX PFN owner, so revoke full-page
                    // mappings before punch removes that ownership.
                    inode.file_rmap().unmap_truncate_range(first, after);
                }
                if let Some(edge_end) = crate::extent_rw::punch_end(raw.size, off, len,
                    u64::from(d.st.mount.sb.block_size)).map_err(|e| fs_err(&d.st, e))? {
                    d.frames.zero_mapped_range(off, edge_end)?;
                    drop(invalidate);
                    d.frames.writeback_range(off, edge_end).map_err(|_| VfsError::Eio)?;
                    invalidate = d.frames.lock_clean_range(0, u64::MAX).map_err(|_| VfsError::Eio)?;
                }
                d.st.mount.punch_hole_progress(d.ino, off, len, false, &mut done)
            } else {
                d.st.mount.zero_range_progress(d.ino, off, len, keep_size,
                    write_zeroes, false, crypt.as_deref(), &mut done)
            };
            d.refresh_inode_usage(inode);
            let operation_error = if let Err(error) = result {
                for r in [done.head.clone(), done.blocks.clone(), done.tail.clone()] {
                    if !r.is_empty() { d.frames.zero_cached_range(r.start, r.end)?; }
                }
                Some(fs_err(&d.st, error))
            } else {
                None
            };
            if operation_error.is_none() && !punch {
                for r in [done.head.clone(), done.tail.clone()] {
                    d.frames.zero_mapped_range(r.start, r.end)?;
                }
            }
            if operation_error.is_none() { d.frames.zero_cached_range(off, end)?; }
            if operation_error.is_none() && punch {
                let first = off.div_ceil(hal::PAGE_SIZE_BYTES);
                let after = end / hal::PAGE_SIZE_BYTES;
                if first < after { d.frames.try_invalidate_pages(first, after - 1); }
            }
            drop(invalidate);
            d.frames.writeback_range(off, end).map_err(|_| VfsError::Eio)?;
            if let Some(error) = operation_error { return Err(error); }
            return Ok(());
        }
        // Remove the range and pull the tail down; `i_size` shrinks by `len`.
        FALLOC_FL_COLLAPSE_RANGE => {
            let alignment = u64::from(d.st.mount.sb.cluster_size);
            range::collapse_range_ok(off, len, d.size_hint.load(Ordering::Acquire), alignment)?;
            let _invalidate = d.frames.lock_clean_range(off & PAGE_MASK, u64::MAX).map_err(|_| VfsError::Eio)?;
            d.frames.truncate_pages(inode, off & PAGE_MASK)?;
            let result = d.st.mount.collapse_range_inode(d.ino, off, len);
            d.refresh_inode_usage_exact(inode);
            return result.map_err(|e| fs_err(&d.st, e));
        }
        // Open a hole at the offset and push the tail up; `i_size` grows by `len`.
        FALLOC_FL_INSERT_RANGE => {
            let alignment = u64::from(d.st.mount.sb.cluster_size);
            let maxbytes = super::regular::limits::maxbytes(d);
            range::insert_range_ok(off, len, d.size_hint.load(Ordering::Acquire), alignment, maxbytes)?;
            let _invalidate = d.frames.lock_clean_range(off & PAGE_MASK, u64::MAX).map_err(|_| VfsError::Eio)?;
            d.frames.truncate_pages(inode, off & PAGE_MASK)?;
            let result = d.st.mount.insert_range_inode(d.ino, off, len);
            d.refresh_inode_usage(inode);
            return result.map_err(|e| fs_err(&d.st, e));
        }
        _ => return Err(VfsError::Eopnotsupp),
    }
}

/// Logical-block-number-derived IVs make extent shifting invalid without
/// decrypting and re-encrypting every moved data unit. # C: O(1)
fn encrypted_shift_unsupported(flags: u32, operation: u32) -> bool {
    flags & vfs::inode::S_ENCRYPTED != 0
        && matches!(operation, FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_INSERT_RANGE)
}

/// `inode_newsize_ok` exactly where `ext4_do_fallocate`/`ext4_zero_range` place
/// it: only when the request will actually move the file's end. A KEEP_SIZE
/// request never grows the file, so `RLIMIT_FSIZE` does not bind — the opposite
/// of shmem, which commits pages either way and checks unconditionally.
/// # C: O(1)
fn grow_check(inode: &Inode, d: &Ext4FileData, keep_size: bool, off: u64, len: u64) -> KResult<()> {
    if keep_size { return Ok(()); }
    let end = off.checked_add(len).ok_or(VfsError::Einval)?;
    if end <= d.size_hint.load(Ordering::Acquire) { return Ok(()); }
    super::regular::limits::newsize_ok(inode, d, end)
}

#[cfg(test)]
mod tests {
    use super::encrypted_shift_unsupported;
    use vfs::uapi::{FALLOC_FL_COLLAPSE_RANGE, FALLOC_FL_INSERT_RANGE, FALLOC_FL_ZERO_RANGE};

    #[test]
    fn encrypted_files_reject_logical_block_shifts_only() {
        let encrypted = vfs::inode::S_ENCRYPTED;
        assert!(encrypted_shift_unsupported(encrypted, FALLOC_FL_COLLAPSE_RANGE));
        assert!(encrypted_shift_unsupported(encrypted, FALLOC_FL_INSERT_RANGE));
        assert!(!encrypted_shift_unsupported(encrypted, FALLOC_FL_ZERO_RANGE));
        assert!(!encrypted_shift_unsupported(0, FALLOC_FL_COLLAPSE_RANGE));
    }
}
