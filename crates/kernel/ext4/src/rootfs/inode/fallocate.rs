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
    let d = inode.private::<Ext4FileData>().ok_or(VfsError::Eio)?;
    let _mutation = d.begin_swap_mutation(inode)?;
    let _admission = d.exclude_dio();
    // SAFETY: range changes replace extent roots and may wait for old readers.
    let _invalidate = unsafe { d.frames.invalidate_lock.write() };
    let keep_size = mode & FALLOC_FL_KEEP_SIZE != 0;
    match mode & FALLOC_FL_MODE_MASK {
        // Preallocation: map the range as UNWRITTEN extents (no data I/O).
        FALLOC_FL_ALLOCATE_RANGE => {
            let raw = d.st.mount.preallocation_inode(d.ino).map_err(|e| fs_err(&d.st, e))?;
            grow_check(inode, d, keep_size, off, len)?;
            let transfer = crate::extent_rw::delalloc::Conversion::new(&d.st.mount, &d.frames);
            let result = d.st.mount.run_journaled(|m| {
                m.preallocate_extents(raw, off, len, keep_size, Some(&transfer))?;
                transfer.finish_quota()
            });
            result.map_err(|e| fs_err(&d.st, e))?;
            // Reserving storage leaves buffered bytes and mapped folios live.
            // The persistent size can still lag a previous delayed write.
            let raw = d.st.mount.read_inode(d.ino).map_err(|e| fs_err(&d.st, e))?;
            inode.set_blocks(raw.i_blocks);
            super::data::publish_size_max(inode, raw.size);
            return Ok(());
        }
        // Deallocate the range → holes, which read as zeros. Size unchanged
        // (the VFS ladder already required KEEP_SIZE for this mode).
        FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE | FALLOC_FL_WRITE_ZEROES => {
            let punch = mode & FALLOC_FL_PUNCH_HOLE != 0;
            if !punch { grow_check(inode, d, keep_size, off, len)?; }
            let end = off.checked_add(len).ok_or(VfsError::Einval)?;
            d.frames.writeback_locked().map_err(|_| VfsError::Eio)?;
            if punch {
                d.st.mount.punch_hole_inode(d.ino, off, len).map_err(|e| fs_err(&d.st, e))?;
            } else {
                let write_zeroes = mode & FALLOC_FL_WRITE_ZEROES != 0;
                d.st.mount.zero_range_inode(d.ino, off, len, keep_size, write_zeroes)
                    .map_err(|e| fs_err(&d.st, e))?;
            }
            d.refresh_inode_usage(inode);
            d.frames.zero_cached_range(off, end)?;
            if punch {
                let first = off.div_ceil(hal::PAGE_SIZE_BYTES);
                let after = end / hal::PAGE_SIZE_BYTES;
                if first < after { d.frames.try_invalidate_pages(first, after - 1); }
            }
            return Ok(());
        }
        // Remove the range and pull the tail down; `i_size` shrinks by `len`.
        FALLOC_FL_COLLAPSE_RANGE => {
            let bs = d.st.mount.sb.block_size as u64;
            range::collapse_range_ok(off, len, d.size_hint.load(Ordering::Acquire), bs)?;
            flush_before_shift(d)?;
            d.st.mount.collapse_range_inode(d.ino, off, len).map_err(|e| fs_err(&d.st, e))?;
        }
        // Open a hole at the offset and push the tail up; `i_size` grows by `len`.
        FALLOC_FL_INSERT_RANGE => {
            let bs = d.st.mount.sb.block_size as u64;
            let maxbytes = inode.i_sb().map_or(u64::MAX, |sb| sb.s_maxbytes());
            range::insert_range_ok(off, len, d.size_hint.load(Ordering::Acquire), bs, maxbytes)?;
            flush_before_shift(d)?;
            d.st.mount.insert_range_inode(d.ino, off, len).map_err(|e| fs_err(&d.st, e))?;
        }
        _ => return Err(VfsError::Eopnotsupp),
    }
    // Both shifts replace the cache contents from this offset through EOF.
    d.frames.invalidate_range(off & PAGE_MASK, u64::MAX);
    d.refresh_inode_usage(inode);
    Ok(())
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
    vfs::inode_newsize_ok(inode, end)
}

/// Drain dirty cached pages before a range shift re-indexes the extents.
/// The cache is keyed by file offset, so writeback after the shift would land
/// buffered bytes at the offsets they occupied BEFORE the move. Once the data
/// is on disk the cached copies are dropped by the invalidation in the caller.
/// # C: O(dirty pages) I/O
fn flush_before_shift(d: &Ext4FileData) -> KResult<()> {
    d.frames.writeback_locked().map_err(|_| VfsError::Eio)?;
    Ok(())
}
