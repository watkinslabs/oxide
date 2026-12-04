//! Ext4 direct atomic-write capability, admission, and device publication.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use block::{BlockOp, BlockRequest};
use vfs::{File, Inode, KResult, OpenFlags, VfsError};

use super::data::Ext4FileData;

/// Filesystem-visible atomic units derived from one queue and superblock.
/// # C: O(1)
pub(crate) fn units(data: &Ext4FileData) -> Option<(u32, u32)> {
    let q = data.st.mount.dev.queue_limits().ok()?;
    let min = data.st.mount.sb.block_size.max(q.atomic_write_unit_min());
    let max = data.st.mount.sb.cluster_size.min(q.atomic_write_unit_max());
    (min != 0 && min <= max).then_some((min, max))
}

/// Open-time `FMODE_CAN_ATOMIC_WRITE` predicate. # C: O(1)
pub(crate) fn can_write(inode: &Inode) -> bool {
    inode.file_type() == vfs::FileType::Regular
        && inode.private::<Ext4FileData>().is_some_and(|data| {
            data.raw_flags.load(Ordering::Acquire) & crate::inode::EXT4_EXTENTS_FL != 0
                && units(data).is_some()
        })
}

/// Validate the ext4 and generic direct-atomic contract in observable order.
/// # C: O(1)
fn validate(file: &File, data: &Ext4FileData, off: u64, len: usize) -> KResult<()> {
    let (min, max) = units(data).ok_or(VfsError::Eopnotsupp)?;
    if len < min as usize || len > max as usize { return Err(VfsError::Einval); }
    if !len.is_power_of_two() || off % len as u64 != 0 { return Err(VfsError::Einval); }
    if !file.flags().contains(OpenFlags::O_DIRECT) { return Err(VfsError::Eopnotsupp); }
    Ok(())
}

/// Atomic I/O may not fall back to a path that transforms or journals the
/// payload, because that would turn one device request into several writes.
/// Capability reporting remains the Linux ext4 predicate; this is the
/// per-operation exclusion used by the actual I/O owner. # C: O(1)
fn io_supported(file: &File, data: &Ext4FileData) -> bool {
    let inode = file.inode();
    let flags = data.raw_flags.load(Ordering::Acquire);
    inode.i_flags() & (vfs::inode::S_DAX | vfs::inode::S_ENCRYPTED) == 0
        && flags & crate::inode::flags::EXT4_VERITY_FL == 0
        && !data.st.mount.inode_data_mode(inode.i_mode(), flags).journals_data()
}

/// Resolve one initialized, physically contiguous mapping for the complete
/// request. The device must receive exactly one request. # C: O(extents)
struct Mapping { physical: u64, unwritten: Vec<(u32, u32)> }

fn mapping(data: &Ext4FileData, off: u64, len: usize) -> KResult<Mapping> {
    let m = &data.st.mount;
    let bs = u64::from(m.sb.block_size);
    let end = off.checked_add(len as u64).ok_or(VfsError::Einval)?;
    let raw = m.read_inode(data.ino).map_err(|_| VfsError::Eio)?;
    if off % bs != 0 || end % bs != 0 { return Err(VfsError::Eopnotsupp); }
    let runs = m.collect_inode_phys_extents(&raw).map_err(|_| VfsError::Eio)?;
    let first = off / bs;
    let last = end / bs;
    let mut logical = first;
    let mut physical = None;
    let mut unwritten = Vec::new();
    for run in runs {
        let lo = u64::from(run.logical);
        let hi = lo + u64::from(run.len);
        let start = logical.max(lo);
        let finish = last.min(hi);
        if start >= finish { continue; }
        if start != logical { return Err(VfsError::Eopnotsupp); }
        let at = run.phys + start - lo;
        match physical {
            None => physical = Some(at),
            Some(base) if base + (logical - first) == at => {},
            Some(_) => return Err(VfsError::Eopnotsupp),
        }
        if run.unwritten {
            unwritten.push((u32::try_from(start).map_err(|_| VfsError::Einval)?,
                u32::try_from(finish - start).map_err(|_| VfsError::Einval)?));
        }
        logical = finish;
        if logical == last { break; }
    }
    if logical != last { return Err(VfsError::Eopnotsupp); }
    Ok(Mapping { physical: physical.ok_or(VfsError::Eopnotsupp)?, unwritten })
}

/// Publish one complete initialized-extent atomic write. Allocation and
/// unwritten conversion are added by the same owner; no buffered fallback is
/// permitted. # C: O(extents) + one device request
pub(crate) fn write(file: &File, off: u64, src: &[u8]) -> KResult<usize> {
    let data = file.inode().private_arc::<Ext4FileData>().ok_or(VfsError::Eio)?;
    validate(file, &data, off, src.len())?;
    if !io_supported(file, &data) { return Err(VfsError::Eopnotsupp); }
    let _mutation = data.begin_swap_mutation(file.inode())?;
    // SAFETY: direct admission runs in process context without a spinlock.
    let _admit = unsafe { data.dio_admission.read() };
    data.wait_dio();
    let _dio = data.begin_dio();
    let _inode = file.inode().inode_lock();
    let end = off.checked_add(src.len() as u64).ok_or(VfsError::Einval)?;
    // SAFETY: mapping invalidation may sleep and no lower-ranked lock is held.
    let mapping_guard = unsafe { data.frames.invalidate_lock.write() };
    if !data.frames.invalidate_clean_pages(off, end) { return Err(VfsError::Eagain); }
    let m = &data.st.mount;
    let old_size = m.read_inode(data.ino).map_err(|e|
        crate::rootfs::fserror::report(&data.st, e))?.size;
    let mapped = match mapping(&data, off, src.len()) {
        Ok(mapped) => mapped,
        Err(VfsError::Eopnotsupp) => {
            m.fallocate_inode(data.ino, off, src.len() as u64, true)
                .map_err(|e| crate::rootfs::fserror::report(&data.st, e))?;
            mapping(&data, off, src.len())?
        }
        Err(error) => return Err(error),
    };
    let dev_bs = u64::from(m.dev.block_size());
    let fs_bs = u64::from(m.sb.block_size);
    let byte_off = mapped.physical.checked_mul(fs_bs).ok_or(VfsError::Einval)?;
    let blocks = u32::try_from(src.len() as u64 / dev_bs).map_err(|_| VfsError::Einval)?;
    if !m.dev.queue_limits().map_err(|_| VfsError::Eio)?
        .admits_atomic_write(byte_off / dev_bs, blocks) {
        return Err(VfsError::Eopnotsupp);
    }
    let mut request = BlockRequest {
        op: BlockOp::Write, start_block: byte_off / dev_bs, len_blocks: blocks,
        buffer: Vec::from(src), atomic: true, ..BlockRequest::default()
    };
    block::crypto::submit_sync(&*m.dev, &mut request).map_err(|_| VfsError::Eio)?;
    if !mapped.unwritten.is_empty() || end > old_size {
        m.complete_atomic_write(data.ino, &mapped.unwritten, old_size.max(end))
            .map_err(|e| crate::rootfs::fserror::report(&data.st, e))?;
        data.refresh_inode_usage(file.inode());
    }
    data.frames.try_invalidate_pages(off / hal::PAGE_SIZE_BYTES,
        end.saturating_add(hal::PAGE_SIZE_BYTES - 1) / hal::PAGE_SIZE_BYTES);
    drop(mapping_guard);
    file.file_update_time();
    Ok(src.len())
}
