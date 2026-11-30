//! Established quota record encoding and canonical metadata submission.
use crate::{Inode, Mount};
use super::super::blocks::write_file_bytes;
use super::super::format::{entry_size, mem_to_disk};

/// Overwrite one id's record in place. The record is quota-file metadata, so it
/// is staged through the enclosing transaction rather than written straight to
/// its target: a crash after the transaction is published replays the record,
/// and a crash before it leaves the previous record whole.
/// # C: O(record filesystem-block ranges)
pub(in crate::quota) fn write_existing_dquot(m: &Mount, ino: u32, inode: &Inode, off: u64, id: u32, dq: vfs::MemDqblk, fmt: u32) -> vfs::KResult<()> {
    #[cfg(not(target_os = "oxide-kernel"))]
    if m.faults.next_quota_record_write.swap(false, core::sync::atomic::Ordering::AcqRel) { return Err(vfs::VfsError::Eio); }
    let size = entry_size(fmt)?;
    let mut rec = alloc::vec![0u8; size];
    mem_to_disk(id, dq, &mut rec);
    write_file_bytes(m, ino, inode, off, &rec)
}
