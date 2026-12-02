// Per-inode size admission for extent versus legacy bitmap mappings.

use core::sync::atomic::Ordering;
use vfs::{Inode, KResult, VfsError};

use crate::inode::EXT4_EXTENTS_FL;
use crate::rootfs::inode::data::Ext4FileData;

/// Format-specific maximum for this inode. # C: O(1)
pub(crate) fn maxbytes(data: &Ext4FileData) -> u64 {
    maxbytes_for_flags(data.raw_flags.load(Ordering::Acquire),
        data.st.mount.sb.max_file_size(), data.st.bitmap_maxbytes)
}

fn maxbytes_for_flags(flags: u32, extent_max: u64, bitmap_max: u64) -> u64 {
    if flags & EXT4_EXTENTS_FL != 0 { extent_max } else { bitmap_max }
}

/// Clamp one write to the inode format's remaining addressable bytes. # C: O(1)
pub(crate) fn write_limit(data: &Ext4FileData, off: u64, len: usize) -> KResult<usize> {
    write_limit_at(off, len, maxbytes(data))
}

fn write_limit_at(off: u64, len: usize, max: u64) -> KResult<usize> {
    if off >= max { return Err(VfsError::Efbig); }
    Ok(core::cmp::min(len as u64, max - off) as usize)
}

/// Generic growth policy followed by ext4's smaller bitmap-inode ceiling. # C: O(1)
pub(crate) fn newsize_ok(inode: &Inode, data: &Ext4FileData, size: u64) -> KResult<()> {
    vfs::inode_newsize_ok(inode, size)?;
    if size > maxbytes(data) { return Err(VfsError::Efbig); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_boundary_clamps_then_rejects() {
        assert_eq!(write_limit_at(4090, 16, 4096), Ok(6));
        assert_eq!(write_limit_at(4096, 1, 4096), Err(VfsError::Efbig));
    }

    #[test]
    fn inode_format_selects_its_own_ceiling() {
        assert_eq!(maxbytes_for_flags(EXT4_EXTENTS_FL, 8192, 4096), 8192);
        assert_eq!(maxbytes_for_flags(0, 8192, 4096), 4096);
    }
}
