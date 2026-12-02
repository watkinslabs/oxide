//! Orphan-file scan geometry and corruption bounds.

use crate::mount::MountError;

const MAX_BLOCKS: u64 = 512;
const MIN_MAX_BYTES: u64 = 2 * 1024 * 1024;
const TAIL_BYTES: u32 = 8;
const INODE_BYTES: u32 = 4;

/// Number of inode-number slots preceding one orphan-block tail. # C: O(1)
pub(super) fn orphan_file_slots(block_size: u32) -> Result<usize, MountError> {
    let bytes = block_size.checked_sub(TAIL_BYTES).ok_or(MountError::BadBlock)?;
    usize::try_from(bytes / INODE_BYTES).map_err(|_| MountError::BadBlock)
}

/// Validate the orphan-file size and return complete filesystem blocks. # C: O(1)
pub(super) fn orphan_file_blocks(size: u64, block_size: u32) -> Result<u32, MountError> {
    let block_size = u64::from(block_size);
    if block_size == 0 { return Err(MountError::BadBlock); }
    let max = MAX_BLOCKS.checked_mul(block_size).ok_or(MountError::BadBlock)?.max(MIN_MAX_BYTES);
    if size > max { return Err(MountError::BadBlock); }
    u32::try_from(size / block_size).map_err(|_| MountError::BadBlock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_scan_geometry_matches_every_supported_block_size() {
        for (block_size, max_bytes, blocks, slots) in [
            (1024, 2 * 1024 * 1024, 2048, 254),
            (2048, 2 * 1024 * 1024, 1024, 510),
            (4096, MAX_BLOCKS * 4096, 512, 1022),
            (65536, MAX_BLOCKS * 65536, 512, 16382),
        ] {
            assert_eq!(orphan_file_slots(block_size), Ok(slots));
            assert_eq!(orphan_file_blocks(max_bytes, block_size), Ok(blocks));
            assert_eq!(orphan_file_blocks(max_bytes + 1, block_size), Err(MountError::BadBlock));
        }
        assert_eq!(orphan_file_slots(4), Err(MountError::BadBlock));
    }

    #[test]
    fn partial_tail_is_not_scanned_as_an_allocated_block() {
        assert_eq!(orphan_file_blocks(2049, 1024), Ok(2));
        assert_eq!(orphan_file_blocks(0, 1024), Ok(0));
        assert_eq!(orphan_file_blocks(0, 0), Err(MountError::BadBlock));
    }
}
