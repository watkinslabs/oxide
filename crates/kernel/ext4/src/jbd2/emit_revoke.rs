extern crate alloc;

use alloc::vec::Vec;
use super::super::block_header::{BlockHeader, BlockType};
use super::super::checksum::{self, ChecksumMode};
use super::EmitError;

/// Maximum revoke entries in one feature-selected record.
/// # C: O(1)
pub fn revoke_capacity_for(block_size: usize, bit64: bool, mode: ChecksumMode) -> usize {
    let tail = if mode.has_block_checksums() { checksum::BLOCK_TAIL_BYTES } else { 0 };
    block_size.saturating_sub(16 + tail) / if bit64 { 8 } else { 4 }
}

/// Encode a revoke record; count excludes padding and the optional checksum tail.
/// # C: O(block_size + entries)
pub fn build_revoke_block_for(
    seq: u32, blocks: &[u64], block_size: usize, bit64: bool,
    mode: ChecksumMode, seed: u32,
) -> Result<Vec<u8>, EmitError> {
    if blocks.is_empty() { return Err(EmitError::Empty); }
    if blocks.len() > revoke_capacity_for(block_size, bit64, mode) {
        return Err(EmitError::BlockSize);
    }
    if !bit64 && blocks.iter().any(|&n| n > u64::from(u32::MAX)) {
        return Err(EmitError::BlockNumber);
    }
    let stride = if bit64 { 8 } else { 4 };
    let count = 16usize.checked_add(blocks.len().checked_mul(stride)
        .ok_or(EmitError::BlockSize)?).ok_or(EmitError::BlockSize)?;
    let count32 = u32::try_from(count).map_err(|_| EmitError::BlockSize)?;
    let mut bytes = alloc::vec![0; block_size];
    BlockHeader { block_type: BlockType::Revoke, sequence: seq }.write_to(&mut bytes);
    bytes[12..16].copy_from_slice(&count32.to_be_bytes());
    for (entry, &block) in bytes[16..count].chunks_exact_mut(stride).zip(blocks) {
        if bit64 { entry.copy_from_slice(&block.to_be_bytes()); }
        else { entry.copy_from_slice(&(block as u32).to_be_bytes()); }
    }
    if mode.has_block_checksums() {
        checksum::stamp_zeroed_word(seed, &mut bytes, block_size - checksum::BLOCK_TAIL_BYTES);
    }
    Ok(bytes)
}
