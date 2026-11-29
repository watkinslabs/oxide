// External xattr block (`i_file_acl` target) encoder + hashes. The decoder
// (`decode_block`) and the placement orchestration (`Mount::store_xattrs`) live
// in the parent `xattr` module; this owns building a Linux-valid block buffer
// (header + sorted entries + per-entry `e_hash` + block `h_hash`). The
// `h_checksum` is stamped by the caller (needs the block address).

use alloc::string::String;
use alloc::vec::Vec;

use super::{BLOCK_HDR_LEN, ENTRY_HDR_LEN, EXT4_XATTR_MAGIC, split_name, xattr_suffix_bytes,
            xattr_entry_len, xattr_value_size};

/// `ext4_xattr_hash_entry`: name-then-value rolling hash for `e_hash`. Value is
/// hashed as 4-byte little-endian words over the padded (`EXT4_XATTR_SIZE`)
/// value length — the trailing pad bytes are zero. # C: O(name + value)
pub(super) fn entry_hash(name: &[u8], value: &[u8]) -> u32 {
    const NAME_SHIFT: u32 = 5;
    const VALUE_SHIFT: u32 = 16;
    let mut hash: u32 = 0;
    for &c in name {
        hash = (hash << NAME_SHIFT) ^ (hash >> (32 - NAME_SHIFT)) ^ (c as u32);
    }
    if !value.is_empty() {
        let nwords = xattr_value_size(value.len()) / 4;
        for w in 0..nwords {
            let mut word = [0u8; 4];
            for (b, slot) in word.iter_mut().enumerate() {
                let idx = w * 4 + b;
                if idx < value.len() { *slot = value[idx]; }
            }
            let v = u32::from_le_bytes(word);
            hash = (hash << VALUE_SHIFT) ^ (hash >> (32 - VALUE_SHIFT)) ^ v;
        }
    }
    hash
}

/// `ext4_xattr_rehash`: fold the per-entry `e_hash`es into the block `h_hash`.
/// A zero `e_hash` forces `h_hash = 0` (Linux marks the block non-shareable),
/// so this must run over entries in on-disk order. # C: O(N)
fn block_hash(entry_hashes: &[u32]) -> u32 {
    const BLOCK_SHIFT: u32 = 16;
    let mut hash: u32 = 0;
    for &eh in entry_hashes {
        if eh == 0 { return 0; }
        hash = (hash << BLOCK_SHIFT) ^ (hash >> (32 - BLOCK_SHIFT)) ^ eh;
    }
    hash
}

/// Encode `entries` into a fresh EXTERNAL xattr block of `bs` bytes:
/// `ext4_xattr_header` (magic, refcount=1, blocks=1, h_hash) + sorted entries
/// (each carrying its `e_hash`) growing up from offset 32, values growing down
/// from the block end (offsets relative to block start, per `decode_block`).
/// `Err(())` if the on-disk-expressible entries do not fit one block, or there
/// are none (caller frees the block instead). The `h_checksum` is stamped
/// separately (needs the block address). # C: O(N log N)
pub fn encode_block(entries: &[(String, Vec<u8>)], bs: usize) -> Result<Vec<u8>, ()> {
    encode_block_with_ea(entries, &[], bs)
}

/// Linux first externalizes values above EXT4_XATTR_MIN_LARGE_EA_SIZE.
/// When the names and remaining inline values do not fit together, move
/// the largest remaining values until a single external block fits.
/// # C: O(N log N)
pub(super) fn external_value_indices(entries: &[(String, Vec<u8>)], bs: usize)
    -> Result<Vec<usize>, crate::mount::MountError>
{
    let threshold = bs - BLOCK_HDR_LEN - xattr_entry_len(3) - 4;
    let mut used = BLOCK_HDR_LEN + 4;
    let mut inline = Vec::new();
    let mut external = Vec::new();
    for (index, (full, value)) in entries.iter().enumerate() {
        let Some((_, suffix)) = split_name(full) else { continue };
        used += xattr_entry_len(xattr_suffix_bytes(suffix).len());
        let size = xattr_value_size(value.len());
        if size > threshold {
            external.push(index);
        } else if size != 0 {
            used += size;
            inline.push((size, index));
        }
    }
    if used > bs {
        inline.sort_unstable();
        for (size, index) in inline.into_iter().rev() {
            external.push(index);
            used -= size;
            if used <= bs { break; }
        }
    }
    if used > bs { return Err(crate::mount::MountError::NoSpace); }
    Ok(external)
}

/// Encode an external xattr block with selected values stored in EA inodes.
/// Each tuple maps the full xattr name to its hidden inode and content hash.
/// # C: O(N² + N log N)
pub fn encode_block_with_ea(entries: &[(String, Vec<u8>)], ea: &[(String, u32, u32)], bs: usize)
    -> Result<Vec<u8>, ()>
{
    if bs < BLOCK_HDR_LEN + 4 { return Err(()); }
    let mut sorted: Vec<(u8, Vec<u8>, &[u8], Option<(u32, u32)>)> = Vec::with_capacity(entries.len());
    for (full, val) in entries {
        if let Some((idx, suffix)) = split_name(full) {
            let name = xattr_suffix_bytes(suffix);
            if name.len() > u8::MAX as usize { return Err(()); }
            let inode = ea.iter().find(|(name, _, _)| name == full)
                .map(|(_, ino, hash)| (*ino, *hash));
            sorted.push((idx, name, val.as_slice(), inode));
        }
    }
    if sorted.is_empty() { return Err(()); }
    sorted.sort_unstable_by(|a, b| a.0.cmp(&b.0)
        .then(a.1.len().cmp(&b.1.len()))
        .then(a.1.cmp(&b.1)));

    let mut blk = alloc::vec![0u8; bs];
    blk[0..4].copy_from_slice(&EXT4_XATTR_MAGIC.to_le_bytes());
    blk[4..8].copy_from_slice(&1u32.to_le_bytes());   // h_refcount = 1 (not shared)
    blk[8..12].copy_from_slice(&1u32.to_le_bytes());  // h_blocks = 1
    let mut entry_ptr = BLOCK_HDR_LEN;
    let mut value_end = bs;
    let mut e_hashes: Vec<u32> = Vec::with_capacity(sorted.len());
    for (idx, suffix, val, ea_inode) in &sorted {
        let name_bytes = suffix.as_slice();
        let name_len = name_bytes.len();
        let elen = xattr_entry_len(name_len);
        let vsize = if ea_inode.is_some() { 0 } else { xattr_value_size(val.len()) };
        if value_end < BLOCK_HDR_LEN + vsize { return Err(()); }
        // Linux does not use e_value_offs when e_value_inum is set. Keep the
        // unused field zero; an offset at the block end makes fsck treat the
        // EA inode's data blocks as if they belonged to the parent inode.
        let value_pos = if ea_inode.is_some() { 0 } else { value_end - vsize };
        // Entry headers (up) + the 4-byte terminator must not overrun the
        // values (down).
        if entry_ptr + elen + 4 > value_end - vsize { return Err(()); }
        // e_value_offs is relative to the block start (base_off = 0).
        if ea_inode.is_none() { blk[value_pos..value_pos + val.len()].copy_from_slice(val); }
        blk[entry_ptr] = name_len as u8;
        blk[entry_ptr + 1] = *idx;
        blk[entry_ptr + 2..entry_ptr + 4].copy_from_slice(&(value_pos as u16).to_le_bytes());
        if let Some((ea_ino, _)) = ea_inode {
            blk[entry_ptr + 4..entry_ptr + 8].copy_from_slice(&ea_ino.to_le_bytes());
        }
        blk[entry_ptr + 8..entry_ptr + 12].copy_from_slice(&(val.len() as u32).to_le_bytes());
        let eh = if let Some((_, hash)) = ea_inode {
            entry_hash(name_bytes, &hash.to_le_bytes())
        } else { entry_hash(name_bytes, val) };
        blk[entry_ptr + 12..entry_ptr + 16].copy_from_slice(&eh.to_le_bytes());
        e_hashes.push(eh);
        blk[entry_ptr + ENTRY_HDR_LEN..entry_ptr + ENTRY_HDR_LEN + name_len]
            .copy_from_slice(name_bytes);
        entry_ptr += elen;
        if ea_inode.is_none() { value_end = value_pos; }
    }
    let hh = block_hash(&e_hashes);
    blk[12..16].copy_from_slice(&hh.to_le_bytes());
    Ok(blk)
}
