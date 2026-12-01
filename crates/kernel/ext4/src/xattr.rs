// Module manifest: xattr disk codec, placement, external blocks, EA inodes,
// and final-release lifecycle share the ext4 xattr ownership boundary.
extern crate alloc;
pub(crate) mod cache;
mod lifecycle;
mod ea_inode;
mod placement;
mod store;
mod credits;
mod provisional;
mod replacement;
pub(crate) use replacement::XattrUpdate;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::csum::EXT4_GOOD_OLD_INODE_SIZE;
use crate::mount::{Mount, MountError};

/// `EXT4_XATTR_MAGIC` (`ext4_xattr_{ibody_,}header.h_magic`), stored `__le32`.
pub const EXT4_XATTR_MAGIC: u32 = 0xEA02_0000;
/// `sizeof(struct ext4_xattr_entry)` — the fixed per-entry header.
const ENTRY_HDR_LEN: usize = 16;
/// `sizeof(struct ext4_xattr_header)` — the external-block header.
const BLOCK_HDR_LEN: usize = 32;
/// Default `i_extra_isize` (`mke2fs` writes 32 for 256-byte inodes).
const DEFAULT_EXTRA_ISIZE: usize = 32;
const XATTR_NS_USER: u8 = 1;
const XATTR_NS_POSIX_ACL_ACCESS: u8 = 2;
const XATTR_NS_POSIX_ACL_DEFAULT: u8 = 3;
const XATTR_NS_TRUSTED: u8 = 4;
const XATTR_NS_SECURITY: u8 = 6;
const XATTR_NS_SYSTEM: u8 = 7;
pub(crate) const XATTR_NS_ENCRYPTION: u8 = 9;
/// Private xattr names have no VFS namespace.  Keep them in the inode's one
/// canonical xattr store under an impossible userspace name so a public xattr
/// rewrite cannot discard metadata owned by fscrypt, verity, or a newer ext4.
const PRIVATE_XATTR_PREFIX: &str = "\0ext4:";
pub(crate) const ENCRYPTION_CONTEXT_KEY: &str = "\0ext4:09:c";

/// `EXT4_XATTR_LEN(name_len)` — on-disk entry record size, 4-byte aligned.
#[inline]
fn xattr_entry_len(name_len: usize) -> usize { (name_len + 3 + ENTRY_HDR_LEN) & !3 }

/// `EXT4_XATTR_SIZE(value_len)` — on-disk value slot size, 4-byte aligned.
#[inline]
fn xattr_value_size(value_len: usize) -> usize { (value_len + 3) & !3 }

/// Split a full xattr name into `(e_name_index, suffix)` per the ext4 prefix
/// table. `None` for a name in no known namespace (caller leaves it in-core
/// only). # C: O(1)
fn split_name(full: &str) -> Option<(u8, &str)> {
    if let Some(private) = full.strip_prefix(PRIVATE_XATTR_PREFIX) {
        let bytes = private.as_bytes();
        if bytes.len() < 3 || bytes[2] != b':' { return None; }
        let digit = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        };
        let index = digit(bytes[0])?.checked_mul(16)?.checked_add(digit(bytes[1])?)?;
        return Some((index, &private[3..]));
    }
    if let Some(rest) = full.strip_prefix("user.")     { return Some((XATTR_NS_USER, rest)); }
    if full == "system.posix_acl_access"               { return Some((XATTR_NS_POSIX_ACL_ACCESS, "")); }
    if full == "system.posix_acl_default"              { return Some((XATTR_NS_POSIX_ACL_DEFAULT, "")); }
    if let Some(rest) = full.strip_prefix("trusted.")  { return Some((XATTR_NS_TRUSTED, rest)); }
    if let Some(rest) = full.strip_prefix("security.") { return Some((XATTR_NS_SECURITY, rest)); }
    if let Some(rest) = full.strip_prefix("system.")   { return Some((XATTR_NS_SYSTEM, rest)); }
    None
}

/// Reconstruct the full xattr name from `(e_name_index, e_name)`. For the
/// POSIX-ACL indices (2/3) the name IS the prefix (`e_name` is empty). # C: O(1)
fn join_name(name_index: u8, name: &str) -> Option<String> {
    if name_index == XATTR_NS_ENCRYPTION && name == "c" {
        return Some(ENCRYPTION_CONTEXT_KEY.to_string());
    }
    let prefix = match name_index {
        XATTR_NS_USER => "user.",
        XATTR_NS_POSIX_ACL_ACCESS => return Some("system.posix_acl_access".to_string()),
        XATTR_NS_POSIX_ACL_DEFAULT => return Some("system.posix_acl_default".to_string()),
        XATTR_NS_TRUSTED => "trusted.",
        XATTR_NS_SECURITY => "security.",
        XATTR_NS_SYSTEM => "system.",
        _ => {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut s = String::with_capacity(PRIVATE_XATTR_PREFIX.len() + 3 + name.len());
            s.push_str(PRIVATE_XATTR_PREFIX);
            s.push(HEX[(name_index >> 4) as usize] as char);
            s.push(HEX[(name_index & 0x0f) as usize] as char);
            s.push(':');
            s.push_str(name);
            return Some(s);
        }
    };
    let mut s = String::with_capacity(prefix.len() + name.len());
    s.push_str(prefix);
    s.push_str(name);
    Some(s)
}

fn xattr_suffix_from_bytes(name: &[u8]) -> String {
    vfs::path_from_bytes(name)
}

pub(super) fn xattr_suffix_bytes(name: &str) -> Vec<u8> {
    vfs::path_into_bytes(name)
}

/// Decode an entry+value stream into `(full_name, value)` pairs. `first_off` is
/// the byte offset of the first `ext4_xattr_entry`; `base_off` is the offset
/// `e_value_offs` is relative to (= `first_off` for ibody, = block start for the
/// external block); `end_off` bounds the region. Inline values only (an entry
/// with `e_value_inum != 0` stores its value in a separate inode — skipped).
/// # C: O(N_entries)
fn decode_entries(buf: &[u8], first_off: usize, base_off: usize, end_off: usize,
                  ea_mount: Option<&Mount>, out: &mut Vec<(String, Vec<u8>)>) -> Result<(), MountError>
{
    if end_off > buf.len() { return Err(MountError::BadBlock); }
    let mut p = first_off;
    let mut values_start = end_off;
    loop {
        if p + 4 > end_off { return Err(MountError::BadBlock); }
        if buf[p..p + 4] == [0; 4] {
            return if p + 4 <= values_start { Ok(()) } else { Err(MountError::BadBlock) };
        }
        if p + ENTRY_HDR_LEN > end_off { return Err(MountError::BadBlock); }
        let name_len = buf[p] as usize;
        let name_index = buf[p + 1];
        let value_offs = u16::from_le_bytes(buf[p + 2..p + 4].try_into().unwrap()) as usize;
        let value_inum = u32::from_le_bytes(buf[p + 4..p + 8].try_into().unwrap());
        let value_size = u32::from_le_bytes(buf[p + 8..p + 12].try_into().unwrap()) as usize;
        let name_start = p + ENTRY_HDR_LEN;
        let name_end = name_start + name_len;
        let next = p.checked_add(xattr_entry_len(name_len)).ok_or(MountError::BadBlock)?;
        if name_end > end_off || next > end_off { return Err(MountError::BadBlock); }
        let value = if value_inum == 0 {
            let start = base_off.checked_add(value_offs).ok_or(MountError::BadBlock)?;
            let end = start.checked_add(value_size).ok_or(MountError::BadBlock)?;
            if end > end_off { return Err(MountError::BadBlock); }
            if value_size != 0 { values_start = values_start.min(start); }
            Some(buf[start..end].to_vec())
        } else if let Some(mount) = ea_mount {
            let value = mount.read_ea_inode_value(value_inum, value_size)?;
            let stored = u32::from_le_bytes(buf[p + 12..p + 16].try_into().unwrap());
            if external::entry_hash(&buf[name_start..name_end], &mount.ea_value_hash(&value).to_le_bytes()) != stored {
                return Err(MountError::BadChecksum);
            }
            Some(value)
        } else { None };
        if let Some(value) = value {
            let name = xattr_suffix_from_bytes(&buf[name_start..name_end]);
            if let Some(full) = join_name(name_index, &name) { out.push((full, value)); }
        }
        p = next;
    }
}

fn collect_ea_inode_refs(buf: &[u8], first_off: usize, end_off: usize, out: &mut Vec<u32>) {
    let mut p = first_off;
    while p + 4 <= end_off {
        if buf[p] == 0 && buf[p + 1] == 0 && buf[p + 2] == 0 && buf[p + 3] == 0 { break; }
        if p + ENTRY_HDR_LEN > end_off { break; }
        let name_len = buf[p] as usize;
        let next = p.checked_add(xattr_entry_len(name_len)).unwrap_or(end_off + 1);
        if next > end_off { break; }
        let ino = u32::from_le_bytes([buf[p + 4], buf[p + 5], buf[p + 6], buf[p + 7]]);
        if ino != 0 { out.push(ino); }
        if next <= p { break; }
        p = next;
    }
}

/// Decode the IBODY xattr area of a raw inode (`hdr_off` = `128 + i_extra_isize`).
/// Empty when the magic is absent. # C: O(N_entries)
pub fn decode_ibody(ino_bytes: &[u8], hdr_off: usize, isize: usize) -> Result<Vec<(String, Vec<u8>)>, MountError> {
    decode_ibody_with_mount(ino_bytes, hdr_off, isize, None)
}

fn decode_ibody_with_mount(ino_bytes: &[u8], hdr_off: usize, isize: usize,
                           ea_mount: Option<&Mount>) -> Result<Vec<(String, Vec<u8>)>, MountError> {
    let mut out = Vec::new();
    if isize > ino_bytes.len() { return Err(MountError::BadBlock); }
    if hdr_off + 4 > isize { return Ok(out); }
    let magic = u32::from_le_bytes([ino_bytes[hdr_off], ino_bytes[hdr_off + 1],
                                    ino_bytes[hdr_off + 2], ino_bytes[hdr_off + 3]]);
    if magic != EXT4_XATTR_MAGIC { return Ok(out); }
    let base = hdr_off + 4; // IFIRST — value offsets are relative to this
    decode_entries(ino_bytes, base, base, isize, ea_mount, &mut out)?;
    Ok(out)
}

/// Decode an EXTERNAL xattr block (`i_file_acl` target). Entries begin after the
/// 32-byte header; value offsets are relative to the block start. # C: O(N)
pub fn decode_block(blk: &[u8]) -> Result<Vec<(String, Vec<u8>)>, MountError> {
    let mut out = Vec::new();
    if blk.len() < BLOCK_HDR_LEN + 4 { return Err(MountError::BadBlock); }
    let magic = u32::from_le_bytes([blk[0], blk[1], blk[2], blk[3]]);
    if magic != EXT4_XATTR_MAGIC { return Err(MountError::BadBlock); }
    decode_entries(blk, BLOCK_HDR_LEN, 0, blk.len(), None, &mut out)?;
    Ok(out)
}

/// Encode `entries` into the IBODY region `[hdr_off..isize]` of a raw inode
/// buffer. The region is zeroed first; an empty `entries` leaves it all-zero
/// (no magic — matching Linux clearing the last ibody xattr). Entries are
/// sorted (`e_name_index`, name_len, name) as Linux maintains them. Returns
/// `Err(())` if the entries + values do not fit. # C: O(N log N)
pub fn encode_ibody(ino_bytes: &mut [u8], hdr_off: usize, isize: usize,
                    entries: &[(String, Vec<u8>)]) -> Result<(), ()>
{
    if hdr_off > isize { return Err(()); }
    for b in ino_bytes[hdr_off..isize].iter_mut() { *b = 0; }
    if entries.is_empty() { return Ok(()); }
    if hdr_off + 4 > isize { return Err(()); }

    // Split + sort. Public names use Linux's prefix table; private indexed
    // names use the internal representation produced by `join_name`.
    let mut sorted: Vec<(u8, Vec<u8>, &[u8])> = Vec::with_capacity(entries.len());
    for (full, val) in entries {
        if let Some((idx, suffix)) = split_name(full) {
            let name = xattr_suffix_bytes(suffix);
            if name.len() > u8::MAX as usize { return Err(()); }
            sorted.push((idx, name, val.as_slice()));
        }
    }
    if sorted.is_empty() {
        // Nothing on-disk-expressible; leave the (already zeroed) no-magic region.
        return Ok(());
    }
    sorted.sort_unstable_by(|a, b| a.0.cmp(&b.0)
        .then(a.1.len().cmp(&b.1.len()))
        .then(a.1.cmp(&b.1)));

    ino_bytes[hdr_off..hdr_off + 4].copy_from_slice(&EXT4_XATTR_MAGIC.to_le_bytes());
    let base = hdr_off + 4;
    let mut entry_ptr = base;
    let mut value_end = isize;

    for (idx, suffix, val) in &sorted {
        let name_bytes = suffix.as_slice();
        let name_len = name_bytes.len();
        let elen = xattr_entry_len(name_len);
        let vsize = xattr_value_size(val.len());
        if value_end < base + vsize { return Err(()); }
        let value_pos = value_end - vsize;
        // Entry headers (growing up) + the 4-byte terminator must not collide
        // with the values (growing down).
        if entry_ptr + elen + 4 > value_pos { return Err(()); }
        let value_offs = value_pos - base;
        ino_bytes[value_pos..value_pos + val.len()].copy_from_slice(val);
        ino_bytes[entry_ptr] = name_len as u8;
        ino_bytes[entry_ptr + 1] = *idx;
        ino_bytes[entry_ptr + 2..entry_ptr + 4].copy_from_slice(&(value_offs as u16).to_le_bytes());
        // e_value_inum = 0 (inline) — region already zeroed.
        ino_bytes[entry_ptr + 8..entry_ptr + 12].copy_from_slice(&(val.len() as u32).to_le_bytes());
        // e_hash = 0 (ibody entries carry no hash) — region already zeroed.
        ino_bytes[entry_ptr + ENTRY_HDR_LEN..entry_ptr + ENTRY_HDR_LEN + name_len]
            .copy_from_slice(name_bytes);
        entry_ptr += elen;
        value_end = value_pos;
    }
    // 4-byte terminator already present (zeroed region).
    Ok(())
}

#[path = "xattr/external.rs"]
mod external;
pub use external::encode_block;

impl Mount {
    /// Return the Linux `h_hash` key of an external xattr block. # C: O(1)
    fn xattr_block_hash(block: &[u8]) -> u32 {
        if block.len() < BLOCK_HDR_LEN { return 0; }
        u32::from_le_bytes([block[12], block[13], block[14], block[15]])
    }

    /// `i_extra_isize` from a raw inode buffer, sanity-bounded so the ibody
    /// header lands inside the inode record. 0 = no ibody xattr area. # C: O(1)
    fn extra_isize_of(ino_bytes: &[u8], isize: usize) -> usize {
        if isize <= EXT4_GOOD_OLD_INODE_SIZE { return 0; }
        let v = u16::from_le_bytes([ino_bytes[0x80], ino_bytes[0x81]]) as usize;
        if EXT4_GOOD_OLD_INODE_SIZE + v + 4 > isize { 0 } else { v }
    }

    /// Read `i_file_acl` (external xattr block LBA) from a raw inode buffer:
    /// `i_file_acl_lo` @0x68 merged with `l_i_file_acl_high` @0x76. # C: O(1)
    pub(crate) fn file_acl_of(ino_bytes: &[u8]) -> u64 {
        let lo = u32::from_le_bytes([ino_bytes[0x68], ino_bytes[0x69], ino_bytes[0x6A], ino_bytes[0x6B]]) as u64;
        let hi = u16::from_le_bytes([ino_bytes[0x76], ino_bytes[0x77]]) as u64;
        lo | (hi << 32)
    }

    /// Attach external storage with its normalized allocation charge. # C: O(1)
    fn attach_external_block(&self, bytes: &mut [u8], block_nr: u64) -> Result<(), MountError> {
        if block_nr >= 1 << 48 { return Err(MountError::BadBlock); }
        let sectors = crate::inode::i_blocks(bytes, &self.sb)?.checked_add(self.sb.sectors_per_cluster())
            .ok_or(MountError::BadBlock)?;
        crate::inode::set_i_blocks(bytes, &self.sb, sectors)?;
        bytes[0x68..0x6c].copy_from_slice(&(block_nr as u32).to_le_bytes());
        bytes[0x76..0x78].copy_from_slice(&((block_nr >> 32) as u16).to_le_bytes());
        Ok(())
    }

    /// Detach external storage without truncating existing sector high bits.
    /// The publication owner retires the physical reference. # C: O(1)
    fn detach_external_block(&self, bytes: &mut [u8]) -> Result<(), MountError> {
        let sectors = crate::inode::i_blocks(bytes, &self.sb)?.checked_sub(self.sb.sectors_per_cluster())
            .ok_or(MountError::BadBlock)?;
        crate::inode::set_i_blocks(bytes, &self.sb, sectors)?;
        bytes[0x68..0x6c].fill(0);
        bytes[0x76..0x78].fill(0);
        Ok(())
    }

}

#[cfg(test)]
#[path = "xattr/tests/mod.rs"]
mod tests;
