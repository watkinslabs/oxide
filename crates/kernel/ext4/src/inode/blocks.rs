//! Canonical inode allocation-count decoding and encoding.
use super::{InodeError, Superblock, EXT4_HUGE_FILE_FL};

const MAX48: u64 = (1 << 48) - 1;

/// Decode the allocation count into 512-byte sectors. # C: O(1)
pub(crate) fn i_blocks(raw: &[u8], sb: &Superblock) -> Result<u64, InodeError> {
    if raw.len() < 0x24 { return Err(InodeError::BadLen); }
    let low = u64::from(u32::from_le_bytes(raw[0x1c..0x20].try_into().unwrap()));
    if !sb.has_huge_file() { return Ok(low); }
    if raw.len() < 0x76 { return Err(InodeError::BadLen); }
    let encoded = low | u64::from(u16::from_le_bytes(raw[0x74..0x76].try_into().unwrap())) << 32;
    let flags = u32::from_le_bytes(raw[0x20..0x24].try_into().unwrap());
    if flags & EXT4_HUGE_FILE_FL == 0 { return Ok(encoded); }
    let sectors = u64::from(sb.block_size / 512);
    if sectors == 0 { return Err(InodeError::BadLen); }
    encoded.checked_mul(sectors).ok_or(InodeError::BadLen)
}

/// Encode sectors, choosing 32-bit, 48-bit or huge-file block units. Validate
/// before mutation so a rejected count leaves the caller's image untouched.
/// The inode publication owner stamps its checksum afterward. # C: O(1)
pub(crate) fn set_i_blocks(raw: &mut [u8], sb: &Superblock, sectors: u64) -> Result<(), InodeError> {
    if raw.len() < 0x76 { return Err(InodeError::BadLen); }
    let mut flags = u32::from_le_bytes(raw[0x20..0x24].try_into().unwrap()) & !EXT4_HUGE_FILE_FL;
    let encoded = if sectors <= u64::from(u32::MAX) { sectors }
        else if !sb.has_huge_file() { return Err(InodeError::BadLen); }
        else if sectors <= MAX48 { sectors }
        else {
            let per_block = u64::from(sb.block_size / 512);
            if per_block == 0 || sectors % per_block != 0 || sectors / per_block > MAX48 {
                return Err(InodeError::BadLen);
            }
            flags |= EXT4_HUGE_FILE_FL;
            sectors / per_block
        };
    raw[0x1c..0x20].copy_from_slice(&(encoded as u32).to_le_bytes());
    raw[0x74..0x76].copy_from_slice(&((encoded >> 32) as u16).to_le_bytes());
    raw[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sb(huge: bool) -> Superblock {
        let mut sb = Superblock::parse(&include_bytes!("../../tests/mini.img")[1024..2048]).unwrap();
        if huge { sb.feature_ro_compat |= crate::superblock::RO_COMPAT_HUGE_FILE; }
        else { sb.feature_ro_compat &= !crate::superblock::RO_COMPAT_HUGE_FILE; }
        sb
    }
    #[test]
    fn small_count_clears_stale_high_and_huge_units() {
        let mut raw = [0u8; 256];
        raw[0x20..0x24].copy_from_slice(&(EXT4_HUGE_FILE_FL | 0x80000).to_le_bytes());
        raw[0x74..0x76].copy_from_slice(&0x4321u16.to_le_bytes());
        set_i_blocks(&mut raw, &sb(false), 24).unwrap();
        assert_eq!(i_blocks(&raw, &sb(false)), Ok(24));
        assert_eq!(&raw[0x74..0x76], &[0, 0]);
        assert_eq!(u32::from_le_bytes(raw[0x20..0x24].try_into().unwrap()), 0x80000);
    }
    #[test]
    fn wide_sector_and_huge_block_units_round_trip() {
        let sb = sb(true);
        for sectors in [u64::from(u32::MAX) + 1, MAX48, 1 << 48] {
            let mut raw = [0u8; 256];
            set_i_blocks(&mut raw, &sb, sectors).unwrap();
            assert_eq!(i_blocks(&raw, &sb), Ok(sectors));
            assert_eq!(u32::from_le_bytes(raw[0x20..0x24].try_into().unwrap()) & EXT4_HUGE_FILE_FL != 0, sectors > MAX48);
        }
    }
    #[test]
    fn unsupported_or_unrepresentable_count_preserves_original_image() {
        let mut raw = [0x35; 256];
        let original = raw;
        assert_eq!(set_i_blocks(&mut raw, &sb(false), 1 << 32), Err(InodeError::BadLen));
        assert_eq!(raw, original);
        assert_eq!(set_i_blocks(&mut raw, &sb(true), (1 << 48) + 1), Err(InodeError::BadLen));
        assert_eq!(raw, original);
        assert_eq!(set_i_blocks(&mut raw, &sb(true), 1 << 60), Err(InodeError::BadLen));
        assert_eq!(raw, original);
    }
    #[test]
    fn old_format_ignores_reserved_high_bytes() {
        let mut raw = [0u8; 256];
        raw[0x1c..0x20].copy_from_slice(&3u32.to_le_bytes());
        raw[0x74..0x76].copy_from_slice(&0xffffu16.to_le_bytes());
        assert_eq!(i_blocks(&raw, &sb(false)), Ok(3));
    }
}
