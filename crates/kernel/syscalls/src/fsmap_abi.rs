//! Hosted-testable `FS_IOC_GETFSMAP` native ABI codec.

use vfs::file_ops::{FsmapKey, FsmapRecord, FsmapRequest};

pub(crate) const HEAD_BYTES: usize = 192;
pub(crate) const RECORD_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DecodeError { Reserved, Offset }

fn u32_at(bytes: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes(bytes[off..off + 4].try_into().unwrap())
}
fn u64_at(bytes: &[u8], off: usize) -> u64 {
    u64::from_ne_bytes(bytes[off..off + 8].try_into().unwrap())
}
fn key(bytes: &[u8], off: usize) -> Result<FsmapKey, DecodeError> {
    if bytes[off + 40..off + RECORD_BYTES].iter().any(|byte| *byte != 0) {
        return Err(DecodeError::Reserved);
    }
    Ok(FsmapKey { device: u32_at(bytes, off), flags: u32_at(bytes, off + 4),
        physical: u64_at(bytes, off + 8), owner: u64_at(bytes, off + 16),
        offset: u64_at(bytes, off + 24), length: u64_at(bytes, off + 32) })
}

/// Decode structural fields before the filesystem sees the request. # C: O(1)
pub(crate) fn decode(bytes: &[u8; HEAD_BYTES]) -> Result<FsmapRequest, DecodeError> {
    if bytes[16..64].iter().any(|byte| *byte != 0) { return Err(DecodeError::Reserved); }
    let low = key(bytes, 64)?;
    let high = key(bytes, 128)?;
    if low.offset != 0 || !matches!(high.offset, 0 | u64::MAX) {
        return Err(DecodeError::Offset);
    }
    Ok(FsmapRequest { iflags: u32_at(bytes, 0), count: u32_at(bytes, 8), low, high })
}

/// Encode one fixed-size userspace record. # C: O(1)
pub(crate) fn encode_record(record: FsmapRecord) -> [u8; RECORD_BYTES] {
    let mut bytes = [0u8; RECORD_BYTES];
    bytes[0..4].copy_from_slice(&record.device.to_ne_bytes());
    bytes[4..8].copy_from_slice(&record.flags.to_ne_bytes());
    bytes[8..16].copy_from_slice(&record.physical.to_ne_bytes());
    bytes[16..24].copy_from_slice(&record.owner.to_ne_bytes());
    bytes[24..32].copy_from_slice(&record.offset.to_ne_bytes());
    bytes[32..40].copy_from_slice(&record.length.to_ne_bytes());
    bytes
}

/// Byte address of output record `index`. # C: O(1)
pub(crate) fn record_address(base: u64, index: u32) -> Option<u64> {
    base.checked_add(HEAD_BYTES as u64)?
        .checked_add(u64::from(index).checked_mul(RECORD_BYTES as u64)?)
}

/// Update only the two output scalars while preserving validated input keys. # C: O(1)
pub(crate) fn set_summary(bytes: &mut [u8; HEAD_BYTES], oflags: u32, entries: u32) {
    bytes[4..8].copy_from_slice(&oflags.to_ne_bytes());
    bytes[12..16].copy_from_slice(&entries.to_ne_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> [u8; HEAD_BYTES] {
        let mut bytes = [0u8; HEAD_BYTES];
        bytes[8..12].copy_from_slice(&4u32.to_ne_bytes());
        bytes[128..132].copy_from_slice(&u32::MAX.to_ne_bytes());
        bytes[136..144].copy_from_slice(&u64::MAX.to_ne_bytes());
        bytes[144..152].copy_from_slice(&u64::MAX.to_ne_bytes());
        bytes[152..160].copy_from_slice(&u64::MAX.to_ne_bytes());
        bytes[160..168].copy_from_slice(&u64::MAX.to_ne_bytes());
        bytes
    }

    #[test]
    fn structural_validation_precedes_backend_dispatch() {
        assert!(decode(&valid()).is_ok());
        let mut bytes = valid();
        bytes[16] = 1;
        assert_eq!(decode(&bytes), Err(DecodeError::Reserved));
        let mut bytes = valid();
        bytes[64 + 40] = 1;
        assert_eq!(decode(&bytes), Err(DecodeError::Reserved));
        let mut bytes = valid();
        bytes[64 + 24..64 + 32].copy_from_slice(&1u64.to_ne_bytes());
        assert_eq!(decode(&bytes), Err(DecodeError::Offset));
    }

    #[test]
    fn record_codec_and_pagination_offsets_are_exact() {
        let record = FsmapRecord { device: 7, flags: 0x10, physical: 4096,
            owner: 3, offset: 0, length: 8192 };
        let bytes = encode_record(record);
        assert_eq!(u32_at(&bytes, 0), 7);
        assert_eq!(u64_at(&bytes, 8), 4096);
        assert_eq!(u64_at(&bytes, 32), 8192);
        assert_eq!(record_address(0x1000, 3), Some(0x1000 + 192 + 3 * 64));
    }
}
