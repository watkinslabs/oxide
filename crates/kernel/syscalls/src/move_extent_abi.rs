//! Hosted-testable native `struct move_extent` codec.

pub(crate) const BYTES: usize = 40;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdmitError { BadOrigMode, BadDonorMode, CrossDevice }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MoveExtent {
    pub reserved: u32,
    pub donor_fd: u32,
    pub orig_start: u64,
    pub donor_start: u64,
    pub len: u64,
    pub moved_len: u64,
}

fn u32_at(bytes: &[u8; BYTES], off: usize) -> u32 {
    u32::from_ne_bytes(bytes[off..off + 4].try_into().unwrap())
}
fn u64_at(bytes: &[u8; BYTES], off: usize) -> u64 {
    u64::from_ne_bytes(bytes[off..off + 8].try_into().unwrap())
}

/// Decode the fixed native layout. # C: O(1)
pub(crate) fn decode(bytes: &[u8; BYTES]) -> MoveExtent {
    MoveExtent { reserved: u32_at(bytes, 0), donor_fd: u32_at(bytes, 4),
        orig_start: u64_at(bytes, 8), donor_start: u64_at(bytes, 16),
        len: u64_at(bytes, 24), moved_len: u64_at(bytes, 32) }
}

/// Update only the output progress field. # C: O(1)
pub(crate) fn set_moved_len(bytes: &mut [u8; BYTES], moved_len: u64) {
    bytes[32..40].copy_from_slice(&moved_len.to_ne_bytes());
}

/// Original description must be readable and writable before usercopy. # C: O(1)
pub(crate) fn admit_orig(read: bool, write: bool) -> Result<(), AdmitError> {
    if read && write { Ok(()) } else { Err(AdmitError::BadOrigMode) }
}

/// Donor mode precedes same-superblock validation. # C: O(1)
pub(crate) fn admit_donor(write: bool, same_superblock: bool) -> Result<(), AdmitError> {
    if !write { Err(AdmitError::BadDonorMode) }
    else if !same_superblock { Err(AdmitError::CrossDevice) }
    else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_output_field_are_exact() {
        let mut bytes = [0u8; BYTES];
        bytes[0..4].copy_from_slice(&7u32.to_ne_bytes());
        bytes[4..8].copy_from_slice(&9u32.to_ne_bytes());
        bytes[8..16].copy_from_slice(&11u64.to_ne_bytes());
        bytes[16..24].copy_from_slice(&13u64.to_ne_bytes());
        bytes[24..32].copy_from_slice(&17u64.to_ne_bytes());
        bytes[32..40].copy_from_slice(&19u64.to_ne_bytes());
        assert_eq!(decode(&bytes), MoveExtent { reserved: 7, donor_fd: 9,
            orig_start: 11, donor_start: 13, len: 17, moved_len: 19 });
        let before = bytes;
        set_moved_len(&mut bytes, 23);
        assert_eq!(&bytes[..32], &before[..32]);
        assert_eq!(u64_at(&bytes, 32), 23);
    }

    #[test]
    fn descriptor_admission_keeps_mode_and_device_order() {
        assert_eq!(admit_orig(true, true), Ok(()));
        assert_eq!(admit_orig(true, false), Err(AdmitError::BadOrigMode));
        assert_eq!(admit_orig(false, true), Err(AdmitError::BadOrigMode));
        assert_eq!(admit_donor(true, true), Ok(()));
        assert_eq!(admit_donor(false, false), Err(AdmitError::BadDonorMode));
        assert_eq!(admit_donor(true, false), Err(AdmitError::CrossDevice));
    }
}
