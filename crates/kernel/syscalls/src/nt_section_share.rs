//! The share claim a file-backed section places on its file. Mapping claims
//! are not access rights: every section claims mapping access, a section over
//! an image claims image mapping, and any other section claims write mapping
//! when the file handle it was made from may write. Ungated: one decision for
//! the native and the server section paths, tested hosted.

pub(crate) const FILE_MAPPING_IMAGE: u32 = 0x8000_0000;
pub(crate) const FILE_MAPPING_WRITE: u32 = 0x4000_0000;
pub(crate) const FILE_MAPPING_ACCESS: u32 = 0x2000_0000;
/// `SEC_IMAGE` allocation attribute.
pub(crate) const SEC_IMAGE: u32 = 0x0100_0000;
const FILE_WRITE_DATA: u32 = 0x0002;

/// Claim for a section with allocation attributes `flags` over a file
/// handle carrying `file_access`. # C: O(1)
pub(crate) const fn mapping_claim(flags: u32, file_access: u32) -> u32 {
    if flags & SEC_IMAGE != 0 { FILE_MAPPING_ACCESS | FILE_MAPPING_IMAGE }
    else if file_access & FILE_WRITE_DATA != 0 { FILE_MAPPING_ACCESS | FILE_MAPPING_WRITE }
    else { FILE_MAPPING_ACCESS }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The claim never carries the section's own access mask: a section
    /// asking every right over a read-only handle claims plain mapping.
    #[test]
    fn claim_follows_the_file_handle_and_image_flag() {
        assert_eq!(mapping_claim(0, 0x0012_0089), FILE_MAPPING_ACCESS);
        assert_eq!(mapping_claim(0, 0x0012_019f), FILE_MAPPING_ACCESS | FILE_MAPPING_WRITE);
        assert_eq!(mapping_claim(SEC_IMAGE, 0x0012_019f), FILE_MAPPING_ACCESS | FILE_MAPPING_IMAGE);
        assert_eq!(mapping_claim(0x0800_0000, 0x0001), FILE_MAPPING_ACCESS);
    }
}
