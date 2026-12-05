//! File-backed section admission: the file rights a section's page
//! protection needs from its file handle, the extent it takes over the file,
//! and the share claim it places on the file. Mapping claims are not access
//! rights: every section claims mapping access, a section over an image
//! claims image mapping, and any other section claims write mapping when its
//! file access includes writing. Ungated: one decision for the native and
//! the server section paths, tested hosted.

pub(crate) const FILE_MAPPING_IMAGE: u32 = 0x8000_0000;
pub(crate) const FILE_MAPPING_WRITE: u32 = 0x4000_0000;
pub(crate) const FILE_MAPPING_ACCESS: u32 = 0x2000_0000;
/// `SEC_IMAGE` allocation attribute.
pub(crate) const SEC_IMAGE: u32 = 0x0100_0000;
const FILE_READ_DATA: u32 = 0x0001;
const FILE_WRITE_DATA: u32 = 0x0002;
pub(crate) const STATUS_INVALID_PAGE_PROTECTION: u64 = 0xc000_0045;
pub(crate) const STATUS_SECTION_TOO_BIG: u64 = 0xc000_0040;
pub(crate) const STATUS_MAPPED_FILE_SIZE_ZERO: u64 = 0xc000_011e;
/// Largest section a file may be grown to.
const MAX_GROWN_SECTION: u64 = 1 << 54;
const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_WRITECOPY: u32 = 0x08;
const PAGE_EXECUTE: u32 = 0x10;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;

/// File rights a section of page protection `protect` and attributes
/// `flags` needs from its file handle: reading for every readable kind,
/// writing too for a writable data section, none for execute-only or no
/// access. Any other protection is `STATUS_INVALID_PAGE_PROTECTION`. # C: O(1)
pub(crate) const fn file_access(protect: u32, flags: u32) -> Result<u32, u64> {
    match protect & 0xff {
        PAGE_READONLY | PAGE_EXECUTE_READ | PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY => Ok(FILE_READ_DATA),
        PAGE_READWRITE | PAGE_EXECUTE_READWRITE if flags & SEC_IMAGE != 0 => Ok(FILE_READ_DATA),
        PAGE_READWRITE | PAGE_EXECUTE_READWRITE => Ok(FILE_READ_DATA | FILE_WRITE_DATA),
        PAGE_EXECUTE | PAGE_NOACCESS => Ok(0),
        _ => Err(STATUS_INVALID_PAGE_PROTECTION),
    }
}

/// The extent a data section over a file of `file_size` bytes takes: none
/// asked is the file's size (an empty file maps nothing:
/// `STATUS_MAPPED_FILE_SIZE_ZERO`); a smaller extent maps a prefix; a larger
/// one grows the file when the section may write it, else
/// `STATUS_SECTION_TOO_BIG`. Returns the extent and whether the file grows
/// to it. # C: O(1)
pub(crate) const fn file_extent(requested: u64, file_size: u64, file_access: u32) -> Result<(u64, bool), u64> {
    if requested == 0 { return if file_size == 0 { Err(STATUS_MAPPED_FILE_SIZE_ZERO) } else { Ok((file_size, false)) }; }
    if requested <= file_size { return Ok((requested, false)); }
    if file_access & FILE_WRITE_DATA == 0 || requested >= MAX_GROWN_SECTION { return Err(STATUS_SECTION_TOO_BIG); }
    Ok((requested, true))
}

/// Claim for a section with allocation attributes `flags` whose file access
/// is `file_access` (`file_access`). # C: O(1)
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

    #[test]
    fn page_protection_names_the_file_rights_needed() {
        assert_eq!(file_access(PAGE_READONLY, 0), Ok(FILE_READ_DATA));
        assert_eq!(file_access(PAGE_EXECUTE_WRITECOPY, 0), Ok(FILE_READ_DATA));
        assert_eq!(file_access(PAGE_READWRITE, 0), Ok(FILE_READ_DATA | FILE_WRITE_DATA));
        assert_eq!(file_access(PAGE_EXECUTE_READWRITE, SEC_IMAGE), Ok(FILE_READ_DATA));
        assert_eq!(file_access(PAGE_EXECUTE, 0), Ok(0));
        assert_eq!(file_access(0x03, 0), Err(STATUS_INVALID_PAGE_PROTECTION));
        // The modifier bits above the low byte do not change the rights.
        assert_eq!(file_access(PAGE_READONLY | 0x200, 0), Ok(FILE_READ_DATA));
    }

    #[test]
    fn extent_is_a_prefix_the_file_or_a_grown_file() {
        assert_eq!(file_extent(0, 0x3000, FILE_READ_DATA), Ok((0x3000, false)));
        assert_eq!(file_extent(0, 0, FILE_READ_DATA), Err(STATUS_MAPPED_FILE_SIZE_ZERO));
        assert_eq!(file_extent(0x1000, 0x3000, FILE_READ_DATA), Ok((0x1000, false)), "a header-only prefix");
        assert_eq!(file_extent(0x4000, 0x3000, FILE_READ_DATA), Err(STATUS_SECTION_TOO_BIG));
        assert_eq!(file_extent(0x4000, 0x3000, FILE_READ_DATA | FILE_WRITE_DATA), Ok((0x4000, true)));
        assert_eq!(file_extent(0x4000, 0, FILE_READ_DATA | FILE_WRITE_DATA), Ok((0x4000, true)), "an empty file grows");
    }
}
