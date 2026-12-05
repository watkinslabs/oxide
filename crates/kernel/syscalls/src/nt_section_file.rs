//! The section object over a file handle, for the native and the server
//! section paths alike: the handle must be a file carrying the rights the
//! section's page protection needs (`nt_section_share::file_access`); a
//! data section takes its extent from the file and grows a writable file to
//! a larger one (`nt_section_share::file_extent`); every section claims
//! mapping sharing on the file (`nt_section_share::mapping_claim`), which
//! the section and each of its views hold.

#![cfg(target_os = "oxide-kernel")]

use alloc::sync::Arc;
use sched::nt_object::{NtFileShare, NtHandle, NtHandleTable, NtObject, NtObjectType};
use crate::nt_section_share as share;

const STATUS_SHARING_VIOLATION: u64 = 0xc000_0043;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;

/// The file a section names by `raw`, holding `file_access`: not a handle
/// is `STATUS_INVALID_HANDLE`, not a file `STATUS_OBJECT_TYPE_MISMATCH`, a
/// right missing `STATUS_ACCESS_DENIED`. # C: O(1)
pub(crate) fn section_file(table: &NtHandleTable, raw: u32, file_access: u32) -> Result<vfs::FileRef, u64> {
    let object = table.get_checked(NtHandle::from_raw(raw), Some(NtObjectType::File), file_access).map_err(|error| u64::from(error.status()))?;
    object.file().ok_or(STATUS_INVALID_HANDLE)
}

/// The mapping share claim a section with `flags` and `file_access` places
/// on `file`. # C: O(N_claims)
pub(crate) fn claim(file: &vfs::FileRef, flags: u32, file_access: u32) -> Result<Arc<NtFileShare>, u64> {
    NtFileShare::claim_mapping(file, share::mapping_claim(flags, file_access)).ok_or(STATUS_SHARING_VIOLATION)
}

/// A section of `requested` bytes (zero: the file's size) over the file
/// `raw` names, mapped at most `protection`. A section the attributes mark
/// as an image covers the whole file. # C: O(1) plus a grow
pub(crate) fn data_section(table: &NtHandleTable, raw: u32, file_access: u32, flags: u32, requested: u64,
                           protection: vmm::VmaProt) -> Result<Arc<NtObject>, u64> {
    let file = section_file(table, raw, file_access)?;
    let file_size = vfs::generic_fillattr(file.inode(), &vfs::IDENTITY).size as u64;
    let (extent, grow) = if flags & share::SEC_IMAGE != 0 {
        if file_size == 0 { return Err(crate::nt_section_image::STATUS_INVALID_FILE_FOR_SECTION); }
        (file_size, false)
    } else { share::file_extent(requested, file_size, file_access)? };
    if grow {
        let rv = ::fs::truncate::do_ftruncate(&file, extent, &crate::pathresolve::current_cred());
        if rv < 0 { return Err(crate::nt_file_status::status_from_errno(rv)); }
    }
    let claim = claim(&file, flags, file_access)?;
    let page = hal::PAGE_SIZE_BYTES;
    let size = extent.checked_add(page - 1).ok_or(share::STATUS_SECTION_TOO_BIG)? & !(page - 1);
    Ok(table.new_file_section_with_share_and_protection(file, size as usize, flags, protection, claim))
}
