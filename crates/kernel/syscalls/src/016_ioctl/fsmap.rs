use syscall::errno::Errno;

use crate::fsmap_abi::{self, HEAD_BYTES};
use crate::ioctl_user as user;
use super::uapi::FS_IOC_GETFSMAP;

/// Filesystem `FS_IOC_GETFSMAP`; usercopy and LAST-record patching stay here.
/// # C: filesystem map scan + O(records) usercopy
pub(super) fn handle(file: &vfs::File, req: u64, arg: u64) -> Option<i64> {
    if req != FS_IOC_GETFSMAP { return None; }
    let mut head = match user::get_bytes::<HEAD_BYTES>(arg) {
        Ok(head) => head, Err(rv) => return Some(rv),
    };
    let request = match fsmap_abi::decode(&head) {
        Ok(request) => request,
        Err(_) => return Some(-(Errno::Einval.as_i32() as i64)),
    };
    let mut last: Option<(u64, u32)> = None;
    let mut index = 0u32;
    let result = file.getfsmap(&request, &mut |record| {
        let address = fsmap_abi::record_address(arg, index).ok_or(vfs::VfsError::Efault)?;
        user::put_bytes(address, &fsmap_abi::encode_record(record))
            .map_err(|_| vfs::VfsError::Efault)?;
        last = Some((address, record.flags));
        index = index.saturating_add(1);
        Ok(true)
    });
    let summary = match result {
        Ok(summary) => summary,
        Err(error) => return Some(-(error as i64)),
    };
    if summary.complete && summary.entries != 0 && request.count != 0 {
        if let Some((address, flags)) = last {
            if let Err(rv) = user::put_u32(address + 4, flags | vfs::file_ops::FMR_OF_LAST) {
                return Some(rv);
            }
        }
    }
    fsmap_abi::set_summary(&mut head, summary.oflags, summary.entries);
    if let Err(rv) = user::put_bytes(arg, &head) { return Some(rv); }
    Some(0)
}
