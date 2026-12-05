//! Security-descriptor records and the access check for the Windows personality.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::NtCall;

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
const STATUS_BUFFER_TOO_SMALL: u64 = 0xc000_0023;
const SECURITY_DESCRIPTOR_REVISION: u8 = 1;
const SELF_RELATIVE: u16 = 0x8000;
const TOKEN_QUERY: u32 = 0x0008;
const STATUS_INVALID_SECURITY_DESCR: u64 = 0xc000_0079;
const STATUS_PRIVILEGE_NOT_HELD: u64 = 0xc000_0061;

/// Descriptor-record services (`Rtl*SecurityDescriptor`, the security-object
/// lifecycle) and `NtAccessCheck`; object descriptors are
/// `nt_object_security`'s. # C: O(1) plus usercopy
pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service == syscall::nt::NtService::NtAccessCheck { return Some(access_check(call)); }
    None
}

















fn access_check(call: NtCall) -> u64 {
    const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
    let Some(granted) = crate::nt_dispatch::stack_argument(6) else { return STATUS_INVALID_PARAMETER; };
    let Some(access_status) = crate::nt_dispatch::stack_argument(7) else { return STATUS_INVALID_PARAMETER; };
    let arguments = crate::nt_access_check_policy::args(
        [call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, call.args.a5],
        [granted, access_status]);
    // An absent descriptor is refused for the descriptor, not for the handle:
    // a descriptor shorter than one cannot be read as one whether the caller
    // passed none or passed an address that does not hold one.
    let mut descriptor = [0u8; 20];
    let readable = call.args.a0 != 0
        && uaccess::copy_from_user(&mut descriptor, call.args.a0).is_ok()
        && descriptor[0] == SECURITY_DESCRIPTOR_REVISION
        && u16::from_le_bytes([descriptor[2], descriptor[3]]) & SELF_RELATIVE != 0;
    if let Some(status) = crate::nt_access_check_policy::refusal(arguments, readable) { return status; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let token = match crate::nt_token::token_handle(&cur, u64::from(crate::nt_obj_sig::handle(call.args.a1)), TOKEN_QUERY) { Ok((token, _)) => token, Err(status) => return status };
    // Only an impersonation token above the anonymous level checks access.
    if let Err(status) = crate::nt_access_check_policy::token_kind(token.kind()) { return status; }
    let capacity = uaccess::get_user_u32(call.args.a5).unwrap_or(0);
    let Some(mapping) = read_mapping(call.args.a3) else { return STATUS_ACCESS_VIOLATION; };
    let mapping = ntsec::Mapping { read: mapping[0], write: mapping[1], execute: mapping[2], all: mapping[3] };
    let bytes = match crate::nt_descriptor_capture::capture(call.args.a0) { Ok(bytes) => bytes, Err(status) => return status };
    let Some(sd) = ntsec::Descriptor::decode(&bytes) else { return STATUS_INVALID_SECURITY_DESCR; };
    // One access check decides for this service and for every open.
    let checked = match ntsec::token_access_check(&sd, &token.subject(), arguments.desired_access, &mapping) {
        Ok(checked) => checked,
        Err(refusal) => return crate::nt_access_check_policy::refusal_status(refusal),
    };
    let record = crate::nt_access_check_policy::privilege_record(checked.privilege);
    let required = crate::nt_access_check_policy::privilege_set_length(record.len());
    if uaccess::put_user_u32(call.args.a5, required).is_err() { return STATUS_ACCESS_VIOLATION; }
    if capacity < required { return STATUS_BUFFER_TOO_SMALL; }
    let status = match checked.status { Ok(()) => STATUS_SUCCESS, Err(ntsec::Denied::PrivilegeNotHeld) => STATUS_PRIVILEGE_NOT_HELD, Err(_) => STATUS_ACCESS_DENIED };
    let count = (record.len() / crate::nt_access_check_policy::PRIVILEGE_ENTRY_BYTES) as u32;
    if uaccess::put_user_u32(call.args.a4, count).is_err()
        || uaccess::copy_to_user(call.args.a4 + crate::nt_access_check_policy::PRIVILEGE_SET_HEADER_BYTES, &record).is_err()
        || uaccess::put_user_u32(access_status, status as u32).is_err() || uaccess::put_user_u32(granted, checked.granted).is_err() {
        return STATUS_ACCESS_VIOLATION;
    }
    STATUS_SUCCESS
}

fn read_mapping(address: u64) -> Option<[u32; 4]> {
    let mut bytes = [0u8; 16];
    uaccess::copy_from_user(&mut bytes, address).ok()?;
    Some(core::array::from_fn(|index| u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap())))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_descriptor_uses_x64_pointer_layout_and_clears_relative_flag() {
        let relative = [1, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let absolute = absolute_descriptor(relative, SELF_RELATIVE | DACL_PRESENT, 0x1111, 0x2222, 0x3333, 0x4444);
        assert_eq!(&absolute[..4], &[1, 0, DACL_PRESENT as u8, 0]);
        assert_eq!(u64::from_le_bytes(absolute[8..16].try_into().unwrap()), 0x1111);
        assert_eq!(u64::from_le_bytes(absolute[16..24].try_into().unwrap()), 0x2222);
        assert_eq!(u64::from_le_bytes(absolute[24..32].try_into().unwrap()), 0x3333);
        assert_eq!(u64::from_le_bytes(absolute[32..40].try_into().unwrap()), 0x4444);
    }
}
