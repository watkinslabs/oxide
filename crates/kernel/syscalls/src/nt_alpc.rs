//! `NtAlpcCreatePort`: a named or unnamed ALPC connection port. Connect,
//! accept, send/receive, disconnect and impersonation have no port protocol
//! behind them and answer `STATUS_NOT_IMPLEMENTED` as unserved services.

use syscall::nt::NtCall;
#[cfg(target_os = "oxide-kernel")]
use syscall::nt::NtService;

pub const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
/// `ALPC_PORT_ATTRIBUTES.Flags` bit no port is created with.
pub const ALPC_PORT_FLAG_REFUSED: u32 = 0x0010_0000;

/// Whether port attribute `flags` are refused (`STATUS_INVALID_PARAMETER`). # C: O(1)
pub const fn port_flags_refused(flags: u32) -> bool { flags & ALPC_PORT_FLAG_REFUSED != 0 }

/// Create one ALPC connection port: the handle cleared, the port flags
/// checked, then the attributes; the handle holds every port right.
/// # C: O(depth × N_namespace)
#[cfg(target_os = "oxide-kernel")]
pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service != NtService::NtAlpcCreatePort { return None; }
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    let (out, attr, port_attr) = (call.args.a0, call.args.a1, call.args.a2);
    if let Err(status) = crate::nt_named_object::clear_handle(out) { return Some(status); }
    if port_attr != 0 {
        let Ok(flags) = uaccess::get_user_u32(port_attr) else { return Some(crate::nt_named_create::STATUS_ACCESS_VIOLATION); };
        if port_flags_refused(flags) { return Some(STATUS_INVALID_PARAMETER); }
    }
    let table = cur.thread_group.nt_handles();
    Some(crate::nt_named_object::create(&table, attr, out, table.new_object(sched::nt_object::NtObjectType::AlpcPort), crate::nt_access::ALPC_PORT_ALL_ACCESS))
}

#[cfg(not(target_os = "oxide-kernel"))]
pub fn dispatch(_call: NtCall) -> Option<u64> { None }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_reserved_port_flag_is_refused() {
        let mut flag = 1u32;
        while flag != 0 { assert_eq!(port_flags_refused(flag), flag == ALPC_PORT_FLAG_REFUSED); flag <<= 1; }
        assert!(!port_flags_refused(0));
    }
}
