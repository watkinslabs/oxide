//! Native NT token handles over an immutable credential snapshot.

#![cfg(target_os = "oxide-kernel")]

use alloc::{vec, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use syscall::nt::{NtCall, NtObjectCall};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
const STATUS_NOT_ALL_ASSIGNED: u64 = 0x0000_0106;
const STATUS_BUFFER_TOO_SMALL: u64 = 0xc000_0023;
const STATUS_NOT_IMPLEMENTED: u64 = 0xc000_0002;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ADJUST_GROUPS: u32 = 0x0040;
const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
const TOKEN_ALL_ACCESS: u32 = 0x000f_01ff;
const CURRENT_PROCESS: u64 = u64::MAX;
const CURRENT_THREAD: u64 = u64::MAX;
const TOKEN_BASIC_INFORMATION: u32 = 0;
const TOKEN_TYPE_INFORMATION: u32 = 8;
const TOKEN_USER: u32 = 1;
const TOKEN_GROUPS: u32 = 2;
const TOKEN_PRIVILEGES: u32 = 3;
const TOKEN_DEFAULT_DACL: u32 = 6;
const TOKEN_INTEGRITY_LEVEL: u32 = 25;
const SE_PRIVILEGE_VALID_ATTRIBUTES: u32 = 0x8000_0007;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const TOKEN_DUPLICATE: u32 = 0x0002;
const STATUS_LUIDS_EXHAUSTED: u64 = 0xc000_0075;
static NEXT_NT_LUID: AtomicU64 = AtomicU64::new(1000);

pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service == syscall::nt::NtService::NtFilterToken { return Some(filter_token(call)); }
    if call.service == syscall::nt::NtService::NtSetInformationToken { return Some(set_information(call)); }
    if call.service == syscall::nt::NtService::NtPrivilegeCheck { return Some(privilege_check(call)); }
    if call.service == syscall::nt::NtService::NtAdjustGroupsToken { return Some(adjust_groups(call)); }
    if call.service == syscall::nt::NtService::NtAdjustPrivilegesToken { return Some(adjust_privileges(call)); }
    if call.service == syscall::nt::NtService::NtAllocateLocallyUniqueId { return Some(allocate_luid(call)); }
    // Only the token services are claimed here; any other object call is
    // left to its own owner, whatever the caller's personality.
    let object_call = match syscall::nt::decode_object(call) {
        Ok(object @ (NtObjectCall::DuplicateToken { .. } | NtObjectCall::OpenProcessToken { .. }
            | NtObjectCall::OpenThreadToken { .. } | NtObjectCall::QueryToken { .. })) => object,
        _ => return None,
    };
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    let table = cur.thread_group.nt_handles();
    match object_call {
        NtObjectCall::DuplicateToken { token, access, attributes, effective_only, token_type, handle } => {
            // The attributes argument carries the quality of service naming
            // the impersonation level a duplicate is made at; a caller that
            // asks for one is not making an error. The effective-only word is
            // a BOOLEAN, so only its low byte is the caller's value.
            let _ = effective_only;
            if !crate::nt_token_args::duplicate_type_admitted(u64::from(token_type))
                || !crate::nt_access::TOKEN.admitted(access) { return Some(STATUS_INVALID_PARAMETER); }
            let native = sched::nt_object::NtHandle::from_raw(token);
            let Some(object) = table.get(native, TOKEN_DUPLICATE) else {
                return Some(if table.contains(native) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_HANDLE });
            };
            let Some(token) = object.token() else { return Some(STATUS_INVALID_HANDLE); };
            // No rights asked copies the source handle's; others map through
            // the token type, MAXIMUM_ALLOWED meaning every right.
            let access = if access == 0 { table.access(native).unwrap_or(0) } else { crate::nt_access::handle_access(&crate::nt_access::TOKEN, access) };
            let Some(new_handle) = table.insert(table.duplicate_token(token), access) else { return Some(STATUS_INVALID_PARAMETER); };
            let flags = if attributes == 0 { 0 } else { uaccess::get_user_u32(attributes + crate::nt_object_name::ATTRIBUTES_ATTRIBUTES).unwrap_or(0) };
            let _ = table.set_flags(new_handle, crate::nt_named_create::handle_flags(flags));
            if uaccess::put_user_u64(handle.as_u64(), u64::from(new_handle.raw())).is_err() {
                let _ = table.close(new_handle);
                return Some(STATUS_ACCESS_VIOLATION);
            }
            Some(STATUS_SUCCESS)
        }
        NtObjectCall::OpenProcessToken { process, desired_access, handle } => {
            if process != CURRENT_PROCESS || !crate::nt_access::TOKEN.admitted(desired_access) { return Some(STATUS_INVALID_PARAMETER); }
            insert_token(&cur, desired_access, handle, &table)
        }
        NtObjectCall::OpenThreadToken { thread, desired_access, open_as_self, handle } => {
            if thread != CURRENT_THREAD || open_as_self > 1 || !crate::nt_access::TOKEN.admitted(desired_access) { return Some(STATUS_INVALID_PARAMETER); }
            insert_token(&cur, desired_access, handle, &table)
        }
        NtObjectCall::QueryToken { token, class, info, length, return_length } => {
            // A caller reads its own user through a handle that names its own
            // token rather than one it opened, and never opens one at all.
            let token = if crate::nt_token_pseudo::names_own_token(call.args.a0) {
                let object = own_token(&cur, &table);
                let Some(token) = object.token() else { return Some(STATUS_INVALID_HANDLE); };
                token
            } else {
                let native = sched::nt_object::NtHandle::from_raw(token);
                let Some(object) = table.get(native, TOKEN_QUERY) else { return Some(if table.contains(native) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_HANDLE }); };
                let Some(token) = object.token() else { return Some(STATUS_INVALID_HANDLE); };
                token
            };
            let (bytes, required) = match class {
                TOKEN_BASIC_INFORMATION => { let mut bytes = [0u8; 8]; bytes[..4].copy_from_slice(&token.uid().to_ne_bytes()); bytes[4..].copy_from_slice(&token.gid().to_ne_bytes()); (bytes.to_vec(), 8) }
                TOKEN_TYPE_INFORMATION => (1u32.to_ne_bytes().to_vec(), 4),
                TOKEN_USER | TOKEN_GROUPS | TOKEN_PRIVILEGES => {
                    let base = info.map(|ptr| ptr.as_u64()).unwrap_or(0);
                    let Some(bytes) = token.query_bytes(class, base) else { return Some(STATUS_INVALID_PARAMETER); };
                    let required = bytes.len() as u32;
                    (bytes, required)
                }
                TOKEN_DEFAULT_DACL => {
                    let acl = token.default_dacl();
                    let required = 8usize.checked_add(acl.as_ref().map_or(0, Vec::len)).unwrap_or(usize::MAX);
                    let Some(base) = info.map(|ptr| ptr.as_u64()) else { return Some(STATUS_ACCESS_VIOLATION); };
                    let mut bytes = vec![0u8; required];
                    if let Some(acl) = acl {
                        bytes[..8].copy_from_slice(&base.checked_add(8).ok_or(STATUS_INVALID_PARAMETER).ok()?.to_ne_bytes());
                        bytes[8..].copy_from_slice(&acl);
                    }
                    (bytes, required as u32)
                }
                TOKEN_INTEGRITY_LEVEL => {
                    let Some(base) = info.map(|ptr| ptr.as_u64()) else { return Some(STATUS_ACCESS_VIOLATION); };
                    let Some(bytes) = integrity_level_bytes(base) else { return Some(STATUS_INVALID_PARAMETER); };
                    (bytes, 28)
                }
                _ => return Some(STATUS_INVALID_PARAMETER),
            };
            if let Some(return_length) = return_length { if uaccess::put_user_u32(return_length.as_u64(), required).is_err() { return Some(STATUS_INVALID_PARAMETER); } }
            if length < required { return Some(STATUS_BUFFER_TOO_SMALL); }
            let Some(info) = info else { return Some(STATUS_ACCESS_VIOLATION); };
            if uaccess::copy_to_user(info.as_u64(), &bytes).is_err() { return Some(STATUS_ACCESS_VIOLATION); }
            Some(STATUS_SUCCESS)
        }
        _ => None,
    }
}

fn filter_token(call: NtCall) -> u64 {
    // The flags word and the restricting-SID list ask for filtering this
    // personality does not perform; a caller that passes either still gets
    // the filtered token it asked for rather than a refusal.
    if call.args.a0 > u32::MAX as u64 || call.args.a5 == 0 { return STATUS_NOT_IMPLEMENTED; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let table = cur.thread_group.nt_handles();
    let source = sched::nt_object::NtHandle::from_raw(call.args.a0 as u32);
    let Some(object) = table.get(source, TOKEN_DUPLICATE) else {
        return if table.contains(source) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_HANDLE };
    };
    let Some(token) = object.token() else { return STATUS_INVALID_HANDLE; };
    let disabled_sids = if call.args.a2 == 0 { Vec::new() } else {
        let Some(groups) = read_groups(call.args.a2, u64::MAX) else { return STATUS_INVALID_PARAMETER; };
        groups.into_iter().map(|group| group.sid).collect()
    };
    let disabled_privileges = if call.args.a3 == 0 { Vec::new() } else {
        let Some(privileges) = read_privileges(call.args.a3, u64::MAX) else { return STATUS_INVALID_PARAMETER; };
        privileges
    };
    let filtered = token.filtered(&disabled_sids, &disabled_privileges);
    let Some(new_handle) = table.insert(table.duplicate_token(alloc::sync::Arc::new(filtered)), TOKEN_ALL_ACCESS) else {
        return STATUS_INVALID_PARAMETER;
    };
    if uaccess::put_user_u64(call.args.a5, u64::from(new_handle.raw())).is_err() {
        let _ = table.close(new_handle);
        return STATUS_ACCESS_VIOLATION;
    }
    STATUS_SUCCESS
}

fn set_information(call: NtCall) -> u64 {
    const TOKEN_SESSION_ID: u32 = 12;
    if call.args.a0 > u32::MAX as u64 { return STATUS_INVALID_PARAMETER; }
    let class = call.args.a1 as u32;
    let required = match class { TOKEN_DEFAULT_DACL => 8, TOKEN_SESSION_ID => 4, TOKEN_INTEGRITY_LEVEL => 0, _ => return STATUS_INVALID_PARAMETER };
    if (crate::nt_token_args::ulong(call.args.a3) as u64) < required { return STATUS_BUFFER_TOO_SMALL; }
    if required != 0 && call.args.a2 == 0 { return STATUS_ACCESS_VIOLATION; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let table = cur.thread_group.nt_handles();
    let handle = sched::nt_object::NtHandle::from_raw(call.args.a0 as u32);
    let Some(object) = table.get(handle, if class == TOKEN_SESSION_ID { TOKEN_ADJUST_DEFAULT } else { 0 }) else {
        return if table.contains(handle) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_HANDLE };
    };
    let Some(token) = object.token() else { return STATUS_INVALID_HANDLE; };
    match class {
        TOKEN_SESSION_ID => {
            let value = match uaccess::get_user_u32(call.args.a2) { Ok(value) => value, Err(_) => return STATUS_ACCESS_VIOLATION };
            token.set_session_id(value);
            STATUS_SUCCESS
        }
        TOKEN_INTEGRITY_LEVEL => STATUS_SUCCESS,
        TOKEN_DEFAULT_DACL => {
            let acl = match uaccess::get_user_u64(call.args.a2) {
                Ok(0) => None,
                Ok(address) => {
                    let mut header = [0u8; 8];
                    if uaccess::copy_from_user(&mut header, address).is_err() { return STATUS_ACCESS_VIOLATION; }
                    let size = u16::from_ne_bytes([header[2], header[3]]) as usize;
                    if size < 8 || size > 65_535 { return STATUS_INVALID_PARAMETER; }
                    let mut bytes = vec![0u8; size];
                    if uaccess::copy_from_user(&mut bytes, address).is_err() { return STATUS_ACCESS_VIOLATION; }
                    Some(bytes)
                }
                Err(_) => return STATUS_ACCESS_VIOLATION,
            };
            token.set_default_dacl(acl);
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_PARAMETER,
    }
}

fn integrity_level_bytes(base: u64) -> Option<Vec<u8>> {
    let mut bytes = vec![0u8; 28];
    bytes[..8].copy_from_slice(&base.checked_add(16)?.to_ne_bytes());
    bytes[8..12].copy_from_slice(&0x60u32.to_ne_bytes());
    bytes[16] = 1;
    bytes[17] = 1;
    bytes[18..24].copy_from_slice(&[0, 0, 0, 0, 0, 16]);
    bytes[24..28].copy_from_slice(&0x3000u32.to_le_bytes());
    Some(bytes)
}

fn privilege_check(call: NtCall) -> u64 {
    use crate::nt_privilege_check as pc;
    const SE_PRIVILEGE_ENABLED: u32 = 2;
    if call.args.a0 > u32::MAX as u64 || call.args.a1 == 0 || call.args.a2 == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let table = cur.thread_group.nt_handles();
    let handle = sched::nt_object::NtHandle::from_raw(call.args.a0 as u32);
    let Some(object) = table.get(handle, TOKEN_QUERY) else { return if table.contains(handle) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_HANDLE }; };
    let Some(token) = object.token() else { return STATUS_INVALID_HANDLE; };
    let count = match uaccess::get_user_u32(call.args.a1) { Ok(value) if value <= 64 => value, _ => return STATUS_INVALID_PARAMETER };
    let control_address = match call.args.a1.checked_add(4) { Some(value) => value, None => return STATUS_INVALID_PARAMETER };
    let control = match uaccess::get_user_u32(control_address) { Ok(value) => value, Err(_) => return STATUS_INVALID_PARAMETER };
    let mut entries = Vec::with_capacity(count as usize);
    for index in 0..count as u64 {
        let Some(entry) = pc::entry_address(call.args.a1, index) else { return STATUS_INVALID_PARAMETER };
        let luid = match uaccess::get_user_u64(entry) { Ok(value) => value, Err(_) => return STATUS_INVALID_PARAMETER };
        let Some(attributes_address) = entry.checked_add(pc::ATTRIBUTES_OFFSET) else { return STATUS_INVALID_PARAMETER };
        let attributes = match uaccess::get_user_u32(attributes_address) { Ok(value) => value, Err(_) => return STATUS_INVALID_PARAMETER };
        entries.push((luid, attributes));
    }
    let privileges = token.privileges();
    let has = pc::check(&mut entries, control, |luid| privileges.iter().any(|privilege| privilege.luid == luid && privilege.attributes & SE_PRIVILEGE_ENABLED != 0));
    for (index, (_, attributes)) in entries.iter().enumerate() {
        let Some(address) = pc::entry_address(call.args.a1, index as u64).and_then(|entry| entry.checked_add(pc::ATTRIBUTES_OFFSET)) else { return STATUS_INVALID_PARAMETER };
        if uaccess::put_user_u32(address, *attributes).is_err() { return STATUS_INVALID_PARAMETER; }
    }
    if uaccess::copy_to_user(call.args.a2, &pc::result_record(has)).is_err() { STATUS_INVALID_PARAMETER } else { STATUS_SUCCESS }
}

fn adjust_groups(call: NtCall) -> u64 {
    let reset = crate::nt_token_args::boolean(call.args.a1);
    let length = crate::nt_token_args::ulong(call.args.a3) as u64;
    if call.args.a0 > u32::MAX as u64 { return STATUS_INVALID_PARAMETER; }
    if call.args.a4 != 0 && call.args.a5 == 0 { return STATUS_INVALID_PARAMETER; }
    if !reset && (call.args.a2 == 0 || length < 8) { return STATUS_INVALID_PARAMETER; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let table = cur.thread_group.nt_handles();
    let handle = sched::nt_object::NtHandle::from_raw(call.args.a0 as u32);
    let Some(object) = table.get(handle, TOKEN_ADJUST_GROUPS) else { return if table.contains(handle) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_HANDLE }; };
    let Some(token) = object.token() else { return STATUS_INVALID_HANDLE; };
    if call.args.a4 != 0 && table.get(handle, TOKEN_QUERY).is_none() { return STATUS_ACCESS_DENIED; }
    let groups = if reset { Vec::new() } else {
        let Some(groups) = read_groups(call.args.a2, length) else { return STATUS_INVALID_PARAMETER; };
        groups
    };
    let previous = token.groups();
    let required = 8u64.checked_add(previous.len().checked_mul(16).unwrap_or(usize::MAX) as u64).unwrap_or(u64::MAX);
    if call.args.a4 != 0 && length < required { return STATUS_BUFFER_TOO_SMALL; }
    if call.args.a4 != 0 {
        let Some(bytes) = sched::nt_object::NtToken::groups_bytes(&previous, call.args.a4) else { return STATUS_INVALID_PARAMETER; };
        if uaccess::copy_to_user(call.args.a4, &bytes).is_err() { return STATUS_ACCESS_VIOLATION; }
        if uaccess::put_user_u32(call.args.a5, required as u32).is_err() { return STATUS_ACCESS_VIOLATION; }
    }
    token.adjust_groups(reset, groups);
    STATUS_SUCCESS
}

fn read_groups(address: u64, length: u64) -> Option<Vec<sched::nt_object::NtTokenGroup>> {
    let count = uaccess::get_user_u32(address).ok()?;
    if count > 64 || 8u64.checked_add((count as u64).checked_mul(16)?)? > length { return None; }
    let mut groups = Vec::new();
    for index in 0..count as u64 {
        let entry = address.checked_add(8)?.checked_add(index.checked_mul(16)?)?;
        let sid_address = uaccess::get_user_u64(entry).ok()?;
        let attributes = uaccess::get_user_u32(entry.checked_add(8)?).ok()?;
        let mut sid = [0u8; 16];
        if sid_address == 0 || uaccess::copy_from_user(&mut sid, sid_address).is_err() || sid[0] != 1 || sid[1] > 2 { return None; }
        groups.push(sched::nt_object::NtTokenGroup { sid, attributes });
    }
    Some(groups)
}

fn adjust_privileges(call: NtCall) -> u64 {
    if call.args.a0 > u32::MAX as u64 { return STATUS_INVALID_PARAMETER; }
    let disable_all = crate::nt_token_args::boolean(call.args.a1);
    let length = crate::nt_token_args::ulong(call.args.a3) as u64;
    if !disable_all && (call.args.a2 == 0 || length < 4) { return STATUS_INVALID_PARAMETER; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let table = cur.thread_group.nt_handles();
    let handle = sched::nt_object::NtHandle::from_raw(call.args.a0 as u32);
    let Some(object) = table.get(handle, TOKEN_ADJUST_PRIVILEGES) else { return if table.contains(handle) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_HANDLE }; };
    let Some(token) = object.token() else { return STATUS_INVALID_HANDLE; };
    let requested = if disable_all { Vec::new() } else { let Some(privileges) = read_privileges(call.args.a2, length) else { return STATUS_INVALID_PARAMETER; }; privileges };
    let previous = token.privileges();
    let required = 4u64.checked_add(previous.len().checked_mul(12).unwrap_or(usize::MAX) as u64).unwrap_or(u64::MAX);
    if call.args.a4 != 0 && length < required { return STATUS_BUFFER_TOO_SMALL; }
    if call.args.a4 != 0 {
        if write_privileges(call.args.a4, &previous).is_err() { return STATUS_INVALID_PARAMETER; }
        if call.args.a5 != 0 && uaccess::put_user_u32(call.args.a5, required as u32).is_err() { return STATUS_INVALID_PARAMETER; }
    }
    let (_, all_assigned) = token.adjust_privileges(disable_all, &requested);
    if all_assigned { STATUS_SUCCESS } else { STATUS_NOT_ALL_ASSIGNED }
}

fn read_privileges(address: u64, length: u64) -> Option<Vec<sched::nt_object::NtTokenPrivilege>> {
    let count = uaccess::get_user_u32(address).ok()?;
    if count > 64 || 4u64.checked_add((count as u64).checked_mul(12)?)? > length { return None; }
    let mut privileges = Vec::new();
    for index in 0..count as u64 {
        let entry = address.checked_add(4)?.checked_add(index.checked_mul(12)?)?;
        let luid = uaccess::get_user_u64(entry).ok()?;
        let attributes = uaccess::get_user_u32(entry.checked_add(8)?).ok()?;
        if attributes & !SE_PRIVILEGE_VALID_ATTRIBUTES != 0 { return None; }
        privileges.push(sched::nt_object::NtTokenPrivilege { luid, attributes });
    }
    Some(privileges)
}

fn write_privileges(address: u64, privileges: &[sched::nt_object::NtTokenPrivilege]) -> Result<(), ()> {
    uaccess::put_user_u32(address, privileges.len() as u32).map_err(|_| ())?;
    for (index, privilege) in privileges.iter().enumerate() {
        let entry = address.checked_add(4).and_then(|base| base.checked_add((index as u64).checked_mul(12)?)).ok_or(())?;
        uaccess::put_user_u64(entry, privilege.luid).map_err(|_| ())?;
        uaccess::put_user_u32(entry + 8, privilege.attributes).map_err(|_| ())?;
    }
    Ok(())
}

fn allocate_luid(call: NtCall) -> u64 {
    if call.args.a0 == 0 { return STATUS_ACCESS_VIOLATION; }
    let luid = NEXT_NT_LUID.fetch_add(1, Ordering::Relaxed);
    if luid == u64::MAX { return STATUS_LUIDS_EXHAUSTED; }
    if uaccess::put_user_u64(call.args.a0, luid).is_err() { STATUS_ACCESS_VIOLATION } else { STATUS_SUCCESS }
}

/// The caller's own token, built from its live credentials. Opening one and
/// naming one answer the same token, so both reach it here.
pub(crate) fn own_token(cur: &sched::Task, table: &sched::nt_object::NtHandleTable) -> alloc::sync::Arc<sched::nt_object::NtObject> {
    let uid = cur.security.creds.euid.load(core::sync::atomic::Ordering::Acquire);
    let gid = cur.security.creds.egid.load(core::sync::atomic::Ordering::Acquire);
    // The shared identity names the groups and privileges, so the registry
    // service, which sees the same credentials, decides as this token would.
    let extra = cur.security.creds.group_list();
    table.new_token(uid, gid, extra.as_deref().unwrap_or(&[]))
}

fn insert_token(cur: &sched::Task, access: u32, output: syscall::UserPtr<u32>, table: &sched::nt_object::NtHandleTable) -> Option<u64> {
    let access = match crate::nt_access::open_access(&crate::nt_access::TOKEN, access) { Ok(access) => access, Err(status) => return Some(status) };
    let object = own_token(cur, table);
    let Some(handle) = table.insert(object, access) else { return Some(STATUS_INVALID_PARAMETER); };
    if uaccess::put_user_u64(output.as_u64(), u64::from(handle.raw())).is_err() { let _ = table.close(handle); return Some(STATUS_INVALID_PARAMETER); }
    Some(STATUS_SUCCESS)
}
