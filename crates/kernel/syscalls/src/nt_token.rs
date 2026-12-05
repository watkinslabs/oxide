//! Native NT token services over the process and thread token owners
//! (`sched::nt_object::token`): each process has one primary token and each
//! thread at most one impersonation token; handles name those tokens.

#![cfg(target_os = "oxide-kernel")]

use alloc::{sync::Arc, vec::Vec};
use sched::nt_object::{NtObjectType, NtToken};
use syscall::nt::{NtCall, NtObjectCall};
use crate::nt_token_query as query;

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_NOT_ALL_ASSIGNED: u64 = 0x0000_0106;
const STATUS_BUFFER_TOO_SMALL: u64 = 0xc000_0023;
const STATUS_NOT_IMPLEMENTED: u64 = 0xc000_0002;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const STATUS_LUIDS_EXHAUSTED: u64 = 0xc000_0075;
const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;
const STATUS_INVALID_ACL: u64 = 0xc000_0077;
const STATUS_NO_MEMORY: u64 = 0xc000_0017;
const STATUS_NO_TOKEN: u64 = 0xc000_007c;
const STATUS_BAD_IMPERSONATION_LEVEL: u64 = 0xc000_00a5;
const STATUS_CANT_OPEN_ANONYMOUS: u64 = 0xc000_00a6;
use crate::nt_access::{TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_GROUPS, TOKEN_ADJUST_PRIVILEGES, TOKEN_ALL_ACCESS, TOKEN_DUPLICATE, TOKEN_QUERY};
const CURRENT_PROCESS: u32 = 0xffff_ffff;
const CURRENT_PROCESS_ALT: u32 = 0x7fff_ffff;
const CURRENT_THREAD: u32 = 0xffff_fffe;
const TOKEN_SESSION_ID: u32 = 12;
const TOKEN_DEFAULT_DACL_BYTES: u32 = 8;
const ACL_SIZE_OFFSET: u64 = 2;

pub fn dispatch(call: NtCall) -> Option<u64> {
    use syscall::nt::NtService as S;
    match call.service {
        S::NtFilterToken => return Some(filter_token(call)),
        S::NtSetInformationToken => return Some(set_information(call)),
        S::NtPrivilegeCheck => return Some(privilege_check(call)),
        S::NtAdjustGroupsToken => return Some(adjust_groups(call)),
        S::NtAdjustPrivilegesToken => return Some(adjust_privileges(call)),
        S::NtAllocateLocallyUniqueId => return Some(allocate_luid(call)),
        S::NtOpenProcessTokenEx | S::NtOpenThreadTokenEx => {
            let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
            if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
            let access = crate::nt_token_args::ulong(call.args.a1);
            return Some(if call.service == S::NtOpenProcessTokenEx {
                open_process_token(&cur, call.args.a0, access, crate::nt_token_args::ulong(call.args.a2), call.args.a3)
            } else {
                open_thread_token(&cur, call.args.a0, access, crate::nt_token_args::ulong(call.args.a3), call.args.a4)
            });
        }
        _ => {}
    }
    // Only the token services are claimed here; any other object call is
    // left to its own owner, whatever the caller's personality.
    let object_call = match syscall::nt::decode_object(call) {
        Ok(object @ (NtObjectCall::DuplicateToken { .. } | NtObjectCall::OpenProcessToken { .. }
            | NtObjectCall::OpenThreadToken { .. } | NtObjectCall::QueryToken { .. })) => object,
        _ => return None,
    };
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    Some(match object_call {
        NtObjectCall::DuplicateToken { token, access, attributes, token_type, handle, .. } => duplicate(&cur, token, access, attributes, token_type, handle.as_u64()),
        NtObjectCall::OpenProcessToken { process, desired_access, handle } => open_process_token(&cur, process, desired_access, 0, handle.as_u64()),
        NtObjectCall::OpenThreadToken { thread, desired_access, handle, .. } => open_thread_token(&cur, thread, desired_access, 0, handle.as_u64()),
        NtObjectCall::QueryToken { token, class, info, length, return_length } =>
            query_token(&cur, u64::from(token), class, info.map(|ptr| ptr.as_u64()), length, return_length.map(|ptr| ptr.as_u64())),
        _ => STATUS_INVALID_PARAMETER,
    })
}

/// Resolve a token handle with `access`: the three own-token values name
/// the caller's tokens with every right; a table handle must be a token
/// (`STATUS_OBJECT_TYPE_MISMATCH`) before its rights are checked. Returns the
/// token and the rights the handle carries. # C: O(1)
pub(crate) fn token_handle(cur: &sched::Task, raw: u64, access: u32) -> Result<(Arc<NtToken>, u32), u64> {
    use crate::nt_token_pseudo::Own;
    match crate::nt_token_pseudo::own(raw) {
        Some(Own::Process) => return Ok((sched::nt_object::process_token(cur), TOKEN_ALL_ACCESS)),
        Some(Own::Effective) => return Ok((sched::nt_object::effective_token(cur), TOKEN_ALL_ACCESS)),
        Some(Own::Thread) => if let Some(token) = sched::nt_object::thread_token(cur) { return Ok((token, TOKEN_ALL_ACCESS)); },
        None => {}
    }
    let table = cur.thread_group.nt_handles();
    let raw = raw & u64::from(u32::MAX);
    let object = crate::nt_job::resolve(table, raw, NtObjectType::Token, access)?;
    let granted = table.access(sched::nt_object::NtHandle::from_raw(raw as u32)).unwrap_or(0);
    Ok((object.token().ok_or(STATUS_INVALID_HANDLE)?, granted))
}

/// The task a process handle names (no right needed to open its token). # C: O(1)
fn process_task(cur: &sched::Task, raw: u64) -> Result<Arc<sched::Task>, u64> {
    if matches!(raw as u32, CURRENT_PROCESS | CURRENT_PROCESS_ALT) { return cur.thread_group.leader_task().ok_or(STATUS_INVALID_HANDLE); }
    crate::nt_job::resolve(cur.thread_group.nt_handles(), raw, NtObjectType::Process, 0)?.task().ok_or(STATUS_INVALID_HANDLE)
}

/// The task a thread handle names. # C: O(1)
pub(crate) fn thread_task(cur: &sched::Task, raw: u64) -> Result<Arc<sched::Task>, u64> {
    if raw as u32 == CURRENT_THREAD { return sched::registry::lookup(cur.tid).ok_or(STATUS_INVALID_HANDLE); }
    crate::nt_job::resolve(cur.thread_group.nt_handles(), raw, NtObjectType::Thread, 0)?.task().ok_or(STATUS_INVALID_HANDLE)
}

/// Insert a handle to `token` and store it at `out`. # C: O(1)
fn put_token(cur: &sched::Task, token: Arc<NtToken>, access: u32, flags: u32, out: u64) -> u64 {
    let table = cur.thread_group.nt_handles();
    let Some(handle) = table.insert(table.duplicate_token(token), access) else { return STATUS_INVALID_PARAMETER; };
    let _ = table.set_flags(handle, flags);
    if uaccess::put_user_u64(out, u64::from(handle.raw())).is_err() { let _ = table.close(handle); return STATUS_ACCESS_VIOLATION; }
    STATUS_SUCCESS
}

/// Open an existing token: rights admitted as any open, mapped generics;
/// `attributes` may ask for an inheritable handle. # C: O(1)
fn open_token(cur: &sched::Task, token: Arc<NtToken>, desired: u32, attributes: u32, out: u64) -> u64 {
    let sd = token.security().get();
    let effective = || crate::nt_named_object::caller_subject(crate::nt_named_create::Acting::Effective);
    match crate::nt_access::checked_access(&crate::nt_access::TOKEN, desired, sd.as_deref(), &effective) {
        Ok(access) => put_token(cur, token, access, crate::nt_named_create::handle_flags(attributes), out),
        Err(status) => status,
    }
}

/// `NtOpenProcessToken`: any process handle reaches that process's one token.
fn open_process_token(cur: &sched::Task, process: u64, desired: u32, attributes: u32, out: u64) -> u64 {
    if uaccess::put_user_u64(out, 0).is_err() { return STATUS_ACCESS_VIOLATION; }
    match process_task(cur, process) {
        Ok(task) => open_token(cur, sched::nt_object::process_token(&task), desired, attributes, out),
        Err(status) => status,
    }
}

/// `NtOpenThreadToken`: the thread's impersonation token; a thread that
/// impersonates none has no token, and an anonymous one cannot be opened.
fn open_thread_token(cur: &sched::Task, thread: u64, desired: u32, attributes: u32, out: u64) -> u64 {
    if uaccess::put_user_u64(out, 0).is_err() { return STATUS_ACCESS_VIOLATION; }
    let task = match thread_task(cur, thread) { Ok(task) => task, Err(status) => return status };
    let Some(token) = sched::nt_object::thread_token(&task) else { return STATUS_NO_TOKEN; };
    if token.kind().is_anonymous() { return STATUS_CANT_OPEN_ANONYMOUS; }
    open_token(cur, token, desired, attributes, out)
}

/// `NtDuplicateToken`: a deep copy of the requested type, at the level the
/// attributes' quality of service names (anonymous when none); no rights
/// asked copies the source handle's.
fn duplicate(cur: &sched::Task, token: u32, access: u32, attributes: u64, token_type: u32, out: u64) -> u64 {
    if !crate::nt_token_args::duplicate_type_admitted(u64::from(token_type)) { return STATUS_INVALID_PARAMETER; }
    if uaccess::put_user_u64(out, 0).is_err() { return STATUS_ACCESS_VIOLATION; }
    let (flags, level) = if attributes == 0 { (0, sched::nt_object::SECURITY_ANONYMOUS) } else {
        let flags = uaccess::get_user_u32(attributes + crate::nt_object_name::ATTRIBUTES_ATTRIBUTES).unwrap_or(0);
        let qos = uaccess::get_user_u64(attributes + crate::nt_token_args::ATTRIBUTES_SECURITY_QOS).unwrap_or(0);
        let level = if qos == 0 { sched::nt_object::SECURITY_ANONYMOUS } else { uaccess::get_user_u32(qos + crate::nt_token_args::QOS_IMPERSONATION_LEVEL).unwrap_or(0) };
        (flags, level)
    };
    let (source, granted) = match token_handle(cur, u64::from(token), TOKEN_DUPLICATE) { Ok(found) => found, Err(status) => return status };
    let primary = token_type == crate::nt_token_args::TOKEN_PRIMARY;
    let Ok(copy) = source.duplicate(primary, level, &[], &[]) else { return STATUS_BAD_IMPERSONATION_LEVEL; };
    // A descriptor the attributes name is stored on the copy (defaults from
    // the caller's process token); the copy keeps its source's label.
    match crate::nt_named_object::read_attributes(attributes).and_then(crate::nt_named_object::creation_descriptor) {
        Ok(Some(sd)) => {
            copy.security().store(&sd, crate::nt_named_create::ALL_PARTS, Some(&sched::nt_object::process_token(cur).subject()));
            if let Some(label) = source.security().get() { copy.security().store(&label, ntsec::descriptor::LABEL_SECURITY_INFORMATION, None); }
        }
        Ok(None) => {}
        Err(status) => return status,
    }
    let access = if access == 0 { granted } else { crate::nt_access::handle_access(&crate::nt_access::TOKEN, access) };
    put_token(cur, Arc::new(copy), access, crate::nt_named_create::handle_flags(flags), out)
}

/// `NtQueryInformationToken`: see `nt_token_query` for the ladder.
fn query_token(cur: &sched::Task, raw: u64, class: u32, info: Option<u64>, length: u32, return_length: Option<u64>) -> u64 {
    let fixed = query::fixed_length(class);
    if let Some(rl) = return_length { if uaccess::put_user_u32(rl, fixed).is_err() { return STATUS_ACCESS_VIOLATION; } }
    if length < fixed { return STATUS_BUFFER_TOO_SMALL; }
    if !query::known(class) { return STATUS_NOT_IMPLEMENTED; }
    let token = if query::reads_token(class) {
        match token_handle(cur, raw, TOKEN_QUERY) { Ok((token, _)) => Some(token), Err(status) => return status }
    } else { None };
    // A linked token is a new token the caller receives a handle to, with
    // every right; an unsplit token has none (a null handle).
    if class == query::TOKEN_LINKED_TOKEN {
        if let Some(rl) = return_length { if uaccess::put_user_u32(rl, 8).is_err() { return STATUS_ACCESS_VIOLATION; } }
        let Some(info) = info else { return STATUS_ACCESS_VIOLATION; };
        let handle = match token.as_ref().and_then(|token| token.linked()) {
            Some(linked) => {
                let table = cur.thread_group.nt_handles();
                match table.insert(table.duplicate_token(Arc::new(linked)), TOKEN_ALL_ACCESS) { Some(handle) => u64::from(handle.raw()), None => return STATUS_NO_MEMORY }
            }
            None => 0,
        };
        return if uaccess::put_user_u64(info, handle).is_ok() { STATUS_SUCCESS } else { STATUS_ACCESS_VIOLATION };
    }
    let answer = query::answer(token.as_deref(), class, info.unwrap_or(0), length);
    if let Some(rl) = return_length { if uaccess::put_user_u32(rl, answer.required).is_err() { return STATUS_ACCESS_VIOLATION; } }
    if answer.status != STATUS_SUCCESS { return answer.status; }
    let Some(info) = info else { return STATUS_ACCESS_VIOLATION; };
    if uaccess::copy_to_user(info, &answer.bytes).is_err() { return STATUS_ACCESS_VIOLATION; }
    STATUS_SUCCESS
}

/// `NtFilterToken`: a copy of the same type and level whose listed groups
/// match only deny entries and whose listed privileges are gone; the new
/// handle carries the source handle's rights. Flags and restricting SIDs
/// are accepted and not applied.
fn filter_token(call: NtCall) -> u64 {
    if call.args.a5 == 0 { return STATUS_ACCESS_VIOLATION; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let deny_only: Vec<ntsec::Sid> = if call.args.a2 == 0 { Vec::new() } else {
        let Some(groups) = read_groups(call.args.a2, u64::MAX) else { return STATUS_INVALID_PARAMETER; };
        groups.into_iter().map(|group| group.sid).collect()
    };
    let removed: Vec<u64> = if call.args.a3 == 0 { Vec::new() } else {
        let Some(privileges) = read_privileges(call.args.a3) else { return STATUS_INVALID_PARAMETER; };
        privileges.into_iter().map(|privilege| privilege.luid).collect()
    };
    let (source, granted) = match token_handle(&cur, call.args.a0, TOKEN_DUPLICATE) { Ok(found) => found, Err(status) => return status };
    let kind = source.kind();
    let Ok(filtered) = source.duplicate(kind == sched::nt_object::TokenKind::Primary, kind.level().max(0) as u32, &removed, &deny_only) else {
        return STATUS_BAD_IMPERSONATION_LEVEL;
    };
    put_token(&cur, Arc::new(filtered), granted, 0, call.args.a5)
}

/// `NtSetInformationToken`: the default DACL (validated, needs
/// `TOKEN_ADJUST_DEFAULT`), the session id, and the integrity level, which
/// is accepted without effect; other classes are not implemented.
fn set_information(call: NtCall) -> u64 {
    let class = crate::nt_token_args::ulong(call.args.a1);
    let length = crate::nt_token_args::ulong(call.args.a3);
    let required = match class { query::TOKEN_DEFAULT_DACL => TOKEN_DEFAULT_DACL_BYTES, TOKEN_SESSION_ID => 4, query::TOKEN_INTEGRITY_LEVEL => return STATUS_SUCCESS, _ => return STATUS_NOT_IMPLEMENTED };
    if length < required { return STATUS_INFO_LENGTH_MISMATCH; }
    if call.args.a2 == 0 { return STATUS_ACCESS_VIOLATION; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    if class == TOKEN_SESSION_ID {
        let value = match uaccess::get_user_u32(call.args.a2) { Ok(value) => value, Err(_) => return STATUS_ACCESS_VIOLATION };
        return match token_handle(&cur, call.args.a0, crate::nt_access::TOKEN_ADJUST_SESSIONID) { Ok((token, _)) => { token.set_session_id(value); STATUS_SUCCESS } Err(status) => status };
    }
    let acl = match uaccess::get_user_u64(call.args.a2) {
        Ok(0) => Vec::new(),
        Ok(address) => {
            let size = match uaccess::get_user_u32(address + ACL_SIZE_OFFSET) { Ok(word) => word as u16 as usize, Err(_) => return STATUS_ACCESS_VIOLATION };
            let mut bytes = alloc::vec![0u8; size];
            if uaccess::copy_from_user(&mut bytes, address).is_err() { return STATUS_ACCESS_VIOLATION; }
            bytes
        }
        Err(_) => return STATUS_ACCESS_VIOLATION,
    };
    if !crate::nt_token_args::default_dacl_valid(&acl) { return STATUS_INVALID_ACL; }
    let (token, _) = match token_handle(&cur, call.args.a0, TOKEN_ADJUST_DEFAULT) { Ok(found) => found, Err(status) => return status };
    token.set_default_dacl(if acl.is_empty() { None } else { Some(acl) });
    STATUS_SUCCESS
}

/// `NtPrivilegeCheck`: each listed privilege the token holds enabled is
/// marked used; the BOOLEAN result is one byte.
fn privilege_check(call: NtCall) -> u64 {
    use crate::nt_privilege_check as pc;
    if call.args.a1 == 0 || call.args.a2 == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let (token, _) = match token_handle(&cur, call.args.a0, TOKEN_QUERY) { Ok(found) => found, Err(status) => return status };
    if token.kind().is_anonymous() { return STATUS_BAD_IMPERSONATION_LEVEL; }
    // Any count is a request: the set is read entry by entry, and an entry
    // the caller cannot supply ends the call.
    let count = match uaccess::get_user_u32(call.args.a1) { Ok(value) => value, Err(_) => return STATUS_INVALID_PARAMETER };
    let control = match uaccess::get_user_u32(call.args.a1 + 4) { Ok(value) => value, Err(_) => return STATUS_INVALID_PARAMETER };
    let mut entries = Vec::new();
    for index in 0..u64::from(count) {
        let Some(entry) = pc::entry_address(call.args.a1, index) else { return STATUS_INVALID_PARAMETER };
        let luid = match uaccess::get_user_u64(entry) { Ok(value) => value, Err(_) => return STATUS_INVALID_PARAMETER };
        let attributes = match uaccess::get_user_u32(entry + pc::ATTRIBUTES_OFFSET) { Ok(value) => value, Err(_) => return STATUS_INVALID_PARAMETER };
        if entries.try_reserve(1).is_err() { return STATUS_NO_MEMORY; }
        entries.push((luid, attributes));
    }
    let privileges = token.privileges();
    let has = pc::check(&mut entries, control, |luid| privileges.iter().any(|privilege| privilege.luid == luid && privilege.attributes & ntsec::subject::SE_PRIVILEGE_ENABLED != 0));
    for (index, (_, attributes)) in entries.iter().enumerate() {
        let Some(address) = pc::entry_address(call.args.a1, index as u64) else { return STATUS_INVALID_PARAMETER };
        if uaccess::put_user_u32(address + pc::ATTRIBUTES_OFFSET, *attributes).is_err() { return STATUS_INVALID_PARAMETER; }
    }
    if uaccess::copy_to_user(call.args.a2, &pc::result_record(has)).is_err() { STATUS_INVALID_PARAMETER } else { STATUS_SUCCESS }
}

fn adjust_groups(call: NtCall) -> u64 {
    let reset = crate::nt_token_args::boolean(call.args.a1);
    let length = u64::from(crate::nt_token_args::ulong(call.args.a3));
    if call.args.a4 != 0 && call.args.a5 == 0 { return STATUS_INVALID_PARAMETER; }
    if !reset && (call.args.a2 == 0 || length < 8) { return STATUS_INVALID_PARAMETER; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let access = TOKEN_ADJUST_GROUPS | if call.args.a4 != 0 { TOKEN_QUERY } else { 0 };
    let (token, _) = match token_handle(&cur, call.args.a0, access) { Ok(found) => found, Err(status) => return status };
    let groups = if reset { Vec::new() } else {
        let Some(groups) = read_groups(call.args.a2, length) else { return STATUS_INVALID_PARAMETER; };
        groups
    };
    if call.args.a4 != 0 {
        let bytes = query::groups_record(&token.groups(), call.args.a4, 0);
        if length < bytes.len() as u64 { return STATUS_BUFFER_TOO_SMALL; }
        if uaccess::copy_to_user(call.args.a4, &bytes).is_err() { return STATUS_ACCESS_VIOLATION; }
        if uaccess::put_user_u32(call.args.a5, bytes.len() as u32).is_err() { return STATUS_ACCESS_VIOLATION; }
    }
    token.adjust_groups(reset, groups);
    STATUS_SUCCESS
}

fn read_groups(address: u64, length: u64) -> Option<Vec<sched::nt_object::NtTokenGroup>> {
    let count = uaccess::get_user_u32(address).ok()?;
    if count > 64 || 8u64.checked_add(u64::from(count).checked_mul(16)?)? > length { return None; }
    let mut groups = Vec::new();
    for index in 0..u64::from(count) {
        let entry = address.checked_add(8)?.checked_add(index.checked_mul(16)?)?;
        let sid_address = uaccess::get_user_u64(entry).ok()?;
        let attributes = uaccess::get_user_u32(entry.checked_add(8)?).ok()?;
        let sid = read_sid(sid_address)?;
        groups.push(sched::nt_object::NtTokenGroup { sid, attributes });
    }
    Some(groups)
}

/// One caller SID: its header names the sub-authority count, which bounds
/// the rest (at most `SID_MAX_SUB_AUTHORITIES`). # C: O(subs)
fn read_sid(address: u64) -> Option<ntsec::Sid> {
    if address == 0 { return None; }
    let mut header = [0u8; ntsec::sid::HEADER_BYTES];
    uaccess::copy_from_user(&mut header, address).ok()?;
    let count = usize::from(header[1]);
    if header[0] != ntsec::sid::REVISION || count > ntsec::sid::MAX_SUB_AUTHORITIES { return None; }
    let mut bytes = alloc::vec![0u8; ntsec::sid::HEADER_BYTES + 4 * count];
    uaccess::copy_from_user(&mut bytes, address).ok()?;
    Some(ntsec::Sid::decode(&bytes)?.0)
}

/// `NtAdjustPrivilegesToken`: the length bounds only the previous-state
/// buffer, which receives the prior state of the changed privileges
/// (none for disable-all). `TOKEN_QUERY` is needed when it is asked for.
fn adjust_privileges(call: NtCall) -> u64 {
    let disable_all = crate::nt_token_args::boolean(call.args.a1);
    let length = crate::nt_token_args::ulong(call.args.a3);
    let previous_out = call.args.a4;
    if !disable_all && call.args.a2 == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let access = TOKEN_ADJUST_PRIVILEGES | if previous_out != 0 { TOKEN_QUERY } else { 0 };
    let (token, _) = match token_handle(&cur, call.args.a0, access) { Ok(found) => found, Err(status) => return status };
    let (previous, all_assigned) = if disable_all { token.disable_privileges(); (Vec::new(), true) } else {
        let Some(requested) = read_privileges(call.args.a2) else { return STATUS_INVALID_PARAMETER; };
        token.adjust_privileges(&requested, crate::nt_token_args::previous_capacity(previous_out != 0, length))
    };
    if previous_out != 0 {
        let bytes = query::privileges_record(&previous);
        if call.args.a5 != 0 && uaccess::put_user_u32(call.args.a5, bytes.len() as u32).is_err() { return STATUS_ACCESS_VIOLATION; }
        if uaccess::copy_to_user(previous_out, &bytes).is_err() { return STATUS_ACCESS_VIOLATION; }
    }
    if all_assigned { STATUS_SUCCESS } else { STATUS_NOT_ALL_ASSIGNED }
}

/// A `TOKEN_PRIVILEGES` record, read by its own count. # C: O(count)
fn read_privileges(address: u64) -> Option<Vec<sched::nt_object::NtTokenPrivilege>> {
    let count = uaccess::get_user_u32(address).ok()?;
    if count > 64 { return None; }
    let mut privileges = Vec::new();
    for index in 0..u64::from(count) {
        let entry = address.checked_add(4)?.checked_add(index.checked_mul(12)?)?;
        let luid = uaccess::get_user_u64(entry).ok()?;
        let attributes = uaccess::get_user_u32(entry.checked_add(8)?).ok()?;
        privileges.push(sched::nt_object::NtTokenPrivilege { luid, attributes });
    }
    Some(privileges)
}

fn allocate_luid(call: NtCall) -> u64 {
    if call.args.a0 == 0 { return STATUS_ACCESS_VIOLATION; }
    let Some(luid) = sched::nt_object::allocate_luid() else { return STATUS_LUIDS_EXHAUSTED; };
    if uaccess::put_user_u64(call.args.a0, luid).is_err() { STATUS_ACCESS_VIOLATION } else { STATUS_SUCCESS }
}

/// A handle-table object naming the caller's own token `which`, for the
/// services that duplicate a pseudo handle. # C: O(1)
pub(crate) fn own_token_object(cur: &sched::Task, which: crate::nt_token_pseudo::Own) -> Result<Arc<sched::nt_object::NtObject>, u64> {
    use crate::nt_token_pseudo::Own;
    let token = match which {
        Own::Process => sched::nt_object::process_token(cur),
        Own::Effective => sched::nt_object::effective_token(cur),
        Own::Thread => sched::nt_object::thread_token(cur).ok_or(STATUS_INVALID_HANDLE)?,
    };
    Ok(cur.thread_group.nt_handles().duplicate_token(token))
}
