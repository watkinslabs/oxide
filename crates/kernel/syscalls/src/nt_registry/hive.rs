//! Hive services: save, load, unload, restore and replace. Each checks the
//! calling thread's effective token for its privilege first (backup for a
//! save, restore for the rest), as the object server judges them.

use super::*;

const STATUS_PRIVILEGE_NOT_HELD: u64 = 0xc000_0061;

/// The calling thread's effective token holds and has enabled privilege
/// `luid`. # C: O(privileges)
fn require_privilege(current: &sched::Task, luid: u64) -> Result<(), u64> {
    if sched::nt_object::effective_token(current).subject().has_privilege(luid) { Ok(()) } else { Err(STATUS_PRIVILEGE_NOT_HELD) }
}

fn finish(reply: Option<Reply>) -> u64 {
    match reply {
        Some(Reply::Success) => STATUS_SUCCESS,
        Some(reply) => { let code = match reply { Reply::Failure(code) => u64::from(code), _ => u64::MAX }; let status = reply_status(reply); if status == STATUS_UNSUCCESSFUL { refused(code); } status }
        None => { refused(u64::MAX - 1); STATUS_UNSUCCESSFUL }
    }
}

/// One hive service the registry owner answered with no NT status of its
/// own: `reply` is the owner's failure code, all-ones for an unexpected
/// reply kind and all-ones-less-one for a lost exchange. # C: O(1)
fn refused(reply: u64) {
    klog::write_raw(b"[WINDOWS-NT-REG-HIVE] unsuccessful reply=");
    klog::write_hex_u64(reply);
    klog::write_raw(b"\n");
}

/// `NtSaveKey(key, file)`: the privilege, then the key (no right needed),
/// then a file open for writing. # C: O(hive bytes)
pub(super) fn save_key(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    if let Err(status) = require_privilege(&current, ntsec::subject::SE_BACKUP_PRIVILEGE) { return status; }
    let key = match remote_key_checked(&current, call.args.a0 as u32, 0) { Ok(key) => key, Err(status) => return status };
    let file_handle = sched::nt_object::NtHandle::from_raw(call.args.a1 as u32);
    let table = current.thread_group.nt_handles();
    let file_object = match table.get_checked(file_handle, Some(sched::nt_object::NtObjectType::File), FILE_WRITE_DATA) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    let Some(file) = file_object.file() else { return STATUS_OBJECT_TYPE_MISMATCH; };
    let bytes = match transact_key(&key, &frame_key(registry_wire::SAVE_HIVE, key.remote())) { Some(Reply::Bytes(bytes)) => bytes, Some(reply) => return reply_status(reply), None => return STATUS_UNSUCCESSFUL };
    crate::nt_file::write_registry_hive(&file, &bytes)
}

/// `NtLoadKey`, `NtLoadKey2`, `NtLoadKeyEx` `(key_attributes, file_attributes,
/// ...)`: the file opens first, then the privilege, then the key the hive
/// loads at is created or opened. The further arguments carry nothing the
/// load uses. # C: O(hive bytes)
pub(super) fn load_key(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() || call.args.a0 == 0 || call.args.a1 == 0 { return STATUS_INVALID_PARAMETER; }
    let bytes = match crate::nt_file::read_registry_hive(&current, call.args.a1) { Ok(bytes) => bytes, Err(status) => return status };
    if let Err(status) = require_privilege(&current, ntsec::subject::SE_RESTORE_PRIVILEGE) { return status; }
    let target = match key_name(call.args.a0, &current) { Ok(target) => target, Err(status) => return status };
    finish(target.transact(&frame_load_hive(target.root, target.relative.as_ref().map(|key| key.remote()), &target.name, &bytes)))
}

/// `NtUnloadKey(attributes)`: the privilege, then the key by name; a key
/// any handle still names cannot be unloaded, nor a hive root.
/// # C: O(keys)
pub(super) fn unload_key(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    if call.args.a0 == 0 { return STATUS_ACCESS_VIOLATION; }
    if let Err(status) = require_privilege(&current, ntsec::subject::SE_RESTORE_PRIVILEGE) { return status; }
    let target = match key_name(call.args.a0, &current) { Ok(target) => target, Err(status) => return status };
    finish(target.transact(&frame_unload(target.root, target.relative.as_ref().map(|key| key.remote()), &target.name)))
}

/// `NtRestoreKey(key, file, flags)`: the key's values and subkeys become the
/// hive the file holds. # C: O(hive bytes)
pub(super) fn restore_key(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    if let Err(status) = require_privilege(&current, ntsec::subject::SE_RESTORE_PRIVILEGE) { return status; }
    let key = match remote_key_checked(&current, call.args.a0 as u32, 0) { Ok(key) => key, Err(status) => return status };
    let table = current.thread_group.nt_handles();
    let file_object = match table.get_checked(sched::nt_object::NtHandle::from_raw(call.args.a1 as u32), Some(sched::nt_object::NtObjectType::File), FILE_READ_DATA) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    let Some(file) = file_object.file() else { return STATUS_OBJECT_TYPE_MISMATCH; };
    let bytes = match crate::nt_file::read_registry_hive_file(&file) { Ok(bytes) => bytes, Err(status) => return status };
    finish(transact_key(&key, &frame_restore(key.remote(), &bytes)))
}

/// `NtReplaceKey(new, key, old)`: the replacement takes effect when the hive
/// is next loaded from its file, which the registry owner does not keep per
/// key; the object server accepts it with nothing to do now. # C: O(1)
pub(super) fn replace_key(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    if call.args.a0 == 0 || call.args.a2 == 0 { return STATUS_ACCESS_VIOLATION; }
    STATUS_SUCCESS
}
