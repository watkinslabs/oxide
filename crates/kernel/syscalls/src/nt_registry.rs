//! Native NT registry boundary backed by the userspace registry owner.

use alloc::{sync::Arc, vec::Vec};
use syscall::nt::{NtCall, NtService};
use syscall::{registry_name::{Name, NameStr}, registry_wire};
use crate::nt_registry_exchange::Fault;
use vfs::VfsError;

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
const STATUS_NO_MEMORY: u64 = 0xc000_0017;
const STATUS_OBJECT_NAME_NOT_FOUND: u64 = 0xc000_0034;
const STATUS_UNSUCCESSFUL: u64 = 0xc000_0001;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const STATUS_OBJECT_NAME_INVALID: u64 = 0xc000_0033;
const STATUS_NOT_IMPLEMENTED: u64 = 0xc000_0002;
const STATUS_BUFFER_TOO_SMALL: u64 = 0xc000_0023;
use crate::nt_registry_reply::STATUS_NO_MORE_ENTRIES;
const STATUS_PENDING: u64 = 0x0000_0103;
const STATUS_CANCELLED: u64 = 0xc000_0120;
const KEY_NOTIFY: u32 = 0x0010;
const SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;
const KEY_QUERY_VALUE: u32 = 0x0001;
const KEY_SET_VALUE: u32 = 0x0002;
const KEY_ENUMERATE_SUB_KEYS: u32 = 0x0008;
const DELETE_ACCESS: u32 = 0x0001_0000;
const FILE_WRITE_DATA: u32 = 0x0002;
const FILE_READ_DATA: u32 = 0x0001;


use crate::nt_registry_frames::*;

mod channel;
pub(crate) mod load_order;
mod hive;
mod lookup;
mod notify;
pub(crate) mod security;
mod services;
pub use notify::cancel;
use lookup::key_name;

/// Create the native key handle for the userspace-owned current-user root.
/// # C: O(1) plus one NT handle-table insertion
pub fn dispatch(call: NtCall) -> Option<u64> {
    // One list names the registry-owned services, so the endpoint guard below
    // can never claim a service this ladder would not have answered.
    let handler: fn(NtCall) -> u64 = match call.service {
        NtService::OpenKey | NtService::NtOpenKeyEx => open_key,
        NtService::CreateKey => create_key,
        NtService::NtQueryValueKey => query_value_native,
        NtService::NtQueryLicenseValue => query_license_value,
        NtService::NtEnumerateValueKey => enumerate_value_native,
        NtService::NtEnumerateKey => enumerate_key_native,
        NtService::NtSetValueKey => set_value_native,
        NtService::NtDeleteValueKey => delete_value_native,
        NtService::NtDeleteKey => delete_key_native,
        NtService::NtQueryKey => query_key_native,
        NtService::NtFlushKey => flush_key_native,
        NtService::NtSaveKey => hive::save_key,
        NtService::NtLoadKey | NtService::NtLoadKey2 | NtService::NtLoadKeyEx => hive::load_key,
        NtService::NtUnloadKey => hive::unload_key,
        NtService::NtRestoreKey => hive::restore_key,
        NtService::NtReplaceKey => hive::replace_key,
        NtService::NtNotifyChangeKey => notify::notify_change_key,
        NtService::NtNotifyChangeMultipleKeys => notify::notify_change_multiple_keys,
        NtService::RenameKey => services::rename_key,
        NtService::NtSetInformationKey => services::set_information_key,
        NtService::NtQueryMultipleValueKey => services::query_multiple_values,
        NtService::NtOpenKeyTransacted | NtService::NtOpenKeyTransactedEx => services::open_key_transacted,
        NtService::NtCreateKeyTransacted => services::create_key_transacted,
        _ => return None,
    };
    // A process whose launch admitted no endpoint has no registry at all.
    // Refusing here, before any frame is built, keeps that refusal distinct
    // from a key that genuinely does not exist.
    if sched::live::current().is_none_or(|current| current.thread_group.nt_registry_endpoint().is_none()) {
        return Some(crate::nt_registry_endpoint::no_endpoint_status());
    }
    Some(handler(call))
}

/// Release the userspace registry handle paired with a native NT key.
/// # C: one bounded registry request
pub fn close_remote(key: u64) {
    let mut frame = Vec::new();
    frame.push(registry_wire::CLOSE);
    frame.extend_from_slice(&key.to_le_bytes());
    let _ = transact(&frame);
}

fn registry_key_object(remote: u64, transport: Arc<dyn sched::nt_object::NtRegistryTransport>, close_remote: bool) -> Arc<sched::nt_object::NtObject> {
    let close = close_remote.then(|| {
        let transport = Arc::clone(&transport); let frame = frame_key(registry_wire::CLOSE, remote);
        alloc::boxed::Box::new(move || { let _ = transport.transact(&frame); }) as alloc::boxed::Box<dyn FnOnce() + Send>
    });
    let key = sched::nt_object::NtRegistryKey::new(remote, transport, close);
    sched::nt_object::NtObject::new_registry_key(remote, key)
}


fn open_key(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    // The key out-parameter is cleared, then the record is read: a fault on
    // either is an access violation.
    if let Err(status) = crate::nt_named_object::clear_handle(call.args.a0) { return status; }
    if call.args.a2 == 0 { return STATUS_ACCESS_VIOLATION; }
    // Of the open options only `REG_OPTION_OPEN_LINK` has an effect; the
    // service ignores the rest, as the reference does.
    let ex_options = if call.service == NtService::NtOpenKeyEx { crate::nt_ulong::ulong(call.args.a3) as u32 } else { 0 };
    let options = crate::nt_registry_request::open_options(ex_options, 0);
    let desired = crate::nt_ulong::ulong(call.args.a1) as u32;
    let target = match key_name(call.args.a2, &current) { Ok(target) => target, Err(status) => { crate::wintrace::registry(b"open-name", call.args.a2, u64::from(ex_options), status, ""); return status } };
    let options = options | target.open_link;
    let (start, name) = (target.remote().unwrap_or(u64::from(target.root)), target.name.clone());
    // The registry owner checks `desired` against the key's descriptor and
    // answers the rights granted, which the handle then carries (`31ac§3`).
    let (reply, target) = match target.resolve(|target| frame_open(target.root, target.remote(), &target.name, desired, options)) { Ok(found) => found, Err(status) => { crate::wintrace::registry(b"open", start, u64::from(options), status, &name.to_string_lossy()); return status } };
    let Reply::Handle { handle: remote, granted } = reply else { let status = reply_status(reply); crate::wintrace::registry(b"open", start, u64::from(options), status, &name.to_string_lossy()); return status; };
    let handles = current.thread_group.nt_handles();
    let Some(native) = handles.insert(registry_key_object(remote, target.transport, true), granted) else { return STATUS_NO_MEMORY; };
    let attributes = uaccess::get_user_u32(call.args.a2 + crate::nt_object_name::ATTRIBUTES_ATTRIBUTES).unwrap_or(0);
    let _ = handles.set_flags(native, crate::nt_named_create::handle_flags(attributes));
    if uaccess::put_user_u64(call.args.a0, u64::from(native.raw())).is_err() { let _ = handles.close(native); return STATUS_ACCESS_VIOLATION; }
    STATUS_SUCCESS
}

fn create_key(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    // The key out-parameter is cleared, then the record is read: a fault on
    // either is an access violation.
    if let Err(status) = crate::nt_named_object::clear_handle(call.args.a0) { return status; }
    if call.args.a2 == 0 { return STATUS_ACCESS_VIOLATION; }
    let options = crate::nt_ulong::ulong(call.args.a5) as u32;
    let desired = crate::nt_ulong::ulong(call.args.a1) as u32;
    let target = match key_name(call.args.a2, &current) { Ok(target) => target, Err(status) => { crate::wintrace::registry(b"create-name", call.args.a2, u64::from(options), status, ""); return status } };
    let security = match security::object_attributes_descriptor(call.args.a2) { Ok(security) => security, Err(status) => return status };
    // The class text the created key is given; absent is empty.
    let class = if call.args.a4 == 0 { Name::new() } else {
        let Some(units) = read_unicode_units(call.args.a4) else { return STATUS_INVALID_PARAMETER; };
        Name::from_utf16(&units)
    };
    let options = options | target.open_link;
    let (start, name) = (target.remote().unwrap_or(u64::from(target.root)), target.name.clone());
    let (reply, target) = match target.resolve(|target| frame_create(target.root, target.remote(), &target.name, options, desired, &security, &class)) { Ok(found) => found, Err(status) => { crate::wintrace::registry(b"create", start, u64::from(options), status, &name.to_string_lossy()); return status } };
    let Reply::Created { handle: remote, created, granted } = reply else { let status = reply_status(reply); crate::wintrace::registry(b"create", start, u64::from(options), status, &name.to_string_lossy()); return status; };
    let handles = current.thread_group.nt_handles();
    let Some(native) = handles.insert(registry_key_object(remote, target.transport, true), granted) else { return STATUS_NO_MEMORY; };
    let attributes = uaccess::get_user_u32(call.args.a2 + crate::nt_object_name::ATTRIBUTES_ATTRIBUTES).unwrap_or(0);
    let _ = handles.set_flags(native, crate::nt_named_create::handle_flags(attributes));
    if uaccess::put_user_u64(call.args.a0, u64::from(native.raw())).is_err() { let _ = handles.close(native); return STATUS_ACCESS_VIOLATION; }
    if let Some(disposition) = crate::nt_dispatch::stack_argument(6).filter(|address| *address != 0) {
        let _ = uaccess::put_user_u32(disposition, crate::nt_registry_reply::create_disposition(created));
    }
    STATUS_SUCCESS
}

#[path = "nt_registry/system_colors.rs"]
mod system_colors;
pub(crate) use system_colors::stored_system_colors;


/// Exchange one framed request over this process's own registry connection.
/// The endpoint gate orders this process's threads; no other process writes
/// on the stream.
fn transact(frame: &[u8]) -> Option<Reply> {
    decode_reply(&current_transport()?.transact(frame)?)
}

fn transact_key(key: &sched::nt_object::NtRegistryKey, frame: &[u8]) -> Option<Reply> {
    decode_reply(&key.transact(frame)?)
}

/// Kernel-side transport of the connected registry stream.
pub(super) struct KernelStream(pub(super) Arc<net::sock::InetSocket>);

struct KernelRegistryTransport(Arc<sched::nt_object::NtRegistryEndpoint>);

impl sched::nt_object::NtRegistryTransport for KernelRegistryTransport {
    /// Every request runs as the calling thread's effective token (its
    /// impersonation token, else the process token), as the object server
    /// checks key access against it (`31ac§3`).
    fn transact(&self, frame: &[u8]) -> Option<Vec<u8>> {
        let subject = sched::live::current().and_then(|current| sched::nt_object::effective_token(&current).subject().encode());
        let enclosed = subject.map(|subject| frame_as(&subject, frame));
        let frame = enclosed.as_deref().unwrap_or(frame);
        // SAFETY: registry services run in process context with no spinlock;
        // this retained endpoint outlives the wait and complete exchange.
        let Some(held) = (unsafe { self.0.enter(timekeeper::monotonic_ns) }) else { crate::wintrace::registry_exchange(b"gate-interrupted", 0); return None; };
        // A torn stream was reported when it tore; every later refusal is that one.
        if held.is_torn() { return None; }
        let socket = TracedStream { inner: KernelStream(crate::net_common::inode_as_inet_socket(held.stream().inode())?), failed: core::cell::Cell::new(None) };
        let reply = crate::nt_registry_exchange::exchange(&held, &socket, frame);
        if reply.is_none() { let (stage, errno) = socket.failed.get().unwrap_or((b"reply-length", 0)); crate::wintrace::registry_exchange(stage, errno); }
        drop(held);
        // Fired watches complete before the mutating call returns.
        if reply.is_some() { channel::settle(); }
        reply
    }
    fn endpoint(&self) -> Option<Arc<sched::nt_object::NtRegistryEndpoint>> { Some(Arc::clone(&self.0)) }
}

fn current_transport() -> Option<Arc<dyn sched::nt_object::NtRegistryTransport>> {
    let endpoint = sched::live::current()?.thread_group.nt_registry_endpoint()?;
    Some(Arc::new(KernelRegistryTransport(endpoint)))
}

impl crate::nt_registry_exchange::Stream for KernelStream {
    fn send(&self, bytes: &[u8]) -> Result<usize, Fault> { self.0.write_kernel(bytes).map_err(fault) }
    fn receive(&self, bytes: &mut [u8]) -> Result<usize, Fault> { self.0.read_kernel(bytes, crate::nt_registry_exchange::REPLY_WAIT).map_err(fault) }
}

/// A wait a fatal signal broke off (the only one `REPLY_WAIT` admits) leaves
/// the stream intact; anything else is a stream error. # C: O(1)
fn fault(error: VfsError) -> Fault {
    if matches!(error, VfsError::Erestartsys | VfsError::Eintr) { Fault::Interrupted } else { Fault::Broken }
}

/// One request exchange's stream, keeping the first byte-level failure so a
/// refused exchange names its cause in the boot log.
struct TracedStream { inner: KernelStream, failed: core::cell::Cell<Option<(&'static [u8], i64)>> }

impl TracedStream {
    fn note(&self, stage: &'static [u8], errno: i64) { if self.failed.get().is_none() { self.failed.set(Some((stage, errno))); } }
}

impl crate::nt_registry_exchange::Stream for TracedStream {
    fn send(&self, bytes: &[u8]) -> Result<usize, Fault> {
        self.inner.0.write_kernel(bytes).map_err(|error| { self.note(b"send", error as i64); fault(error) })
    }
    fn receive(&self, bytes: &mut [u8]) -> Result<usize, Fault> {
        match self.inner.0.read_kernel(bytes, crate::nt_registry_exchange::REPLY_WAIT) {
            Ok(0) => { self.note(b"eof", 0); Ok(0) }
            Ok(count) => Ok(count),
            Err(error) => { self.note(b"receive", error as i64); Err(fault(error)) }
        }
    }
}

fn flush_key_native(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let key = match crate::nt_registry_policy::flush_handle(call.args.a0) { Ok(key) => key, Err(status) => return status };
    let Some(key) = remote_key(&current, key, 0) else { return STATUS_INVALID_HANDLE; };
    match transact_key(&key, &frame_key(registry_wire::FLUSH, key.remote())) { Some(Reply::Success) => STATUS_SUCCESS, Some(reply) => reply_status(reply), None => STATUS_UNSUCCESSFUL }
}

fn query_key_native(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    let key = call.args.a0 as u32; let class = crate::nt_ulong::ulong(call.args.a1) as u64; let info = call.args.a2;
    let length = crate::nt_ulong::ulong(call.args.a3) as u64; let result = call.args.a4;
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(class) = crate::nt_registry_reply::KeyClass::from_raw(class) else { return STATUS_INVALID_PARAMETER; };
    let key = match remote_key_checked(&current, key, 0) { Ok(key) => key, Err(status) => return status };
    let (display, facts) = match key_facts(&key, key.remote()) { Ok(found) => found, Err(status) => return status };
    // The name classes report the key's own name: its leaf, or under the
    // name class its whole object name.
    let own = lookup::own_sid(&current);
    let name = if class == crate::nt_registry_reply::KeyClass::Name { syscall::registry_path::nt_key_path(&display, &own) }
        else { syscall::registry_path::key_leaf(&display, &own) };
    let record = crate::nt_registry_reply::key_record(class, &name.to_utf16(), &facts);
    write_reply(&record, info, length, result, crate::nt_registry_reply::Ladder::HeaderIsMandatory)
}

/// Service-side path and query facts of key handle `remote`. # C: one registry exchange
fn key_facts(key: &sched::nt_object::NtRegistryKey, remote: u64) -> Result<(Name, crate::nt_registry_reply::KeyFacts), u64> {
    match transact_key(key, &frame_key(registry_wire::QUERY_KEY, remote)) {
        Some(Reply::KeyInfo { name, subkeys, max_subkey, values, max_value_name, max_value_data, class, max_class, modified }) =>
            Ok((name, crate::nt_registry_reply::KeyFacts { subkeys, max_subkey, values, max_value_name, max_value_data,
                class: class.to_utf16(), max_class, modified })),
        Some(reply) => Err(reply_status(reply)),
        None => Err(STATUS_UNSUCCESSFUL),
    }
}

/// Canonical object-manager name of a registry key, obtained from the same
/// registry owner that answers `NtQueryKey`. Registry handles are service
/// objects rather than namespace objects, so the generic NT object-name
/// fallback cannot derive this path from the handle alone. # C: one registry exchange
pub(crate) fn object_name(key: &sched::nt_object::NtRegistryKey) -> Result<alloc::string::String, u64> {
    let (display, _) = key_facts(key, key.remote())?;
    let current = sched::live::current().ok_or(STATUS_UNSUCCESSFUL)?;
    Ok(syscall::registry_path::nt_key_path(&display, &lookup::own_sid(&current)).to_string_lossy())
}

fn enumerate_value_native(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    let key = call.args.a0 as u32; let index = crate::nt_ulong::ulong(call.args.a1) as u64;
    let class = crate::nt_ulong::ulong(call.args.a2) as u64;
    let info = call.args.a3; let length = crate::nt_ulong::ulong(call.args.a4) as u64; let result = call.args.a5;
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(class) = crate::nt_registry_reply::ValueClass::from_raw(class) else { return STATUS_INVALID_PARAMETER; };
    let key = match remote_key_checked(&current, key, KEY_QUERY_VALUE) { Ok(key) => key, Err(status) => return status };
    let mut frame = Vec::new(); frame.push(registry_wire::ENUM_VALUES); frame.extend_from_slice(&key.remote().to_le_bytes());
    let values = match crate::nt_registry_reply::values_reply(transact_key(&key, &frame)) { Ok(values) => values, Err(status) => return status };
    let (name, kind, data) = match crate::nt_registry_reply::enumeration_entry(&values, index) { Ok(entry) => entry, Err(status) => return status };
    let Some(record) = crate::nt_registry_reply::value_enum_record(class, &name.to_utf16(), *kind, data) else { return STATUS_INVALID_PARAMETER; };
    write_reply(&record, info, length, result, crate::nt_registry_reply::Ladder::OverflowOnly)
}

fn enumerate_key_native(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    let key = call.args.a0 as u32; let index = crate::nt_ulong::ulong(call.args.a1) as u64;
    let class = crate::nt_ulong::ulong(call.args.a2) as u64; let info = call.args.a3;
    let length = crate::nt_ulong::ulong(call.args.a4) as u64; let result = call.args.a5;
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    // The service that queries a key by handle reaches the same enumeration
    // with this index; as an enumeration index it is past every subkey.
    if index == u32::MAX as u64 { return STATUS_NO_MORE_ENTRIES; }
    let Some(class) = crate::nt_registry_reply::KeyClass::from_raw(class) else { return STATUS_INVALID_PARAMETER; };
    let key = match remote_key_checked(&current, key, KEY_ENUMERATE_SUB_KEYS) { Ok(key) => key, Err(status) => return status };
    let mut frame = Vec::new(); frame.push(registry_wire::ENUM_KEYS); frame.extend_from_slice(&key.remote().to_le_bytes());
    let keys = match crate::nt_registry_reply::keys_reply(transact_key(&key, &frame)) { Ok(keys) => keys, Err(status) => return status };
    let child_name = match crate::nt_registry_reply::enumeration_entry(&keys, index) { Ok(name) => name, Err(status) => return status };
    // Every class reports the subkey's own write time and class text, so
    // the subkey is opened for the reply; the name class names it whole.
    let (display, facts) = match child_facts(&key, child_name) { Ok(found) => found, Err(status) => return status };
    let name = if class == crate::nt_registry_reply::KeyClass::Name {
        syscall::registry_path::nt_key_path(&display, &lookup::own_sid(&current))
    } else { child_name.clone() };
    let record = crate::nt_registry_reply::key_record(class, &name.to_utf16(), &facts);
    write_reply(&record, info, length, result, crate::nt_registry_reply::Ladder::HeaderIsMandatory)
}

/// Facts of one subkey, opened for the duration of the enumeration reply.
fn child_facts(parent: &sched::nt_object::NtRegistryKey, name: &NameStr) -> Result<(Name, crate::nt_registry_reply::KeyFacts), u64> {
    // The facts are read through an open of the subkey asking whatever the
    // caller may have: an open asking no right is refused, as every open is.
    // A link subkey reports its own facts, so the open does not follow it.
    let child = match transact_key(parent, &frame_open(syscall::registry_path::ROOT_MACHINE, Some(parent.remote()), name, ntsec::access::MAXIMUM_ALLOWED, registry_wire::REG_OPTION_OPEN_LINK)) {
        Some(Reply::Handle { handle: child, .. }) => child,
        Some(reply) => return Err(reply_status(reply)),
        None => return Err(STATUS_UNSUCCESSFUL),
    };
    let facts = key_facts(parent, child);
    let _ = transact_key(parent, &frame_key(registry_wire::CLOSE, child));
    facts
}



fn query_value_native(call: NtCall) -> u64 {
    query_value_parts(call.args.a0 as u32, call.args.a1, crate::nt_ulong::ulong(call.args.a2) as u64,
        call.args.a3, crate::nt_ulong::ulong(call.args.a4) as u64, call.args.a5)
}

/// `NtQueryLicenseValue` exposes the two license values Wine and the Windows
/// runtime use for MUI setup. The values are policy constants here, while the
/// native pointer and length ladder remains reference-compatible.
fn query_license_value(call: NtCall) -> u64 {
    let (name_at, type_at, data, length, result_at) =
        (call.args.a0, call.args.a1, call.args.a2, crate::nt_ulong::ulong(call.args.a3), call.args.a4);
    if name_at == 0 || result_at == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(units) = read_unicode_units(name_at) else { return STATUS_INVALID_PARAMETER; };
    if units.is_empty() { return STATUS_INVALID_PARAMETER; }
    let name = Name::from_utf16(&units);
    let (kind, bytes): (u32, &[u8]) = if name.eq_ignore_ascii_case("Kernel-MUI-Language-Allowed") {
        (1, b"E\0M\0P\0T\0Y\0\0\0")
    } else if name.eq_ignore_ascii_case("Kernel-MUI-Number-Allowed") {
        (4, &1000u32.to_le_bytes())
    } else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    if type_at != 0 && uaccess::put_user_u32(type_at, kind).is_err() {
        return STATUS_ACCESS_VIOLATION;
    }
    if uaccess::put_user_u32(result_at, bytes.len() as u32).is_err() {
        return STATUS_ACCESS_VIOLATION;
    }
    if length < bytes.len() { return STATUS_BUFFER_TOO_SMALL; }
    if type_at == 0 { return STATUS_INVALID_PARAMETER; }
    if data == 0 || uaccess::copy_to_user(data, bytes).is_err() { return STATUS_ACCESS_VIOLATION; }
    STATUS_SUCCESS
}

fn query_value_parts(key: u32, name_ptr: u64, class: u64, info: u64, length: u64, result: u64) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() || name_ptr == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(units) = read_unicode_units(name_ptr) else { return STATUS_INVALID_PARAMETER; };
    // The name length is judged before the information class, so an
    // over-long name is reported as an absent value whatever was asked for.
    if units.len() * 2 > crate::nt_registry_reply::MAX_VALUE_NAME_BYTES { return STATUS_OBJECT_NAME_NOT_FOUND; }
    let Some(class) = crate::nt_registry_reply::ValueClass::from_raw(class) else { return STATUS_INVALID_PARAMETER; };
    let name = Name::from_utf16(&units);
    let key = match remote_key_checked(&current, key, KEY_QUERY_VALUE) { Ok(key) => key, Err(status) => return status };
    let Some(reply) = transact_key(&key, &frame_query(key.remote(), &name)) else { return STATUS_UNSUCCESSFUL; };
    let Reply::Value { kind, data } = reply else { return reply_status(reply); };
    let record = crate::nt_registry_reply::value_query_record(class, &units, kind, &data);
    write_reply(&record, info, length, result, crate::nt_registry_reply::Ladder::HeaderIsMandatory)
}


fn set_value_native(call: NtCall) -> u64 {
    set_value_parts(call.args.a0 as u32, call.args.a1, crate::nt_ulong::ulong(call.args.a2) as u64,
        crate::nt_ulong::ulong(call.args.a3) as u64, call.args.a4, crate::nt_ulong::ulong(call.args.a5) as u64)
}

fn delete_value_native(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() || call.args.a1 == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(units) = read_unicode_units(call.args.a1) else { return STATUS_INVALID_PARAMETER; };
    // An over-long name cannot name a value that exists.
    if units.len() * 2 > crate::nt_registry_reply::MAX_VALUE_NAME_BYTES { return STATUS_OBJECT_NAME_NOT_FOUND; }
    let key = match remote_key_checked(&current, call.args.a0 as u32, KEY_SET_VALUE) { Ok(key) => key, Err(status) => return status };
    let name = Name::from_utf16(&units);
    match transact_key(&key, &frame_delete_value(key.remote(), &name)) {
        Some(Reply::Success) => STATUS_SUCCESS,
        Some(reply) => reply_status(reply),
        None => STATUS_UNSUCCESSFUL,
    }
}

fn delete_key_native(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let key = match remote_key_checked(&current, call.args.a0 as u32, DELETE_ACCESS) { Ok(key) => key, Err(status) => return status };
    match transact_key(&key, &frame_key(registry_wire::DELETE_KEY, key.remote())) { Some(Reply::Success) => STATUS_SUCCESS, Some(reply) => reply_status(reply), None => STATUS_UNSUCCESSFUL }
}

fn set_value_parts(key: u32, name_ptr: u64, title: u64, kind: u64, data: u64, size: u64) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    // The title index is a caller-supplied ordinal this registry does not
    // store; it is ignored rather than refused, as the service defines.
    let _ = title;
    if !current.is_nt_personality() || name_ptr == 0 || size > MAX_REGISTRY_VALUE as u64 || size != 0 && data == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(units) = read_unicode_units(name_ptr) else { return STATUS_INVALID_PARAMETER; };
    // A name this service cannot store is a caller error, not a missing value.
    if units.len() * 2 > crate::nt_registry_reply::MAX_VALUE_NAME_BYTES { return STATUS_INVALID_PARAMETER; }
    let key = match remote_key_checked(&current, key, KEY_SET_VALUE) { Ok(key) => key, Err(status) => return status };
    let name = Name::from_utf16(&units);
    let mut bytes = Vec::new(); if bytes.try_reserve_exact(size as usize).is_err() { return STATUS_NO_MEMORY; } bytes.resize(size as usize, 0);
    if size != 0 && uaccess::copy_from_user(&mut bytes, data).is_err() { return STATUS_ACCESS_VIOLATION; }
    match transact_key(&key, &frame_set(key.remote(), &name, kind as u32, &bytes)) { Some(Reply::Success) => STATUS_SUCCESS, Some(reply) => reply_status(reply), None => STATUS_UNSUCCESSFUL }
}

fn reply_status(reply: Reply) -> u64 {
    match reply {
        Reply::Failure(code) => crate::nt_registry_reply::failure_status(code),
        _ => STATUS_UNSUCCESSFUL,
    }
}

/// Resolve one key handle, distinguishing the three ways it can fail: no such
/// handle, a handle to something that is not a key, and a key the caller did
/// not open for the right this request needs.
fn remote_key_checked(current: &sched::Task, raw: u32, access: u32) -> Result<Arc<sched::nt_object::NtRegistryKey>, u64> {
    let table = current.thread_group.nt_handles();
    let handle = sched::nt_object::NtHandle::from_raw(raw);
    let object = table.get_checked(handle, Some(sched::nt_object::NtObjectType::Key), access)
        .map_err(|error| { let status = u64::from(error.status()); crate::wintrace::registry(b"handle", u64::from(raw), u64::from(access), status, ""); status })?;
    object.registry_key().ok_or(STATUS_OBJECT_TYPE_MISMATCH)
}

fn remote_key(current: &sched::Task, raw: u32, access: u32) -> Option<Arc<sched::nt_object::NtRegistryKey>> {
    remote_key_checked(current, raw, access).ok()
}


/// Read one counted Unicode string as the code units the caller supplied, so
/// a reply that echoes the name back reproduces it exactly.
fn read_unicode_units(address: u64) -> Option<Vec<u16>> {
    if address == 0 { return None; }
    let mut descriptor = [0u8; 16]; uaccess::copy_from_user(&mut descriptor, address).ok()?;
    let buffer = u64::from_le_bytes(descriptor[8..16].try_into().ok()?);
    let length = crate::nt_registry_request::counted_name_bytes(u16::from_le_bytes([descriptor[0], descriptor[1]]), u16::from_le_bytes([descriptor[2], descriptor[3]]), buffer, MAX_REGISTRY_TEXT * 2)?;
    let mut bytes = Vec::new(); bytes.try_reserve_exact(length).ok()?; bytes.resize(length, 0);
    if length != 0 { uaccess::copy_from_user(&mut bytes, buffer).ok()?; }
    Some(bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect())
}

/// Read a key's counted object name with native name-limit and fault statuses.
/// # C: O(name)
pub(super) fn read_key_name_units(address: u64) -> Result<Vec<u16>, u64> {
    if address == 0 { return Err(STATUS_ACCESS_VIOLATION); }
    let mut descriptor = [0u8; 16];
    uaccess::copy_from_user(&mut descriptor, address).map_err(|_| STATUS_ACCESS_VIOLATION)?;
    let buffer = u64::from_le_bytes(descriptor[8..16].try_into().map_err(|_| STATUS_ACCESS_VIOLATION)?);
    let length = u16::from_le_bytes([descriptor[0], descriptor[1]]);
    if length & 1 != 0 { return Err(STATUS_INVALID_PARAMETER); }
    if length > crate::nt_object_name::NAME_MAX_BYTES { return Err(STATUS_OBJECT_NAME_INVALID); }
    if length != 0 && buffer == 0 { return Err(STATUS_ACCESS_VIOLATION); }
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(usize::from(length)).map_err(|_| STATUS_NO_MEMORY)?;
    bytes.resize(usize::from(length), 0);
    if length != 0 { uaccess::copy_from_user(&mut bytes, buffer).map_err(|_| STATUS_ACCESS_VIOLATION)?; }
    Ok(bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect())
}

/// Report one completed reply record to the caller: the length it needed, the
/// prefix that fits, and the status its buffer earned.
fn write_reply(record: &crate::nt_registry_reply::Record, info: u64, length: u64, result: u64,
    ladder: crate::nt_registry_reply::Ladder) -> u64 {
    let Ok(required) = u32::try_from(record.result_len()) else { return STATUS_UNSUCCESSFUL; };
    if result != 0 && uaccess::put_user_u32(result, required).is_err() { return STATUS_INVALID_PARAMETER; }
    let delivery = crate::nt_registry_reply::deliver(record, length as usize, ladder);
    if delivery.prefix != 0 && uaccess::copy_to_user(info, &record.bytes()[..delivery.prefix]).is_err() {
        return STATUS_ACCESS_VIOLATION;
    }
    delivery.status
}
