//! Registry keys and values through this process's own NT services: the one
//! set of key primitives every in-process registry reader and writer here
//! uses (`31ac§2`). x86-64 only: the create service reads its seventh
//! argument from the caller's stack.
#![cfg_attr(test, allow(dead_code))]
use syscall::nt::NtService;

pub(crate) const KEY_READ: u32 = 0x0002_0019;
pub(crate) const KEY_ALL_ACCESS: u32 = 0x000f_003f;
pub(crate) const KEY_WOW64_64KEY: u32 = 0x0100;
pub(crate) const OBJ_CASE_INSENSITIVE: u32 = 0x40;
pub(crate) const KEY_VALUE_FULL_INFORMATION: u64 = 1;
pub(crate) const KEY_VALUE_PARTIAL_INFORMATION: u64 = 2;
pub(crate) const STATUS_SUCCESS: u64 = 0;
pub(crate) const STATUS_BUFFER_OVERFLOW: u64 = 0x8000_0005;
const OBJECT_ATTRIBUTES_BYTES: u32 = 48;
/// Value-record buffer: a larger value is truncated, as the reference
/// truncates one larger than its buffer.
pub(crate) const VALUE_BUFFER: usize = 64 * 1024;
const FULL_DATA_OFFSET: usize = 8;
const FULL_DATA_LENGTH: usize = 12;
const FULL_NAME_LENGTH: usize = 16;
const FULL_NAME: usize = 20;
const VALUE_TYPE: usize = 4;
const PARTIAL_DATA_LENGTH: usize = 8;
const PARTIAL_DATA: usize = 12;

#[repr(C)]
pub(crate) struct UnicodeString { length: u16, maximum: u16, _pad: u32, buffer: u64 }

#[repr(C)]
pub(crate) struct ObjectAttributes { length: u32, _pad0: u32, root: u64, pub(crate) name: u64, attributes: u32, _pad1: u32, security: u64, quality: u64 }

pub(crate) fn unicode(units: &[u16]) -> UnicodeString {
    let bytes = (units.len() * 2) as u16;
    UnicodeString { length: bytes, maximum: bytes, _pad: 0, buffer: units.as_ptr() as u64 }
}

pub(crate) fn object_attributes(attributes: u32) -> ObjectAttributes {
    ObjectAttributes { length: OBJECT_ATTRIBUTES_BYTES, _pad0: 0, root: 0, name: 0, attributes, _pad1: 0, security: 0, quality: 0 }
}

pub(crate) fn addr<T>(value: &mut T) -> u64 { value as *mut T as u64 }
pub(crate) fn addr_of<T>(value: &T) -> u64 { value as *const T as u64 }

/// One NT service with up to six register arguments; the status it answers.
pub(crate) fn nt(service: NtService, args: [u64; 6]) -> u64 {
    // SAFETY: every pointer argument names a live local of the caller for the
    // duration of the call, in the layout the service reads.
    let result = unsafe { libc::syscall(service.entry() as libc::c_long, args[0], args[1], args[2], args[3], args[4], args[5]) };
    result as u64
}

/// An NT service whose seventh argument is read from the caller's stack
/// (`0x38` above the stack pointer at the system call), supplied as null.
/// # Safety: as `nt`.
pub(crate) unsafe fn nt7_null_disposition(service: NtService, args: [u64; 6]) -> u64 {
    let status: u64;
    // SAFETY: the reserved frame lies below the current stack pointer and is
    // released before the block ends; the kernel reads only the null slot.
    unsafe {
        core::arch::asm!("sub rsp, 0x48", "mov qword ptr [rsp + 0x38], 0", "syscall", "add rsp, 0x48",
            inlateout("rax") service.entry() => status, in("rdi") args[0], in("rsi") args[1], in("rdx") args[2],
            in("r10") args[3], in("r8") args[4], in("r9") args[5], lateout("rcx") _, lateout("r11") _);
    }
    status
}

/// Open one key by its full NT path. # C: O(path)
pub(crate) fn open(path: &str, access: u32) -> Option<u64> {
    let name: Vec<u16> = path.encode_utf16().collect();
    let string = unicode(&name);
    let mut attributes = object_attributes(OBJ_CASE_INSENSITIVE); attributes.name = addr_of(&string);
    let mut handle = 0u64;
    (nt(NtService::OpenKey, [addr(&mut handle), u64::from(access), addr_of(&attributes), 0, 0, 0]) == STATUS_SUCCESS).then_some(handle)
}

/// Open one key by its full NT path, creating it when absent. # C: O(path)
pub(crate) fn create(path: &str, access: u32) -> Option<u64> {
    let name: Vec<u16> = path.encode_utf16().collect();
    let string = unicode(&name);
    let mut attributes = object_attributes(OBJ_CASE_INSENSITIVE); attributes.name = addr_of(&string);
    let mut handle = 0u64;
    // SAFETY: the create's optional disposition is its seventh argument,
    // read from the caller's stack; this frame supplies it as null.
    let status = unsafe { nt7_null_disposition(NtService::CreateKey, [addr(&mut handle), u64::from(access), addr_of(&attributes), 0, 0, 0]) };
    (status == STATUS_SUCCESS).then_some(handle)
}

pub(crate) fn close(handle: u64) { nt(NtService::Close, [handle, 0, 0, 0, 0, 0]); }

/// One value of an open key by index: its name, type and data. # C: O(value)
pub(crate) fn value_at(handle: u64, index: u32) -> Option<(Vec<u16>, u32, Vec<u8>)> {
    let mut buffer = vec![0u8; VALUE_BUFFER]; let mut length = 0u32;
    let status = nt(NtService::NtEnumerateValueKey, [handle, u64::from(index), KEY_VALUE_FULL_INFORMATION, buffer.as_mut_ptr() as u64, VALUE_BUFFER as u64, addr(&mut length)]);
    if status != STATUS_SUCCESS && status != STATUS_BUFFER_OVERFLOW { return None; }
    let field = |at: usize| u32::from_le_bytes(buffer[at..at + 4].try_into().unwrap()) as usize;
    let (kind, offset, data_len, name_len) = (field(VALUE_TYPE) as u32, field(FULL_DATA_OFFSET), field(FULL_DATA_LENGTH), field(FULL_NAME_LENGTH));
    let name_end = (FULL_NAME + name_len).min(VALUE_BUFFER);
    let data_end = offset.saturating_add(data_len).min(VALUE_BUFFER);
    let name = buffer[FULL_NAME..name_end].chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    Some((name, kind, buffer.get(offset.min(data_end)..data_end).unwrap_or_default().to_vec()))
}

/// One named value of an open key: its type and data. # C: O(value)
pub(crate) fn value(handle: u64, name: &str) -> Option<(u32, Vec<u8>)> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let string = unicode(&units);
    let mut buffer = vec![0u8; VALUE_BUFFER]; let mut length = 0u32;
    let status = nt(NtService::NtQueryValueKey, [handle, addr_of(&string), KEY_VALUE_PARTIAL_INFORMATION, buffer.as_mut_ptr() as u64, VALUE_BUFFER as u64, addr(&mut length)]);
    if status != STATUS_SUCCESS { return None; }
    let field = |at: usize| u32::from_le_bytes(buffer[at..at + 4].try_into().unwrap()) as usize;
    let data_end = (PARTIAL_DATA + field(PARTIAL_DATA_LENGTH)).min(VALUE_BUFFER);
    Some((field(VALUE_TYPE) as u32, buffer[PARTIAL_DATA..data_end].to_vec()))
}

/// Set one named value of an open key. # C: O(value)
pub(crate) fn set_value(handle: u64, name: &str, kind: u32, data: &[u8]) -> bool {
    let units: Vec<u16> = name.encode_utf16().collect();
    let string = unicode(&units);
    nt(NtService::NtSetValueKey, [handle, addr_of(&string), 0, u64::from(kind), data.as_ptr() as u64, data.len() as u64]) == STATUS_SUCCESS
}

/// Delete one named value of an open key. # C: O(name)
pub(crate) fn delete_value(handle: u64, name: &str) -> bool {
    let units: Vec<u16> = name.encode_utf16().collect();
    let string = unicode(&units);
    nt(NtService::NtDeleteValueKey, [handle, addr_of(&string), 0, 0, 0, 0]) == STATUS_SUCCESS
}
