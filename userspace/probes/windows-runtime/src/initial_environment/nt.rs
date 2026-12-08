//! The registry layer read through this process's own NT services, and the
//! block republished in its process parameters. Runs on the process's first
//! thread before the runtime's initialization thunk, so the runtime copies
//! the layered block into its heap exactly as it copies a block it was given.

use syscall::nt::NtService;
use super::{add_registry, Block, Key, RegistrySource, RegistryValue};

/// `PEB.ProcessParameters`; `RTL_USER_PROCESS_PARAMETERS.Environment` and
/// `.EnvironmentSize` (bytes, both terminators included), x86-64.
const PEB_PROCESS_PARAMETERS: u64 = 0x20;
const PARAMS_ENVIRONMENT: u64 = 0x80;
const PARAMS_ENVIRONMENT_SIZE: u64 = 0x3f0;
/// Bound on the block read back from the parameters, in UTF-16 units.
const MAX_BLOCK_UNITS: usize = 1 << 20;

const KEY_READ: u32 = 0x0002_0019;
const KEY_ALL_ACCESS: u32 = 0x000f_003f;
const KEY_WOW64_64KEY: u32 = 0x0100;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const KEY_VALUE_FULL_INFORMATION: u64 = 1;
const KEY_VALUE_PARTIAL_INFORMATION: u64 = 2;
const TOKEN_USER: u64 = 1;
/// `GetCurrentThreadEffectiveToken()`.
const CURRENT_THREAD_EFFECTIVE_TOKEN: u64 = !5;
const CURRENT_PROCESS: u64 = u64::MAX;
const MEM_COMMIT: u64 = 0x1000;
const MEM_RESERVE: u64 = 0x2000;
const PAGE_READWRITE: u64 = 0x04;
const STATUS_SUCCESS: u64 = 0;
const STATUS_BUFFER_OVERFLOW: u64 = 0x8000_0005;
/// Value-record buffer: a value larger than this is truncated, as the
/// reference truncates one larger than its buffer.
const VALUE_BUFFER: usize = 64 * 1024;
const FULL_DATA_OFFSET: usize = 8;
const FULL_DATA_LENGTH: usize = 12;
const FULL_NAME_LENGTH: usize = 16;
const FULL_NAME: usize = 20;
const VALUE_TYPE: usize = 4;
const PARTIAL_DATA_LENGTH: usize = 8;
const PARTIAL_DATA: usize = 12;
const OBJECT_ATTRIBUTES_BYTES: u32 = 48;

#[derive(Debug, Eq, PartialEq)]
pub enum PublishError { NoParameters, Allocation(u64) }

/// Layer the registry over the block the kernel published for this
/// parentless start and republish it. A registry that cannot be read adds
/// nothing; only a failed allocation is an error. # C: O(block + values × entries)
pub fn publish(peb: u64) -> Result<(), PublishError> {
    // SAFETY: `peb` is this process's PEB, which the kernel mapped readable
    // and writable before entering the native side; the parameters pointer
    // and the environment it names are this process's own memory.
    let params = unsafe { core::ptr::read((peb + PEB_PROCESS_PARAMETERS) as *const u64) };
    if params == 0 { return Err(PublishError::NoParameters); }
    // SAFETY: as above; the parameters page is the kernel's normalized block.
    let (environment, size) = unsafe { (core::ptr::read((params + PARAMS_ENVIRONMENT) as *const u64), core::ptr::read((params + PARAMS_ENVIRONMENT_SIZE) as *const u64)) };
    let mut block = Block::parse(&read_block(environment, size as usize / 2));
    add_registry(&mut block, &mut NtRegistry);
    let units = block.encode();
    let bytes = (units.len() * 2) as u64;
    let mut base = 0u64; let mut region = bytes;
    let status = nt(NtService::AllocateVirtualMemory, [CURRENT_PROCESS, addr(&mut base), 0, addr(&mut region), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE]);
    if status != STATUS_SUCCESS || base == 0 { return Err(PublishError::Allocation(status)); }
    // SAFETY: `base` is a fresh committed read-write region of at least
    // `bytes`; the parameter fields are this process's own memory.
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), base as *mut u16, units.len());
        core::ptr::write((params + PARAMS_ENVIRONMENT) as *mut u64, base);
        core::ptr::write((params + PARAMS_ENVIRONMENT_SIZE) as *mut u64, bytes);
    }
    Ok(())
}

/// The published block: `size` units when the parameters name one, else up
/// to its double terminator. # C: O(block)
fn read_block(environment: u64, size: usize) -> Vec<u16> {
    if environment == 0 { return Vec::new(); }
    let limit = if size != 0 { size.min(MAX_BLOCK_UNITS) } else { MAX_BLOCK_UNITS };
    let mut units = Vec::new();
    for index in 0..limit {
        // SAFETY: the kernel published the block in this process's memory,
        // terminated by an empty string within its recorded size.
        let unit = unsafe { core::ptr::read((environment as *const u16).add(index)) };
        // An empty string ends the block: a NUL first, or right after a NUL.
        let ends = unit == 0 && units.last().is_none_or(|last| *last == 0);
        units.push(unit);
        if ends { break; }
    }
    units
}

/// The registry through this process's NT services.
struct NtRegistry;

impl RegistrySource for NtRegistry {
    type Handle = u64;
    fn open(&mut self, key: Key) -> Option<u64> {
        let (name, access) = match key {
            Key::MachineEnvironment => (String::from(r"\Registry\Machine\System\CurrentControlSet\Control\Session Manager\Environment"), KEY_READ),
            Key::ProfileList => (String::from(r"\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\ProfileList"), KEY_READ),
            Key::CurrentVersion => (String::from(r"\Registry\Machine\Software\Microsoft\Windows\CurrentVersion"), KEY_READ | KEY_WOW64_64KEY),
            Key::ComputerName => (String::from(r"\Registry\Machine\System\CurrentControlSet\Control\ComputerName\ActiveComputerName"), KEY_READ),
            // The token user's profile record (`ProfileList\<SID>`).
            Key::UserProfile => (format!(r"\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\ProfileList\{}", token_user_sid()?), KEY_READ),
            // The account keys are created when absent, as the reference's
            // first process creates them.
            Key::UserEnvironment => return create_user_key("Environment"),
            Key::UserVolatileEnvironment => return create_user_key("Volatile Environment"),
        };
        let name: Vec<u16> = name.encode_utf16().collect();
        let (string, attributes) = (unicode(&name), object_attributes(0));
        let mut attributes = attributes; attributes.name = addr_of(&string);
        let mut handle = 0u64;
        (nt(NtService::OpenKey, [addr(&mut handle), u64::from(access), addr_of(&attributes), 0, 0, 0]) == STATUS_SUCCESS).then_some(handle)
    }
    fn value_at(&mut self, handle: &u64, index: u32) -> Option<RegistryValue> {
        let mut buffer = vec![0u8; VALUE_BUFFER]; let mut length = 0u32;
        let status = nt(NtService::NtEnumerateValueKey, [*handle, u64::from(index), KEY_VALUE_FULL_INFORMATION, buffer.as_mut_ptr() as u64, VALUE_BUFFER as u64, addr(&mut length)]);
        if status != STATUS_SUCCESS && status != STATUS_BUFFER_OVERFLOW { return None; }
        let field = |at: usize| u32::from_le_bytes(buffer[at..at + 4].try_into().unwrap()) as usize;
        let (kind, offset, data_len, name_len) = (field(VALUE_TYPE) as u32, field(FULL_DATA_OFFSET), field(FULL_DATA_LENGTH), field(FULL_NAME_LENGTH));
        let name_end = (FULL_NAME + name_len).min(VALUE_BUFFER);
        let data_end = offset.saturating_add(data_len).min(VALUE_BUFFER);
        let name = buffer[FULL_NAME..name_end].chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
        Some(RegistryValue { name, kind, data: buffer.get(offset.min(data_end)..data_end).unwrap_or_default().to_vec() })
    }
    fn value(&mut self, handle: &u64, name: &str) -> Option<RegistryValue> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let string = unicode(&units);
        let mut buffer = vec![0u8; VALUE_BUFFER]; let mut length = 0u32;
        let status = nt(NtService::NtQueryValueKey, [*handle, addr_of(&string), KEY_VALUE_PARTIAL_INFORMATION, buffer.as_mut_ptr() as u64, VALUE_BUFFER as u64, addr(&mut length)]);
        if status != STATUS_SUCCESS { return None; }
        let field = |at: usize| u32::from_le_bytes(buffer[at..at + 4].try_into().unwrap()) as usize;
        let data_end = (PARTIAL_DATA + field(PARTIAL_DATA_LENGTH)).min(VALUE_BUFFER);
        Some(RegistryValue { name: units, kind: field(VALUE_TYPE) as u32, data: buffer[PARTIAL_DATA..data_end].to_vec() })
    }
    fn close(&mut self, handle: u64) { nt(NtService::Close, [handle, 0, 0, 0, 0, 0]); }
}

/// `\Registry\User\<token user SID>\<path>`, created when absent with full
/// access. # C: O(path)
fn create_user_key(path: &str) -> Option<u64> {
    let name: Vec<u16> = format!(r"\Registry\User\{}\{path}", token_user_sid()?).encode_utf16().collect();
    let string = unicode(&name);
    let mut attributes = object_attributes(OBJ_CASE_INSENSITIVE); attributes.name = addr_of(&string);
    let mut handle = 0u64;
    // SAFETY: the create's optional disposition is its seventh argument,
    // read from the caller's stack; this frame supplies it as null.
    let status = unsafe { nt7_null_disposition(NtService::CreateKey, [addr(&mut handle), u64::from(KEY_ALL_ACCESS), addr_of(&attributes), 0, 0, 0]) };
    (status == STATUS_SUCCESS).then_some(handle)
}

/// The effective token's user SID in string form. # C: O(1) services
fn token_user_sid() -> Option<String> {
    let mut buffer = [0u8; 128]; let mut length = 0u32;
    if nt(NtService::QueryToken, [CURRENT_THREAD_EFFECTIVE_TOKEN, TOKEN_USER, buffer.as_mut_ptr() as u64, buffer.len() as u64, addr(&mut length), 0]) != STATUS_SUCCESS { return None; }
    let sid = u64::from_le_bytes(buffer[..8].try_into().ok()?);
    let start = sid.checked_sub(buffer.as_ptr() as u64)? as usize;
    sid_text(buffer.get(start..)?)
}

/// `S-<revision>-<authority>-<sub>...` of a self-relative SID. # C: O(subs)
pub(super) fn sid_text(sid: &[u8]) -> Option<String> {
    let (revision, count) = (*sid.first()?, *sid.get(1)? as usize);
    let authority = sid.get(2..8)?;
    let value = u32::from_be_bytes([authority[2], authority[3], authority[4], authority[5]]);
    let mut text = format!("S-{revision}-{value}");
    for index in 0..count {
        let at = 8 + index * 4;
        text.push_str(&format!("-{}", u32::from_le_bytes(sid.get(at..at + 4)?.try_into().ok()?)));
    }
    Some(text)
}

#[repr(C)]
struct UnicodeString { length: u16, maximum: u16, _pad: u32, buffer: u64 }

#[repr(C)]
struct ObjectAttributes { length: u32, _pad0: u32, root: u64, name: u64, attributes: u32, _pad1: u32, security: u64, quality: u64 }

fn unicode(units: &[u16]) -> UnicodeString {
    let bytes = (units.len() * 2) as u16;
    UnicodeString { length: bytes, maximum: bytes, _pad: 0, buffer: units.as_ptr() as u64 }
}

fn object_attributes(attributes: u32) -> ObjectAttributes {
    ObjectAttributes { length: OBJECT_ATTRIBUTES_BYTES, _pad0: 0, root: 0, name: 0, attributes, _pad1: 0, security: 0, quality: 0 }
}

fn addr<T>(value: &mut T) -> u64 { value as *mut T as u64 }
fn addr_of<T>(value: &T) -> u64 { value as *const T as u64 }

/// One NT service with up to six register arguments; the status it answers.
fn nt(service: NtService, args: [u64; 6]) -> u64 {
    // SAFETY: every pointer argument names a live local of the caller for the
    // duration of the call, in the layout the service reads.
    let result = unsafe { libc::syscall(service.entry() as libc::c_long, args[0], args[1], args[2], args[3], args[4], args[5]) };
    result as u64
}

/// An NT service whose seventh argument is read from the caller's stack
/// (`0x38` above the stack pointer at the system call), supplied as null.
/// # Safety: as `nt`.
unsafe fn nt7_null_disposition(service: NtService, args: [u64; 6]) -> u64 {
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
