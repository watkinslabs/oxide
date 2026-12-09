//! The registry layer read through this process's own NT services, and the
//! block republished in its process parameters. Runs on the process's first
//! thread before the runtime's initialization thunk, so the runtime copies
//! the layered block into its heap exactly as it copies a block it was given.

use syscall::nt::NtService;
use super::{add_registry, Block, Key, RegistrySource, RegistryValue};
use crate::nt_registry::{self as reg, addr, nt, KEY_ALL_ACCESS, KEY_READ, KEY_WOW64_64KEY, STATUS_SUCCESS};

/// `PEB.ProcessParameters`; `RTL_USER_PROCESS_PARAMETERS.Environment` and
/// `.EnvironmentSize` (bytes, both terminators included), x86-64.
const PEB_PROCESS_PARAMETERS: u64 = 0x20;
const PARAMS_ENVIRONMENT: u64 = 0x80;
const PARAMS_ENVIRONMENT_SIZE: u64 = 0x3f0;
/// Bound on the block read back from the parameters, in UTF-16 units.
const MAX_BLOCK_UNITS: usize = 1 << 20;

const TOKEN_USER: u64 = 1;
/// `GetCurrentThreadEffectiveToken()`.
const CURRENT_THREAD_EFFECTIVE_TOKEN: u64 = !5;
const CURRENT_PROCESS: u64 = u64::MAX;
const MEM_COMMIT: u64 = 0x1000;
const MEM_RESERVE: u64 = 0x2000;
const PAGE_READWRITE: u64 = 0x04;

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
            Key::UserEnvironment => return reg::create(&format!(r"\Registry\User\{}\Environment", token_user_sid()?), KEY_ALL_ACCESS),
            Key::UserVolatileEnvironment => return reg::create(&format!(r"\Registry\User\{}\Volatile Environment", token_user_sid()?), KEY_ALL_ACCESS),
        };
        reg::open(&name, access)
    }
    fn value_at(&mut self, handle: &u64, index: u32) -> Option<RegistryValue> {
        reg::value_at(*handle, index).map(|(name, kind, data)| RegistryValue { name, kind, data })
    }
    fn value(&mut self, handle: &u64, name: &str) -> Option<RegistryValue> {
        reg::value(*handle, name).map(|(kind, data)| RegistryValue { name: name.encode_utf16().collect(), kind, data })
    }
    fn close(&mut self, handle: u64) { reg::close(handle); }
}

/// The effective token's user SID in string form. # C: O(1) services
pub(crate) fn token_user_sid() -> Option<String> {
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

