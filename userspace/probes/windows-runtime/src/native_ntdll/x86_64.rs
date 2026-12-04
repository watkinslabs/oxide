//! x86-64 forwarders: each exported service name jumps to the NTDLL stub it
//! names, resolved on its first call and cached in its slot. A name NTDLL
//! does not export answers `STATUS_NOT_IMPLEMENTED`.
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::lookup::{self, Memory};
use super::names::{for_each_service, SERVICE_COUNT};

/// Process PEB the loader list is read from; set once before any PE code runs.
static PEB: AtomicU64 = AtomicU64::new(0);
/// Resolved stub address per service, zero until its first call.
static SLOTS: [AtomicU64; SERVICE_COUNT] = [const { AtomicU64::new(0) }; SERVICE_COUNT];
static REPORTED: [AtomicBool; SERVICE_COUNT] = [const { AtomicBool::new(false) }; SERVICE_COUNT];

macro_rules! names_table { ($($index:literal $name:ident),* $(,)?) => {
    /// Service names, indexed like `SLOTS`.
    pub(super) const NAMES: [&str; SERVICE_COUNT] = [$(stringify!($name)),*];
} }
for_each_service!(names_table);

macro_rules! forwarders { ($($index:literal $name:ident),* $(,)?) => { $(
    /// Forward to the NTDLL service stub of the same name.
    #[unsafe(no_mangle)]
    #[unsafe(naked)]
    pub unsafe extern "win64" fn $name() {
        core::arch::naked_asm!("lea r11, [rip + {slots} + {offset}]", "jmp {resolve}",
            slots = sym SLOTS, offset = const $index * 8, resolve = sym resolve_and_enter);
    }
)* } }
for_each_service!(forwarders);

/// Record the process PEB. # C: O(1)
pub fn set_peb(peb: u64) { PEB.store(peb, Ordering::Release); }

/// Slot in r11. A resolved slot is entered directly; otherwise the Windows
/// argument registers, the Windows callee-saved `rdi`/`rsi` and `xmm6-15`
/// are kept across the System V resolver, which answers the target.
#[unsafe(naked)]
unsafe extern "C" fn resolve_and_enter() {
    core::arch::naked_asm!(
        "mov rax, [r11]", "test rax, rax", "jz 2f", "jmp rax",
        "2:",
        "push rcx", "push rdx", "push r8", "push r9", "push r11", "push rdi", "push rsi",
        "sub rsp, 160",
        "movdqu [rsp], xmm6", "movdqu [rsp + 16], xmm7", "movdqu [rsp + 32], xmm8", "movdqu [rsp + 48], xmm9",
        "movdqu [rsp + 64], xmm10", "movdqu [rsp + 80], xmm11", "movdqu [rsp + 96], xmm12", "movdqu [rsp + 112], xmm13",
        "movdqu [rsp + 128], xmm14", "movdqu [rsp + 144], xmm15",
        "mov rdi, r11",
        "call {resolve}",
        "movdqu xmm6, [rsp]", "movdqu xmm7, [rsp + 16]", "movdqu xmm8, [rsp + 32]", "movdqu xmm9, [rsp + 48]",
        "movdqu xmm10, [rsp + 64]", "movdqu xmm11, [rsp + 80]", "movdqu xmm12, [rsp + 96]", "movdqu xmm13, [rsp + 112]",
        "movdqu xmm14, [rsp + 128]", "movdqu xmm15, [rsp + 144]",
        "add rsp, 160",
        "pop rsi", "pop rdi", "pop r11", "pop r9", "pop r8", "pop rdx", "pop rcx",
        "jmp rax",
        resolve = sym resolve);
}

/// The answer for a service NTDLL does not export.
#[unsafe(naked)]
unsafe extern "win64" fn not_implemented() {
    core::arch::naked_asm!("mov eax, 0xc0000002", "ret");
}

struct Current;
impl Memory for Current {
    // SAFETY (all four): the addresses come from this process's own PEB,
    // loader list and the NTDLL image it maps; the reads are unaligned-safe.
    fn u8(&self, at: u64) -> Option<u8> { (at != 0).then(|| unsafe { core::ptr::read_unaligned(at as *const u8) }) }
    fn u16(&self, at: u64) -> Option<u16> { (at != 0).then(|| unsafe { core::ptr::read_unaligned(at as *const u16) }) }
    fn u32(&self, at: u64) -> Option<u32> { (at != 0).then(|| unsafe { core::ptr::read_unaligned(at as *const u32) }) }
    fn u64(&self, at: u64) -> Option<u64> { (at != 0).then(|| unsafe { core::ptr::read_unaligned(at as *const u64) }) }
}

/// Resolve the service of `slot` and cache it. # C: O(modules + exports)
extern "C" fn resolve(slot: *const AtomicU64) -> u64 {
    let index = (slot as usize - SLOTS.as_ptr() as usize) / core::mem::size_of::<AtomicU64>();
    let name = NAMES[index];
    let peb = PEB.load(Ordering::Acquire);
    let found = (peb != 0).then(|| lookup::module_base(&Current, peb, lookup::NTDLL)).flatten()
        .and_then(|base| lookup::export_address(&Current, base, name));
    match found {
        Some(target) => { SLOTS[index].store(target, Ordering::Release); target }
        None => {
            if !REPORTED[index].swap(true, Ordering::Relaxed) { eprintln!("windows-runtime: Unix-side {name} has no NTDLL stub yet"); }
            not_implemented as unsafe extern "win64" fn() as usize as u64
        }
    }
}
