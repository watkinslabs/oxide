//! x86-64 forwarders: each exported name jumps to the NTDLL export it names,
//! resolved on its first call and cached in its slot. A name NTDLL does not
//! export answers `STATUS_NOT_IMPLEMENTED`.
//!
//! A Unix library calls these names with the System V convention (its
//! `WINAPI` is empty); NTDLL's exports take the Windows convention. The
//! forwarder moves the four register arguments, spills the fifth and sixth
//! into the Windows stack slots and copies the System V stack arguments
//! after them, then calls the export inside its own frame.
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::lookup::{self, Memory};
use super::names::{for_each_export, for_each_service, EXPORT_NAMES, FORWARD_COUNT, SERVICE_NAMES};

/// Process PEB the loader list is read from; set once before any PE code runs.
static PEB: AtomicU64 = AtomicU64::new(0);
/// Resolved target address per name, zero until its first call.
static SLOTS: [AtomicU64; FORWARD_COUNT] = [const { AtomicU64::new(0) }; FORWARD_COUNT];
static REPORTED: [AtomicBool; FORWARD_COUNT] = [const { AtomicBool::new(false) }; FORWARD_COUNT];

fn name_of(index: usize) -> &'static str {
    SERVICE_NAMES.get(index).copied().unwrap_or_else(|| EXPORT_NAMES[index - SERVICE_NAMES.len()])
}

macro_rules! forwarders { ($($index:literal $name:ident),* $(,)?) => { $(
    /// Forward to the NTDLL export of the same name.
    #[unsafe(no_mangle)]
    #[unsafe(naked)]
    pub unsafe extern "C" fn $name() {
        core::arch::naked_asm!("lea r11, [rip + {slots} + {offset}]", "jmp {enter}",
            slots = sym SLOTS, offset = const $index * 8, enter = sym sysv_to_win64);
    }
)* } }
for_each_service!(forwarders);
for_each_export!(forwarders);

/// Record the process PEB. # C: O(1)
pub fn set_peb(peb: u64) { PEB.store(peb, Ordering::Release); }

/// System V arguments copied from the caller's stack: the widest NTDLL
/// export takes 17 arguments, six of them in registers.
pub(super) const STACK_ARGS: usize = 12;
/// Callee frame: 32-byte home area, arguments five and six, then the copied
/// stack arguments; a multiple of 16 so the call leaves the stack aligned.
const FRAME: usize = 0x30 + 8 * STACK_ARGS;
const _: () = assert!(FRAME % 16 == 0);

/// Slot in r11, System V arguments in place. An unresolved slot is resolved
/// first, keeping the argument registers across the System V resolver; the
/// target is then called with the Windows convention. Callee-saved registers
/// of both conventions survive: the target preserves `rbx`, `rbp`, `r12-15`.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn sysv_to_win64() {
    core::arch::naked_asm!(
        "push rbp", "mov rbp, rsp",
        "mov rax, [r11]", "test rax, rax", "jnz 2f",
        "push rdi", "push rsi", "push rdx", "push rcx", "push r8", "push r9",
        "mov rdi, r11",
        "call {resolve}",
        "pop r9", "pop r8", "pop rcx", "pop rdx", "pop rsi", "pop rdi",
        "2:",
        "sub rsp, {frame}",
        "mov [rsp + 0x20], r8", "mov [rsp + 0x28], r9",
        "mov r10, [rbp + 0x10]", "mov [rsp + 0x30], r10",
        "mov r10, [rbp + 0x18]", "mov [rsp + 0x38], r10",
        "mov r10, [rbp + 0x20]", "mov [rsp + 0x40], r10",
        "mov r10, [rbp + 0x28]", "mov [rsp + 0x48], r10",
        "mov r10, [rbp + 0x30]", "mov [rsp + 0x50], r10",
        "mov r10, [rbp + 0x38]", "mov [rsp + 0x58], r10",
        "mov r10, [rbp + 0x40]", "mov [rsp + 0x60], r10",
        "mov r10, [rbp + 0x48]", "mov [rsp + 0x68], r10",
        "mov r10, [rbp + 0x50]", "mov [rsp + 0x70], r10",
        "mov r10, [rbp + 0x58]", "mov [rsp + 0x78], r10",
        "mov r10, [rbp + 0x60]", "mov [rsp + 0x80], r10",
        "mov r10, [rbp + 0x68]", "mov [rsp + 0x88], r10",
        "mov r9, rcx", "mov r8, rdx", "mov rdx, rsi", "mov rcx, rdi",
        "call rax",
        "leave", "ret",
        resolve = sym resolve, frame = const FRAME);
}

/// The answer for a name NTDLL does not export.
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

/// Resolve the export of `slot` and cache it; a slot outside the table has
/// no export. # C: O(modules + exports)
extern "C" fn resolve(slot: *const AtomicU64) -> u64 {
    let offset = (slot as usize).wrapping_sub(SLOTS.as_ptr() as usize);
    let index = offset / core::mem::size_of::<AtomicU64>();
    if offset % core::mem::size_of::<AtomicU64>() != 0 || index >= FORWARD_COUNT {
        return not_implemented as unsafe extern "win64" fn() as usize as u64;
    }
    let name = name_of(index);
    let peb = PEB.load(Ordering::Acquire);
    let found = (peb != 0).then(|| lookup::module_base(&Current, peb, lookup::NTDLL)).flatten()
        .and_then(|base| lookup::export_address(&Current, base, name));
    match found {
        Some(target) => { SLOTS[index].store(target, Ordering::Release); target }
        None => {
            if !REPORTED[index].swap(true, Ordering::Relaxed) { eprintln!("windows-runtime: Unix-side {name} has no NTDLL export yet"); }
            not_implemented as unsafe extern "win64" fn() as usize as u64
        }
    }
}
