use syscall::{nt::NtService, nt_native_loader as abi};

unsafe extern "C" fn invoke(request: *mut abi::Request) -> u64 {
    // SAFETY: the kernel passes its copied request on the current native thread's stack.
    unsafe { super::helper::serve(request) }
}
/// Entry: preserves x18 (TEB) and x30 around the native dynamic loader.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn entry() -> u64 {
    core::arch::naked_asm!("stp x18, x30, [sp, #-16]!", "bl {invoke}", "ldp x18, x30, [sp], #16", "ret", invoke = sym invoke);
}
/// Return leg: hands the helper's NTSTATUS to the waiting kernel call through
/// `NtCallbackReturn(&result, 8, 0)`.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn complete() -> ! {
    core::arch::naked_asm!("str x0, [sp, #-16]!", "mov x0, sp", "mov x1, #8", "mov x2, xzr",
        "mov x8, {nr}", "movk x8, {tag}, lsl #48", "svc #0", "brk #0",
        nr = const (NtService::CallbackReturn.entry() & 0xffff), tag = const 0x4e54);
}
