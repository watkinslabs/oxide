use syscall::{nt::NtService, nt_native_loader as abi};

pub(super) unsafe extern "win64" fn entry(request: *mut abi::Request) -> u64 {
    // SAFETY: Windows ABI wrapper preserves nonvolatile GPR/XMM around the
    // native dynamic loader; the kernel passes its copied request.
    unsafe { super::helper::serve(request) }
}
/// Return leg: hands the helper's NTSTATUS to the waiting kernel call through
/// `NtCallbackReturn(&result, 8, 0)`.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn complete() -> ! {
    core::arch::naked_asm!("sub rsp, 8", "mov [rsp], rax", "mov rdi, rsp", "mov esi, 8", "xor edx, edx",
        "xor r10d, r10d", "xor r8d, r8d", "xor r9d, r9d", "mov rax, {nr}", "syscall", "ud2",
        nr = const NtService::CallbackReturn.entry());
}
