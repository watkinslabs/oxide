use super::{abi, NtService};

pub(super) unsafe extern "win64" fn factory(request: *const abi::FactoryRequest) -> u64 {
    // SAFETY: native factory entry uses the Windows ABI and preserves its
    // nonvolatile GPR/XMM set around the native SysV libc implementation.
    unsafe { super::super::native::factory(request) }
}

/// The factory's return leg: hands its result to the waiting kernel call
/// through `NtCallbackReturn(&result, 8, 0)`.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn factory_return() -> ! {
    core::arch::naked_asm!("sub rsp, 8", "mov [rsp], rax", "mov rdi, rsp", "mov esi, 8", "xor edx, edx",
        "xor r10d, r10d", "xor r8d, r8d", "xor r9d, r9d", "mov rax, {nr}", "syscall", "ud2",
        nr = const NtService::CallbackReturn.entry());
}

#[unsafe(naked)]
pub(super) unsafe extern "C" fn pe_return() -> ! {
    core::arch::naked_asm!("mov esi, eax", "mov rdi, {op}", "mov rdx, {class}",
        "xor r10d, r10d", "xor r8d, r8d", "xor r9d, r9d", "mov rax, {nr}", "syscall", "ud2",
        op = const abi::RETURN, class = const abi::INFO_CLASS, nr = const NtService::QueryVirtualMemory.entry());
}

#[unsafe(naked)]
pub(super) unsafe extern "C" fn enter() -> u64 {
    core::arch::naked_asm!("sub rsp, 16", "stmxcsr [rsp]", "fnstcw [rsp + 4]",
        "mov rdi, {op}", "xor esi, esi", "mov rdx, {class}", "xor r10d, r10d",
        "xor r8d, r8d", "xor r9d, r9d", "mov rax, {nr}", "syscall",
        "cld", "ldmxcsr [rsp]", "fldcw [rsp + 4]", "add rsp, 16", "ret",
        op = const abi::ENTER, class = const abi::INFO_CLASS, nr = const NtService::QueryVirtualMemory.entry());
}

/// `enter` for a system thread: on `ENTERED_NATIVE` call `start(parameter)`
/// (System V) on this stack, below the saved continuation, and end with
/// RETURN of the returned-body status; any other answer is the exit status
/// the resumed continuation carries.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn enter_system(start: u64, parameter: u64) -> u64 {
    core::arch::naked_asm!("push rbx", "push r12", "push r13", "sub rsp, 16", "stmxcsr [rsp]", "fnstcw [rsp + 4]",
        "mov rbx, rdi", "mov r12, rsi",
        "mov rdi, {enter}", "xor esi, esi", "mov rdx, {class}", "xor r10d, r10d",
        "xor r8d, r8d", "xor r9d, r9d", "mov rax, {nr}", "syscall",
        "movabs r13, {entered}", "cmp rax, r13", "jne 2f",
        "mov rdi, r12", "call rbx",
        "mov esi, {returned}", "mov rdi, {ret}", "mov rdx, {class}", "xor r10d, r10d",
        "xor r8d, r8d", "xor r9d, r9d", "mov rax, {nr}", "syscall", "ud2",
        "2:", "cld", "ldmxcsr [rsp]", "fldcw [rsp + 4]", "add rsp, 16", "pop r13", "pop r12", "pop rbx", "ret",
        enter = const abi::ENTER, ret = const abi::RETURN, class = const abi::INFO_CLASS,
        entered = const abi::ENTERED_NATIVE, returned = const abi::SYSTEM_RETURN_STATUS,
        nr = const NtService::QueryVirtualMemory.entry());
}
