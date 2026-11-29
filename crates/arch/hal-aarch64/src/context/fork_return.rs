//! A fork child pays the switch handoff before servicing its inherited user-return work.

#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
core::arch::global_asm!(
    ".section .text",
    ".globl oxide_fork_return_tramp",
    ".type oxide_fork_return_tramp, %function",
    "oxide_fork_return_tramp:",
    "    bl oxide_finish_task_switch",
    "    msr daifset, #2",
    "    mov x0, sp",
    "    bl oxide_fork_user_return",
    "    b oxide_irq_resume_user",
    ".size oxide_fork_return_tramp, . - oxide_fork_return_tramp",
);

#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
extern "C" { fn oxide_fork_return_tramp(); }

/// Saved kernel PC for the first return from clone. # C: O(1)
pub(super) fn address() -> u64 {
    #[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
    { oxide_fork_return_tramp as *const () as usize as u64 }
    // Hosted context scaffolds are inspected only; distinguish this entry
    // from the normal first-run trampoline's zero placeholder.
    #[cfg(not(all(target_arch = "aarch64", target_os = "oxide-kernel")))]
    { 1 }
}
