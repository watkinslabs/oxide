// 011 munmap — one syscall, one file (docs/53 §0). Moved verbatim from lib.rs.
#![cfg(target_os = "oxide-kernel")]

use syscall::SyscallArgs;

/// # C: O(log N_vmas)
pub fn kernel_munmap(args: &SyscallArgs) -> i64 {
    #[cfg(feature = "debug-syscost")]
    let transaction_phase = crate::syscost_phase::Phase::start(
        crate::syscost_phase::PH_MUNMAP_TRANSACTION,
    );
    let result = pmm::user_as::glue_munmap(args.a0, args.a1);
    #[cfg(feature = "debug-syscost")]
    drop(transaction_phase);
    result
}
