//! Reset of the running task's user FP/SIMD state to its init image, then a
//! load into the registers (Linux `fpu__clear_user_states` /
//! `fpu_flush_thread`). Two x86_64 callers: signal-handler entry (every
//! handler starts with x87/SSE/AVX/AVX-512 at init and PKRU at the default
//! rights, `27§5`) and `execve` (`pkey_rights::reset_on_exec`). The init image
//! itself is `ArchFpuBuf::reset_initial`; this module only owns "reset, then
//! load before anything can switch the task out".

use crate::Task;

/// Reset `task`'s save area to the init image and hand it to `load`, under
/// one preempt-off section so a switch cannot save the old registers over
/// the fresh image between the two steps.
/// # C: O(save-area size)
fn reset_and_load(task: &Task, load: impl FnOnce(*const u8)) {
    let _g = crate::preempt::PreemptGuard::new();
    // SAFETY: `task` is the running task (caller contract); its `fpu_state`
    // slot is single-mutator per `13§5` and preemption is off.
    let fpu = unsafe { &mut *task.security.fpu_state.get() };
    fpu.reset_initial();
    load(fpu.as_ptr());
}

/// Linux `fpu__clear_user_states(current)`: user xstate to init, PKRU to the
/// default rights, loaded now. # Ctx: `task` is the running task.
/// # C: O(save-area size)
pub fn clear_user_states(task: &Task) {
    reset_and_load(task, |state| {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: `state` is the 64-byte-aligned init image `reset_initial`
        // just wrote; the running task owns the live FPU registers.
        unsafe { hal_x86_64::fpu_restore(state as *const hal_x86_64::FpuStateX86_64) }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = state;
    });
}

#[cfg(test)]
#[path = "fpu_user/tests.rs"]
mod tests;
