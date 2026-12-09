//! The callee-saved SIMD/FP set a synchronous callback level saves and
//! restores (`31fd§3`), so a C-ABI native helper cannot leak clobbered
//! registers into the PE code it returns to.
#![cfg(target_os = "oxide-kernel")]
use crate::nt_callback_fp_layout as layout;
use sched::Task;

/// Save the callee-saved FP set of the live user state. Never inlined: its
/// image temporaries must not stay reserved in the waiting frame across a
/// callback (KI-2346). # C: O(FPU image)
#[inline(never)]
pub(crate) fn save_fp(task: &Task, out: &mut [u8; sched::nt_callback::FP_BYTES]) {
    with_fpu_image(task, |image| { extract(image, out); false });
}

/// Put a saved callee-saved FP set back into the live user state.
/// Never inlined, as `save_fp`. # C: O(FPU image)
#[inline(never)]
pub(crate) fn restore_fp(task: &Task, saved: &[u8; sched::nt_callback::FP_BYTES]) {
    with_fpu_image(task, |image| patch(image, saved));
}

fn extract(image: &[u8], out: &mut [u8; sched::nt_callback::FP_BYTES]) -> bool {
    #[cfg(target_arch = "x86_64")] { layout::x86_extract(image, out) }
    #[cfg(target_arch = "aarch64")] { layout::arm_extract(image, out) }
}

fn patch(image: &mut [u8], saved: &[u8; sched::nt_callback::FP_BYTES]) -> bool {
    #[cfg(target_arch = "x86_64")] { layout::x86_patch(image, saved, hal_x86_64::xsave_active()) }
    #[cfg(target_arch = "aarch64")] { layout::arm_patch(image, saved) }
}

/// Save the live FPU registers into the task's own area, hand the image to
/// `f`, and reload the registers when `f` changed it. The running task owns
/// the FPU registers and its save area on this CPU for the whole dispatch.
/// # C: O(FPU image)
fn with_fpu_image(task: &Task, f: impl FnOnce(&mut [u8]) -> bool) {
    let _guard = sched::preempt::PreemptGuard::new();
    // SAFETY: this dispatch runs on the task's own kernel stack, the task is
    // the sole mutator of its fpu_state slot and holds the live FPU registers
    // while preemption is off; the area is ARCH_FPU_SIZE bytes, 64-aligned.
    unsafe {
        let buf = (*task.security.fpu_state.get()).as_mut_ptr();
        #[cfg(target_arch = "x86_64")]
        hal_x86_64::fpu_save(buf.cast::<hal_x86_64::FpuStateX86_64>());
        #[cfg(target_arch = "aarch64")]
        hal_aarch64::fpu_save(buf.cast::<hal_aarch64::FpuStateAArch64>());
        let image = core::slice::from_raw_parts_mut(buf, sched::ARCH_FPU_SIZE);
        if f(image) {
            #[cfg(target_arch = "x86_64")]
            hal_x86_64::fpu_restore(buf.cast::<hal_x86_64::FpuStateX86_64>());
            #[cfg(target_arch = "aarch64")]
            hal_aarch64::fpu_restore(buf.cast::<hal_aarch64::FpuStateAArch64>());
        }
    }
}
