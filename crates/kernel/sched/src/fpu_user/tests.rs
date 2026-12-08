// The handler-entry / exec reset: a dirty user image becomes the init image,
// and that image (not the dirty one) is what reaches the registers.

use super::reset_and_load;
use crate::{task::ArchFpuBuf, SchedClass, Task, ARCH_FPU_SIZE};
use core::cell::Cell;

fn task() -> Task { Task::new(7, "fpuuser", SchedClass::Normal { weight: 1024 }) }

fn image(t: &Task) -> alloc::vec::Vec<u8> {
    // SAFETY: hosted test; no other accessor of this task's save area.
    unsafe { core::slice::from_raw_parts((*t.security.fpu_state.get()).as_ptr(), ARCH_FPU_SIZE).to_vec() }
}

#[test]
fn a_dirty_image_is_reset_to_init_before_it_is_loaded() {
    let t = task();
    // SAFETY: hosted test; sole accessor.
    unsafe { core::ptr::write_bytes((*t.security.fpu_state.get()).as_mut_ptr(), 0xa5, ARCH_FPU_SIZE) };
    let init = image(&Task::new(8, "init", SchedClass::Normal { weight: 1024 }));
    assert_eq!(init, {
        let b = ArchFpuBuf::arch_default();
        // SAFETY: freshly built buffer, sole accessor.
        unsafe { core::slice::from_raw_parts(b.as_ptr(), ARCH_FPU_SIZE).to_vec() }
    });
    let loads = Cell::new(0);
    reset_and_load(&t, |state| {
        // SAFETY: `state` is the task's save area for this synchronous call.
        let seen = unsafe { core::slice::from_raw_parts(state, ARCH_FPU_SIZE) };
        assert_eq!(seen, &init[..], "the loaded image must be the init image");
        loads.set(loads.get() + 1);
    });
    assert_eq!(loads.get(), 1);
    assert_eq!(image(&t), init);
}
