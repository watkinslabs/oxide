use super::*;
use crate::uapi::{MC_APPL_PTR, PCM_MMAP_OFFSET_CONTROL, STATE_PREPARED};

#[test]
fn playback_avail_and_delay_wrap_at_the_boundary() {
    let mut rt = Runtime::new();
    rt.set_appl_ptr(BOUNDARY - 10);
    rt.set_hw_ptr(BOUNDARY - 100);
    assert_eq!(rt.avail(1024, false), 1024 - 90);
    assert_eq!(rt.delay(1024, false), 90);
    rt.set_appl_ptr(20);
    assert_eq!(rt.avail(1024, false), 1024 - 120, "appl wrapped past the boundary, hw did not");
}

#[test]
fn capture_avail_is_hw_minus_appl() {
    let mut rt = Runtime::new();
    rt.set_hw_ptr(5);
    rt.set_appl_ptr(BOUNDARY - 5);
    assert_eq!(rt.avail(1024, true), 10);
    assert_eq!(rt.delay(1024, true), 10);
}

#[test]
fn mapped_control_page_is_the_appl_ptr_home() {
    let mut rt = Runtime::new();
    rt.set_appl_ptr(40);
    let pa = rt.frame(PCM_MMAP_OFFSET_CONTROL).unwrap();
    // SAFETY: hosted control page address, owned by `rt` until release.
    let read = || unsafe { core::ptr::read_volatile((pa as *const u8).add(MC_APPL_PTR) as *const u64) };
    assert_eq!(read(), 40, "the page starts with the kernel's value");
    // SAFETY: same live hosted page; userspace stores appl_ptr here.
    unsafe { core::ptr::write_volatile((pa as *mut u8).add(MC_APPL_PTR) as *mut u64, 99) };
    assert_eq!(rt.appl_ptr(), 99);
    rt.reset_ptrs();
    assert_eq!(read(), 0);
    rt.set_state(STATE_PREPARED);
    rt.release();
}
