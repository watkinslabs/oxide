//! The mmapped status/control pages as alsa-lib reads and writes them: the
//! `snd_pcm_mmap_status` / `snd_pcm_mmap_control` layouts, kept current on
//! every state change without a SYNC_PTR call.

use core::sync::atomic::{AtomicU64, Ordering};

use super::*;

static POINTER: AtomicU64 = AtomicU64::new(0);
fn pointer(_owner: crate::SoundOwnerKey) -> Option<u64> { Some(POINTER.load(Ordering::Acquire)) }

static OPS: ops::SoundOps = ops::SoundOps {
    identity: ident, hw_limits: limits, info_flags, pcm_pause: pause, pcm_drain: yes, pcm_pointer: pointer, cap_pointer: pointer,
    config: cfg, pcm_caps: caps, cap_caps: caps, period_bytes: period,
    pcm_hw_params: hw_params, pcm_prepare: yes, pcm_trigger: trigger, pcm_hw_free: yes, pcm_copy: copy,
    cap_hw_params: hw_params, cap_prepare: yes, cap_trigger: trigger, cap_hw_free: yes, pcm_recv: recv,
};

fn install(owner: crate::SoundOwnerKey) {
    let _ = pcm::unregister_card(owner);
    let _ = capture::unregister_card(owner);
    let _ = cancel_card_reservation(owner);
    let _ = ops::clear(owner);
    assert!(reserve_card(owner));
    assert!(ops::register(owner, &OPS));
    pcm::register_card(owner);
    capture::register_card(owner);
}

fn remove(owner: crate::SoundOwnerKey) {
    pcm::unregister_card(owner);
    capture::unregister_card(owner);
    let _ = ops::clear(owner);
    let _ = cancel_card_reservation(owner);
}

fn r32(pa: u64, off: usize) -> u32 {
    // SAFETY: hosted page address from mmap_frame, live until unregister.
    unsafe { core::ptr::read_volatile((pa as *const u8).add(off) as *const u32) }
}
fn r64(pa: u64, off: usize) -> u64 {
    // SAFETY: hosted page address from mmap_frame, live until unregister.
    unsafe { core::ptr::read_volatile((pa as *const u8).add(off) as *const u64) }
}
fn w64(pa: u64, off: usize, v: u64) {
    // SAFETY: hosted control page address from mmap_frame, live until unregister.
    unsafe { core::ptr::write_volatile((pa as *mut u8).add(off) as *mut u64, v) }
}

#[test]
fn playback_status_page_tracks_state_and_hw_ptr_and_control_page_owns_appl_ptr() {
    let _guard = test_guard();
    let owner = key(0x51);
    install(owner);
    POINTER.store(0, Ordering::Release);
    let status = pcm::mmap_frame(owner, 0, uapi::PCM_MMAP_OFFSET_STATUS).expect("status page");
    let control = pcm::mmap_frame(owner, 0, uapi::PCM_MMAP_OFFSET_CONTROL).expect("control page");
    assert_eq!(r32(status, uapi::MS_STATE), uapi::STATE_OPEN);

    pcm::test_setup(owner, 0);
    assert_eq!(pcm::handle(owner, 0, 0, uapi::PCM_PREPARE, 0), 0);
    assert_eq!(r32(status, uapi::MS_STATE), uapi::STATE_PREPARED, "PREPARE reaches the status page");

    // alsa-lib commits mmap writes by storing appl_ptr in the control page.
    w64(control, uapi::MC_APPL_PTR, 768);
    assert_eq!(pcm::handle(owner, 0, 0, uapi::PCM_START, 0), 0);
    assert_eq!(r32(status, uapi::MS_STATE), uapi::STATE_RUNNING, "START reaches the status page");

    POINTER.store(512, Ordering::Release);
    assert_eq!(pcm::handle(owner, 0, 0, uapi::PCM_HWSYNC, 0), 0);
    assert_eq!(r64(status, uapi::MS_HW_PTR), 512, "HWSYNC publishes hw_ptr at its mmap_status offset");

    let mut st = [0u8; uapi::STATUS_SIZE];
    assert_eq!(pcm::handle(owner, 0, 0, uapi::PCM_STATUS, st.as_mut_ptr() as u64), 0);
    assert_eq!(get_u64(&st, uapi::ST_APPL_PTR), 768, "the kernel reads appl_ptr from the control page");
    assert_eq!(get_u64(&st, uapi::ST_HW_PTR), 512);
    // 1024-frame buffer, 256 frames queued ahead of the hardware.
    assert_eq!(get_u64(&st, uapi::ST_AVAIL), 1024 - 256);
    let mut delay = 0u64;
    assert_eq!(pcm::handle(owner, 0, 0, uapi::PCM_DELAY, (&mut delay as *mut u64) as u64), 0);
    assert_eq!(delay, 256);

    assert_eq!(pcm::handle(owner, 0, 0, uapi::PCM_DROP, 0), 0);
    assert_eq!(r32(status, uapi::MS_STATE), uapi::STATE_SETUP, "DROP reaches the status page");
    assert_eq!(r64(control, uapi::MC_APPL_PTR), 0, "DROP resets appl_ptr where userspace reads it");
    remove(owner);
}

#[test]
fn capture_status_page_tracks_state_and_hw_ptr() {
    let _guard = test_guard();
    let owner = key(0x52);
    install(owner);
    POINTER.store(0, Ordering::Release);
    let status = capture::mmap_frame(owner, 0, uapi::PCM_MMAP_OFFSET_STATUS).expect("status page");
    let control = capture::mmap_frame(owner, 0, uapi::PCM_MMAP_OFFSET_CONTROL).expect("control page");
    assert_eq!(capture::handle(owner, 0, 0, uapi::PCM_PREPARE, 0), 0);
    assert_eq!(r32(status, uapi::MS_STATE), uapi::STATE_PREPARED);
    assert_eq!(capture::handle(owner, 0, 0, uapi::PCM_START, 0), 0);
    assert_eq!(r32(status, uapi::MS_STATE), uapi::STATE_RUNNING);
    POINTER.store(300, Ordering::Release);
    w64(control, uapi::MC_APPL_PTR, 100);
    let mut delay = 0u64;
    assert_eq!(capture::handle(owner, 0, 0, uapi::PCM_DELAY, (&mut delay as *mut u64) as u64), 0);
    assert_eq!(r64(status, uapi::MS_HW_PTR), 300);
    assert_eq!(delay, 200, "captured frames not yet read");
    remove(owner);
}

#[test]
fn sync_ptr_takes_the_callers_appl_ptr_unless_asked_to_report_it() {
    let _guard = test_guard();
    let owner = key(0x53);
    install(owner);
    POINTER.store(64, Ordering::Release);
    pcm::test_setup(owner, 0);
    assert_eq!(pcm::handle(owner, 0, 0, uapi::PCM_PREPARE, 0), 0);
    assert_eq!(pcm::handle(owner, 0, 0, uapi::PCM_START, 0), 0, "HWSYNC reads the position of a running stream");
    let mut sync = [0u8; uapi::SYNC_PTR_SIZE];
    put_u32(&mut sync, uapi::SP_FLAGS, uapi::SYNC_PTR_HWSYNC);
    put_u64(&mut sync, uapi::SP_CONTROL_APPL_PTR, 200);
    put_u64(&mut sync, uapi::SP_CONTROL_AVAIL_MIN, 32);
    assert_eq!(pcm::handle(owner, 0, 0, uapi::PCM_SYNC_PTR, sync.as_mut_ptr() as u64), 0);
    assert_eq!(get_u64(&sync, uapi::SP_STATUS_HW_PTR), 64);
    assert_eq!(get_u64(&sync, uapi::SP_CONTROL_APPL_PTR), 200);
    assert_eq!(get_u64(&sync, uapi::SP_CONTROL_AVAIL_MIN), 32);

    let mut query = [0u8; uapi::SYNC_PTR_SIZE];
    put_u32(&mut query, uapi::SP_FLAGS, uapi::SYNC_PTR_APPL | uapi::SYNC_PTR_AVAIL_MIN);
    assert_eq!(pcm::handle(owner, 0, 0, uapi::PCM_SYNC_PTR, query.as_mut_ptr() as u64), 0);
    assert_eq!(get_u64(&query, uapi::SP_CONTROL_APPL_PTR), 200, "APPL flag reports, never overwrites");
    assert_eq!(get_u64(&query, uapi::SP_CONTROL_AVAIL_MIN), 32);
    remove(owner);
}

/// A card that needs every application-pointer move (SYNC_APPLPTR) keeps
/// its status page mappable and refuses the control page, so alsa-lib
/// reports appl_ptr through SYNC_PTR, where the driver sees it.
#[test]
fn sync_applptr_cards_refuse_only_the_control_page() {
    let sync = uapi::PCM_INFO_MMAP | uapi::PCM_INFO_SYNC_APPLPTR;
    assert!(!crate::mmap::admits(uapi::PCM_MMAP_OFFSET_CONTROL, sync));
    assert!(!crate::mmap::admits(uapi::PCM_MMAP_OFFSET_CONTROL_OLD, sync));
    assert!(crate::mmap::admits(uapi::PCM_MMAP_OFFSET_STATUS, sync));
    assert!(crate::mmap::admits(uapi::PCM_MMAP_OFFSET_DATA, sync));
    assert!(crate::mmap::admits(uapi::PCM_MMAP_OFFSET_CONTROL, uapi::PCM_INFO_MMAP));
}
