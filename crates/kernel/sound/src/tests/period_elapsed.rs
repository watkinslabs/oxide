//! A card driver's period-elapsed notification as the ALSA core handles it:
//! the core re-reads the in-ring position, counts the lap a position query
//! alone cannot see, publishes `hw_ptr`, and wakes the descriptor's pollers,
//! whose readiness follows `avail` against `avail_min`.

use core::sync::atomic::{AtomicU64, Ordering};

use super::*;

static POS: AtomicU64 = AtomicU64::new(0);
fn pointer(_owner: crate::SoundOwnerKey) -> Option<u64> { Some(POS.load(Ordering::Acquire)) }

static OPS: ops::SoundOps = ops::SoundOps {
    identity: ident, hw_limits: limits, info_flags, pcm_pause: pause, pcm_drain: yes, pcm_pointer: pointer, cap_pointer: pointer,
    config: cfg, pcm_caps: caps, cap_caps: caps, period_bytes: period,
    pcm_hw_params: hw_params, pcm_prepare: yes, pcm_trigger: trigger, pcm_hw_free: yes, pcm_copy: copy,
    cap_hw_params: hw_params, cap_prepare: yes, cap_trigger: trigger, cap_hw_free: yes, pcm_recv: recv,
};

/// Default substream geometry: 1024-frame ring of 512-frame periods at 44.1 kHz.
const PERIOD: u64 = 512;
const BUFFER: u64 = 1024;
const PERIOD_NS: u64 = PERIOD * 1_000_000_000 / 44_100;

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

fn at(ns: u64) { crate::pcm_time::set_test_clock(uapi::TSTAMP_TYPE_MONOTONIC, ns); }

fn hw_ptr(owner: crate::SoundOwnerKey, capture_side: bool) -> u64 {
    let mut st = [0u8; uapi::STATUS_SIZE];
    let arg = st.as_mut_ptr() as u64;
    let rc = if capture_side { capture::handle(owner, 0, 0, uapi::PCM_STATUS, arg) } else { pcm::handle(owner, 0, 0, uapi::PCM_STATUS, arg) };
    assert_eq!(rc, 0);
    get_u64(&st, uapi::ST_HW_PTR)
}

fn start(owner: crate::SoundOwnerKey, capture_side: bool) {
    POS.store(0, Ordering::Release);
    at(0);
    let h = if capture_side { capture::handle } else { pcm::handle };
    if !capture_side { pcm::test_setup(owner, 0); }
    assert_eq!(h(owner, 0, 0, uapi::PCM_PREPARE, 0), 0);
    if !capture_side {
        // These cases watch the pointer on an unfed ring, which would
        // otherwise overrun into XRUN at the first full ring of free space.
        let mut sw = [0u8; uapi::SW_PARAMS_SIZE];
        put_u64(&mut sw, uapi::SWP_AVAIL_MIN, 1);
        put_u64(&mut sw, uapi::SWP_STOP_THRESHOLD, crate::runtime::BOUNDARY);
        assert_eq!(pcm::handle(owner, 0, 0, uapi::PCM_SW_PARAMS, sw.as_mut_ptr() as u64), 0);
    }
    assert_eq!(h(owner, 0, 0, uapi::PCM_START, 0), 0);
}

#[test]
fn every_period_interrupt_advances_hw_ptr_across_laps() {
    let _guard = test_guard();
    let owner = key(0x61);
    install(owner);
    for capture_side in [false, true] {
        start(owner, capture_side);
        for step in 1..=6u64 {
            at(step * PERIOD_NS);
            POS.store((step * PERIOD) % BUFFER, Ordering::Release);
            crate::period_elapsed(owner, 0, capture_side);
            assert_eq!(hw_ptr(owner, capture_side), step * PERIOD, "step {step}");
        }
    }
    remove(owner);
}

#[test]
fn a_ring_lap_between_interrupts_is_counted_by_the_period_update_only() {
    let _guard = test_guard();
    let owner = key(0x62);
    install(owner);
    start(owner, false);
    at(PERIOD_NS);
    POS.store(PERIOD, Ordering::Release);
    crate::period_elapsed(owner, 0, false);
    assert_eq!(hw_ptr(owner, false), PERIOD);
    // A full ring later the hardware is back at the same position: only the
    // period interrupt that fires there can tell a lap from no motion.
    at(PERIOD_NS + BUFFER * 1_000_000_000 / 44_100);
    crate::period_elapsed(owner, 0, false);
    assert_eq!(hw_ptr(owner, false), PERIOD + BUFFER);
    remove(owner);
}

#[test]
fn period_elapsed_wakes_pollers_and_poll_follows_avail_min() {
    let _guard = test_guard();
    let owner = key(0x63);
    install(owner);
    let inode = crate::device::make_snd_inode(owner, 0, crate::device::MINOR_PCM_P);
    let subs = inode.poll_subscribers().expect("pcm nodes carry poll subscribers");
    let ok = vfs::POLL_OUT | vfs::POLL_WRNORM;
    assert_eq!(pcm::poll_mask(owner, 0), ok | vfs::POLL_ERR, "an unprepared stream cannot transfer");

    start(owner, false);
    let mut sw = [0u8; uapi::SW_PARAMS_SIZE];
    put_u64(&mut sw, uapi::SWP_AVAIL_MIN, PERIOD);
    put_u64(&mut sw, uapi::SWP_STOP_THRESHOLD, crate::runtime::BOUNDARY);
    assert_eq!(pcm::handle(owner, 0, 0, uapi::PCM_SW_PARAMS, sw.as_mut_ptr() as u64), 0);
    let mut sync = [0u8; uapi::SYNC_PTR_SIZE];
    put_u64(&mut sync, uapi::SP_CONTROL_APPL_PTR, BUFFER);
    put_u64(&mut sync, uapi::SP_CONTROL_AVAIL_MIN, PERIOD);
    assert_eq!(pcm::handle(owner, 0, 0, uapi::PCM_SYNC_PTR, sync.as_mut_ptr() as u64), 0);
    assert_eq!(pcm::poll_mask(owner, 0), 0, "a full ring is not writable");

    let before = subs.generation();
    at(PERIOD_NS);
    POS.store(PERIOD, Ordering::Release);
    crate::period_elapsed(owner, 0, false);
    assert!(subs.generation() > before, "the period wakes the descriptor's pollers");
    assert_eq!(pcm::poll_mask(owner, 0), ok, "one free period satisfies avail_min");
    drop(inode);
    remove(owner);
}
