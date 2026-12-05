// Provenance: ALSA playback transfer and drain. A blocking write that finds
// the ring full sleeps until a period interrupt frees min(remaining,
// avail_min) frames, then copies into the ring at appl_ptr modulo the buffer;
// a nonblocking one is EAGAIN. WRITEI returns 0 and reports frames through
// the result word. A period update that finds avail >= stop_threshold stops
// the stream in XRUN: writes, HWSYNC and DELAY then fail EPIPE, poll reports
// an error, the XRUN ioctl is a no-op, and PREPARE recovers. DRAIN keeps the
// stream running until the ring is empty, then leaves it SETUP; a drain no
// interrupt advances fails EIO and stops the stream.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use alloc::vec::Vec;
use sync::{Spinlock, TaskList as L};

use super::*;
use crate::{cancel_card_reservation, ops, reserve_card};
use crate::pcm::{handle, poll_mask};

const PERIOD: u64 = 512;
const BUFFER: u64 = 1024;
const FB: u64 = 4;
const PERIOD_NS: u64 = PERIOD * 1_000_000_000 / 44_100;

static POS: AtomicU64 = AtomicU64::new(0);
static NOW: AtomicU64 = AtomicU64::new(0);
static OWNER: AtomicU32 = AtomicU32::new(0);
static STOPS: AtomicU32 = AtomicU32::new(0);
static HOOK_RUNS: AtomicU32 = AtomicU32::new(0);
static COPIES: Spinlock<Vec<(u64, usize)>, L> = Spinlock::new(Vec::new());

fn key(raw: u32) -> crate::SoundOwnerKey { crate::SoundOwnerKey::from_raw(raw).unwrap() }
fn cfg(_o: crate::SoundOwnerKey) -> Option<(u32, u32, u32, u32)> { Some((0, 0, 0, 0)) }
fn caps(_o: crate::SoundOwnerKey) -> ops::Caps { Some((0, 0, 1, 2)) }
fn period(_o: crate::SoundOwnerKey) -> usize { 2048 }
fn hw_params(_o: crate::SoundOwnerKey, _f: u32, _r: u32, _c: u8, _p: u32, _b: u32) -> bool { true }
fn ident(_o: crate::SoundOwnerKey) -> crate::CardIdentity {
    crate::CardIdentity::new(b"t", b"t", b"T", b"T", b"T", b"T", b"T")
}
fn limits(_o: crate::SoundOwnerKey) -> ops::HwLimits { ops::HwLimits::new(4096, 16384, 1) }
fn info(_o: crate::SoundOwnerKey) -> u32 { 0 }
fn pause(_o: crate::SoundOwnerKey, _p: bool) -> bool { true }
fn yes(_o: crate::SoundOwnerKey) -> bool { true }
fn trigger(_o: crate::SoundOwnerKey, start: bool) -> bool { if !start { STOPS.fetch_add(1, Ordering::AcqRel); } true }
fn pointer(_o: crate::SoundOwnerKey) -> Option<u64> { Some(POS.load(Ordering::Acquire)) }
fn copy(_o: crate::SoundOwnerKey, off: u64, b: &[u8]) -> bool { COPIES.lock().push((off, b.len())); true }
fn recv(_o: crate::SoundOwnerKey, b: &mut [u8]) -> usize { b.len() }

static OPS: ops::SoundOps = ops::SoundOps {
    identity: ident, config: cfg, pcm_caps: caps, cap_caps: caps, hw_limits: limits, info_flags: info,
    period_bytes: period, pcm_hw_params: hw_params, pcm_prepare: yes, pcm_trigger: trigger, pcm_pause: pause,
    pcm_drain: yes, pcm_pointer: pointer, pcm_hw_free: yes, pcm_copy: copy, cap_hw_params: hw_params,
    cap_prepare: yes, cap_trigger: trigger, cap_pointer: pointer, cap_hw_free: yes, pcm_recv: recv,
};

/// One period of the fake hardware plays and its interrupt reports it.
fn one_period() {
    HOOK_RUNS.fetch_add(1, Ordering::AcqRel);
    let now = NOW.fetch_add(PERIOD_NS, Ordering::AcqRel) + PERIOD_NS;
    crate::pcm_time::set_test_clock(TSTAMP_TYPE_MONOTONIC, now);
    POS.store((POS.load(Ordering::Acquire) + PERIOD) % BUFFER, Ordering::Release);
    crate::period_elapsed(key(OWNER.load(Ordering::Acquire)), 0, false);
}

/// A sleep nothing wakes: the hardware has stalled.
fn stalled() { HOOK_RUNS.fetch_add(1, Ordering::AcqRel); }

fn install(raw: u32) -> crate::SoundOwnerKey {
    let owner = key(raw);
    crate::pcm::unregister_card(owner);
    let _ = ops::clear(owner);
    let _ = cancel_card_reservation(owner);
    assert!(reserve_card(owner));
    assert!(ops::register(owner, &OPS));
    crate::pcm::register_card(owner);
    OWNER.store(raw, Ordering::Release);
    POS.store(0, Ordering::Release);
    NOW.store(0, Ordering::Release);
    STOPS.store(0, Ordering::Release);
    HOOK_RUNS.store(0, Ordering::Release);
    COPIES.lock().clear();
    crate::pcm_time::set_test_clock(TSTAMP_TYPE_MONOTONIC, 0);
    owner
}

fn remove(owner: crate::SoundOwnerKey) {
    crate::pcm_sleep::set_hook(None);
    crate::pcm::unregister_card(owner);
    let _ = ops::clear(owner);
    let _ = cancel_card_reservation(owner);
}

fn state(owner: crate::SoundOwnerKey) -> u32 { with(owner, 0, |p| p.rt.state()).unwrap() }

fn writei(owner: crate::SoundOwnerKey, frames: u64) -> (i64, u64) {
    let data = alloc::vec![0x5au8; (frames * FB) as usize];
    let mut xf = [0u8; XFERI_SIZE];
    xf[XFERI_BUF..XFERI_BUF + 8].copy_from_slice(&(data.as_ptr() as u64).to_le_bytes());
    xf[XFERI_FRAMES..XFERI_FRAMES + 8].copy_from_slice(&frames.to_le_bytes());
    let rc = handle(owner, 0, 0, PCM_WRITEI, xf.as_mut_ptr() as u64);
    (rc, u64::from_le_bytes(xf[XFERI_RESULT..XFERI_RESULT + 8].try_into().unwrap()))
}

/// HW_PARAMS's outcome without the refinement: the default geometry, SETUP.
fn setup(owner: crate::SoundOwnerKey) { with(owner, 0, |p| p.rt.set_state(STATE_SETUP)); }

fn fill_and_start(owner: crate::SoundOwnerKey) {
    setup(owner);
    assert_eq!(handle(owner, 0, 0, PCM_PREPARE, 0), 0);
    assert_eq!(writei(owner, BUFFER), (0, BUFFER), "a prepared ring takes a whole buffer and auto-starts");
    assert_eq!(state(owner), STATE_RUNNING);
}

#[test]
fn a_full_ring_sleeps_until_period_interrupts_free_room() {
    let _guard = crate::tests::test_guard();
    let owner = install(0x6101);
    fill_and_start(owner);
    crate::pcm_sleep::set_hook(Some(one_period));
    assert_eq!(writei(owner, 3 * PERIOD), (0, 3 * PERIOD));
    assert_eq!(HOOK_RUNS.load(Ordering::Acquire), 3, "one period wakeup per period of room");
    let offs: Vec<u64> = COPIES.lock().iter().map(|c| c.0).collect();
    assert_eq!(offs, [0, 0, PERIOD * FB, 0], "copies land at appl_ptr modulo the ring");
    assert_eq!(state(owner), STATE_RUNNING);
    remove(owner);
}

#[test]
fn a_nonblocking_write_on_a_full_ring_is_eagain() {
    let _guard = crate::tests::test_guard();
    let owner = install(0x6102);
    fill_and_start(owner);
    crate::pcm_sleep::set_hook(Some(one_period));
    let r = write(owner, 0, &[0u8; 16][..], 4, true);
    assert_eq!(r, Err(XferErr::Errno(Errno::Eagain)));
    assert_eq!(HOOK_RUNS.load(Ordering::Acquire), 0, "a nonblocking writer never sleeps");
    remove(owner);
}

#[test]
fn an_underrun_stops_the_stream_in_xrun_and_prepare_recovers() {
    let _guard = crate::tests::test_guard();
    let owner = install(0x6103);
    fill_and_start(owner);
    one_period();
    assert_eq!(state(owner), STATE_RUNNING);
    one_period();
    assert_eq!(state(owner), STATE_XRUN, "the whole ring played with nothing queued");
    assert_eq!(STOPS.load(Ordering::Acquire), 1, "XRUN stops the hardware once");
    let epipe = -(Errno::Epipe.as_i32() as i64);
    assert_eq!(writei(owner, 4), (epipe, epipe as u64));
    assert_eq!(handle(owner, 0, 0, PCM_HWSYNC, 0), epipe);
    let mut delay = 0u64;
    assert_eq!(handle(owner, 0, 0, PCM_DELAY, &mut delay as *mut u64 as u64), epipe);
    assert_ne!(poll_mask(owner, 0) & vfs::POLL_ERR, 0);
    assert_eq!(handle(owner, 0, 0, PCM_XRUN, 0), 0, "XRUN in XRUN is a no-op");
    assert_eq!(handle(owner, 0, 0, PCM_PREPARE, 0), 0);
    assert_eq!(state(owner), STATE_PREPARED);
    remove(owner);
}

#[test]
fn a_stop_threshold_at_the_boundary_never_overruns() {
    let _guard = crate::tests::test_guard();
    let owner = install(0x6104);
    fill_and_start(owner);
    let mut sw = [0u8; SW_PARAMS_SIZE];
    sw[SWP_AVAIL_MIN..SWP_AVAIL_MIN + 8].copy_from_slice(&PERIOD.to_le_bytes());
    sw[SWP_START_THRESHOLD..SWP_START_THRESHOLD + 8].copy_from_slice(&1u64.to_le_bytes());
    sw[SWP_STOP_THRESHOLD..SWP_STOP_THRESHOLD + 8].copy_from_slice(&crate::runtime::BOUNDARY.to_le_bytes());
    assert_eq!(handle(owner, 0, 0, PCM_SW_PARAMS, sw.as_mut_ptr() as u64), 0);
    for _ in 0..4 { one_period(); }
    assert_eq!(state(owner), STATE_RUNNING);
    assert_eq!(STOPS.load(Ordering::Acquire), 0);
    remove(owner);
}

#[test]
fn sw_params_validates_before_applying() {
    let _guard = crate::tests::test_guard();
    let owner = install(0x6105);
    let mut sw = [0u8; SW_PARAMS_SIZE];
    let ebadfd = -(Errno::Ebadfd.as_i32() as i64);
    assert_eq!(handle(owner, 0, 0, PCM_SW_PARAMS, sw.as_mut_ptr() as u64), ebadfd, "an unconfigured stream");
    assert_eq!(handle(owner, 0, 0, PCM_PREPARE, 0), ebadfd, "PREPARE needs HW_PARAMS first");
    setup(owner);
    let einval = -(Errno::Einval.as_i32() as i64);
    assert_eq!(handle(owner, 0, 0, PCM_SW_PARAMS, sw.as_mut_ptr() as u64), einval, "avail_min 0");
    remove(owner);
}

#[test]
fn drain_sleeps_until_the_ring_is_empty_then_is_setup() {
    let _guard = crate::tests::test_guard();
    let owner = install(0x6106);
    fill_and_start(owner);
    crate::pcm_sleep::set_hook(Some(one_period));
    assert_eq!(handle(owner, 0, 0, PCM_DRAIN, 0), 0);
    assert_eq!(state(owner), STATE_SETUP);
    assert_eq!(HOOK_RUNS.load(Ordering::Acquire), 2, "two periods were queued");
    assert_eq!(STOPS.load(Ordering::Acquire), 1, "drain completion stops the hardware");
    remove(owner);
}

#[test]
fn a_drain_no_interrupt_advances_is_eio_and_stops() {
    let _guard = crate::tests::test_guard();
    let owner = install(0x6107);
    fill_and_start(owner);
    crate::pcm_sleep::set_hook(Some(stalled));
    assert_eq!(handle(owner, 0, 0, PCM_DRAIN, 0), -(Errno::Eio.as_i32() as i64));
    assert_eq!(state(owner), STATE_SETUP);
    assert_eq!(STOPS.load(Ordering::Acquire), 1);
    remove(owner);
}

#[test]
fn a_nonblocking_drain_starts_draining_and_is_eagain() {
    let _guard = crate::tests::test_guard();
    let owner = install(0x6108);
    fill_and_start(owner);
    assert_eq!(drain(owner, 0, true), Err(XferErr::Errno(Errno::Eagain)));
    assert_eq!(state(owner), STATE_DRAINING);
    one_period();
    one_period();
    assert_eq!(state(owner), STATE_SETUP, "the period updates finish the drain");
    remove(owner);
}

#[test]
fn transfers_outside_a_configured_stream_are_ebadfd() {
    let _guard = crate::tests::test_guard();
    let owner = install(0x6109);
    let ebadfd = -(Errno::Ebadfd.as_i32() as i64);
    assert_eq!(writei(owner, 4).0, ebadfd, "OPEN");
    with(owner, 0, |p| p.rt.set_state(STATE_SETUP));
    assert_eq!(writei(owner, 4).0, ebadfd, "SETUP");
    assert_eq!(handle(owner, 0, 0, PCM_XRUN, 0), ebadfd, "XRUN needs a running stream");
    assert_eq!(handle(owner, 0, 0, PCM_HWSYNC, 0), ebadfd);
    remove(owner);
}
