//! Vblank counter, flip-event contents and vblank ioctl contracts (`47§11`).

extern crate alloc;

use alloc::sync::Arc;
use sched::deadline::clock::{now_ns, set_now_ns};

use super::clock::{framedur_ns, passed, widen_32_to_64, Clock};
use super::state::Kind;
use super::{begin_commit, deliver_due, finish_commit, ioctl, scanout_changed, PRIMARY_PIPE};
use crate::*;

const T0: u64 = 1_000_000_000_000;
const TOKEN: u64 = 0x7e57_0001;

struct Panel;

impl DrmDriver for Panel {
    fn name(&self) -> &'static str { "panel" }
    fn version(&self) -> (u32, u32, u32) { (1, 0, 0) }
    fn date(&self) -> &'static str { "20261206" }
    fn desc(&self) -> &'static str { "vblank test" }
    fn unique(&self) -> &str { "panel" }
    fn resource_counts(&self) -> (u32, u32, u32, u32) { (0, 1, 1, 1) }
    fn dim_bounds(&self) -> (u32, u32, u32, u32) { (1920, 1920, 1080, 1080) }
    fn cap(&self, cap: u64) -> u64 { crate::default_cap(cap) }
    fn crtc_ids(&self) -> alloc::vec::Vec<u32> { alloc::vec![crtc_id_for(0)] }
    fn connector_ids(&self) -> alloc::vec::Vec<u32> { alloc::vec![connector_id_for(0)] }
    fn encoder_ids(&self) -> alloc::vec::Vec<u32> { alloc::vec![encoder_id_for(0)] }
    fn plane_ids(&self) -> alloc::vec::Vec<u32> { alloc::vec![plane_id_for(0)] }
    fn mode_for(&self, _idx: usize) -> DrmModeModeinfo { mode_from_rect(1920, 1080) }
    fn mode_valid(&self, _idx: usize, _mode: &DrmModeModeinfo) -> bool { true }
    fn connector_info(&self, _idx: usize) -> Option<ConnectorInfo> { None }
    fn crtc_info(&self, idx: usize) -> Option<CrtcInfo> {
        (idx == 0).then_some(CrtcInfo { mode_valid: 1, fb_id: 0, x: 0, y: 0, gamma_size: 0, mode: mode_from_rect(1920, 1080) })
    }
    fn encoder_info(&self, _idx: usize) -> Option<EncoderInfo> { None }
    fn plane_info(&self, _idx: usize) -> Option<PlaneInfo> { None }
}

/// A registered 1920x1080@60 card whose primary CRTC turned on at `T0`.
fn setup() -> (u32, Arc<dyn DrmDriver>, u64) {
    crate::registry::clear_cards_for_tests();
    crate::node::unregister_all();
    let d: Arc<dyn DrmDriver> = Arc::new(Panel);
    let card = crate::register(d.clone());
    crate::crtc::clear_card_state(card);
    set_now_ns(T0);
    crate::crtc::set_current_fb_for_tests(card, 5);
    (card, d, framedur_ns(&mode_from_rect(1920, 1080)))
}

fn teardown(card: u32) {
    crate::crtc::clear_card_state(card);
    assert!(crate::unregister(card));
}

fn drain(card: u32) -> alloc::vec::Vec<u8> {
    let mut buf = alloc::vec![0u8; 4096];
    let n = crate::crtc::drain_events(card, TOKEN, &mut buf);
    buf.truncate(n);
    buf
}

fn u32_at(b: &[u8], off: usize) -> u32 { u32::from_le_bytes(b[off..off + 4].try_into().unwrap()) }
fn u64_at(b: &[u8], off: usize) -> u64 { u64::from_le_bytes(b[off..off + 8].try_into().unwrap()) }

fn call<T: Copy>(card: u32, d: &Arc<dyn DrmDriver>, req: u64, v: &mut T) -> i64 {
    ioctl(card, Some(d), TOKEN, req, v as *mut T as u64)
}

fn neg(e: syscall::errno::Errno) -> i64 { -(e.as_i32() as i64) }

#[test]
fn frame_duration_follows_the_mode_timing() {
    let fd = framedur_ns(&mode_from_rect(1920, 1080));
    assert!((16_660_000..16_670_000).contains(&fd), "60 Hz frame is ~16.67 ms, got {fd}");
    let mut m = mode_from_rect(1920, 1080);
    m.flags |= DRM_MODE_FLAG_INTERLACE;
    assert_eq!(framedur_ns(&m), fd / 2);
    m.clock = 0;
    assert_eq!(framedur_ns(&m), 0);
}

#[test]
fn counter_ticks_per_frame_bumps_on_enable_and_freezes_on_disable() {
    let mut c = Clock::default();
    c.on(100, 10);
    assert_eq!(c.count_and_time(100), (1, 100));
    assert_eq!(c.count_and_time(129), (3, 120));
    c.off(135);
    assert_eq!(c.count_and_time(500), (4, 130));
    c.on(500, 10);
    assert_eq!(c.count_and_time(500), (5, 500), "re-enable never repeats a count");
}

#[test]
fn passed_window_and_32_bit_widening() {
    assert!(passed(10, 10) && passed(11, 10) && !passed(9, 10));
    assert!(!passed(0, (1 << 23) + 1), "a target further behind than the window never counts as reached");
    assert_eq!(widen_32_to_64(5, 0x1_0000_0003), 0x1_0000_0005);
    assert_eq!(widen_32_to_64(0xffff_fffe, 0x1_0000_0001), 0xffff_fffe);
}

/// KI-1845: a flip event is held until the next vblank and then carries that
/// vblank's CLOCK_MONOTONIC timestamp and count — never zeros.
#[test]
fn flip_event_arrives_at_next_vblank_with_its_count_and_timestamp() {
    let _g = crate::TEST_LOCK.lock();
    let (card, _d, fd) = setup();
    set_now_ns(T0 + fd / 3);
    let crtc = crtc_id_for(0);
    finish_commit(card, PRIMARY_PIPE, TOKEN, Some(Kind::Flip { crtc_id: crtc, user_data: 0xabc }), true);
    assert!(drain(card).is_empty(), "flip completes at the next vblank, not at commit");
    assert_eq!(deliver_due(now_ns()), Some(T0 + fd));
    set_now_ns(T0 + fd + 1_000);
    assert_eq!(deliver_due(now_ns()), None);
    let ev = drain(card);
    assert_eq!(ev.len(), 32);
    assert_eq!(u32_at(&ev, 0), DRM_EVENT_FLIP_COMPLETE);
    assert_eq!(u64_at(&ev, 8), 0xabc);
    let vbl = T0 + fd;
    assert_eq!(u32_at(&ev, 16) as u64, vbl / 1_000_000_000);
    assert_eq!(u32_at(&ev, 20) as u64, (vbl % 1_000_000_000) / 1_000);
    assert_eq!(u32_at(&ev, 24), 2, "enable made count 1; the next vblank is 2");
    assert_eq!(u32_at(&ev, 28), crtc);
    teardown(card);
}

#[test]
fn nonblocking_commit_is_busy_until_the_previous_flip_completes() {
    let _g = crate::TEST_LOCK.lock();
    let (card, _d, fd) = setup();
    finish_commit(card, PRIMARY_PIPE, TOKEN, None, true);
    assert_eq!(begin_commit(card, PRIMARY_PIPE, true), Err(syscall::errno::Errno::Ebusy));
    set_now_ns(T0 + fd);
    assert_eq!(begin_commit(card, PRIMARY_PIPE, true), Ok(()));
    // A blocking commit waits for the previous flip instead of failing.
    finish_commit(card, PRIMARY_PIPE, TOKEN, None, true);
    assert_eq!(begin_commit(card, PRIMARY_PIPE, false), Ok(()));
    assert_eq!(now_ns(), T0 + 2 * fd);
    teardown(card);
}

#[test]
fn crtc_off_sends_armed_events_with_the_frozen_count() {
    let _g = crate::TEST_LOCK.lock();
    let (card, _d, fd) = setup();
    set_now_ns(T0 + fd + 5);
    finish_commit(card, PRIMARY_PIPE, TOKEN, Some(Kind::Flip { crtc_id: crtc_id_for(0), user_data: 1 }), true);
    scanout_changed(card, 5, 0);
    let ev = drain(card);
    assert_eq!(ev.len(), 32);
    assert_eq!(u32_at(&ev, 24), 2);
    // With the CRTC off a commit completes at once, with the frozen count.
    finish_commit(card, PRIMARY_PIPE, TOKEN, Some(Kind::Flip { crtc_id: crtc_id_for(0), user_data: 2 }), true);
    assert_eq!(u32_at(&drain(card), 24), 2);
    teardown(card);
}

#[test]
fn closing_file_drops_its_armed_events() {
    let _g = crate::TEST_LOCK.lock();
    let (card, _d, fd) = setup();
    finish_commit(card, PRIMARY_PIPE, TOKEN, Some(Kind::Flip { crtc_id: crtc_id_for(0), user_data: 1 }), true);
    crate::crtc::clear_file_events(card, TOKEN);
    set_now_ns(T0 + 2 * fd);
    deliver_due(now_ns());
    assert!(drain(card).is_empty());
    teardown(card);
}

#[test]
fn wait_vblank_relative_blocks_to_the_target_and_rewrites_the_request() {
    let _g = crate::TEST_LOCK.lock();
    let (card, d, fd) = setup();
    let mut w = DrmWaitVblank { ty: DRM_VBLANK_RELATIVE, sequence: 2, word2: 0, word3: 0 };
    assert_eq!(call(card, &d, DRM_IOCTL_WAIT_VBLANK, &mut w), 0);
    assert_eq!(now_ns(), T0 + 2 * fd);
    assert_eq!(w.sequence, 3);
    assert_eq!(w.ty, DRM_VBLANK_ABSOLUTE, "relative request is rewritten absolute");
    assert_eq!(w.word2, (T0 + 2 * fd) / 1_000_000_000);
    assert_eq!(w.word3, ((T0 + 2 * fd) % 1_000_000_000) / 1_000);
    // A query (relative 0) answers the current count without waiting.
    let mut q = DrmWaitVblank { ty: DRM_VBLANK_RELATIVE, ..Default::default() };
    assert_eq!(call(card, &d, DRM_IOCTL_WAIT_VBLANK, &mut q), 0);
    assert_eq!((q.sequence, now_ns()), (3, T0 + 2 * fd));
    teardown(card);
}

#[test]
fn wait_vblank_event_and_nextonmiss() {
    let _g = crate::TEST_LOCK.lock();
    let (card, d, fd) = setup();
    set_now_ns(T0 + 3 * fd + 7);
    // Absolute target 2 already passed; NEXTONMISS moves it to count+1 = 5.
    let mut w = DrmWaitVblank { ty: DRM_VBLANK_EVENT | DRM_VBLANK_NEXTONMISS, sequence: 2, word2: 0x51, word3: 0 };
    assert_eq!(call(card, &d, DRM_IOCTL_WAIT_VBLANK, &mut w), 0);
    assert_eq!(w.sequence, 5);
    assert_eq!(w.ty, DRM_VBLANK_EVENT);
    assert!(drain(card).is_empty());
    set_now_ns(T0 + 4 * fd);
    deliver_due(now_ns());
    let ev = drain(card);
    assert_eq!((u32_at(&ev, 0), u64_at(&ev, 8), u32_at(&ev, 24)), (DRM_EVENT_VBLANK, 0x51, 5));
    // A passed absolute target without NEXTONMISS sends at once with the current count.
    let mut p = DrmWaitVblank { ty: DRM_VBLANK_EVENT, sequence: 1, word2: 0x52, word3: 0 };
    assert_eq!(call(card, &d, DRM_IOCTL_WAIT_VBLANK, &mut p), 0);
    assert_eq!(p.sequence, 5);
    assert_eq!(u32_at(&drain(card), 24), 5);
    teardown(card);
}

#[test]
fn wait_vblank_rejections() {
    let _g = crate::TEST_LOCK.lock();
    let (card, d, _fd) = setup();
    let einval = neg(syscall::errno::Errno::Einval);
    for ty in [DRM_VBLANK_SIGNAL, 0x8000_0000, DRM_VBLANK_SECONDARY, 2 << DRM_VBLANK_HIGH_CRTC_SHIFT] {
        let mut w = DrmWaitVblank { ty, ..Default::default() };
        assert_eq!(call(card, &d, DRM_IOCTL_WAIT_VBLANK, &mut w), einval, "type {ty:#x}");
    }
    assert_eq!(ioctl(card, None, TOKEN, DRM_IOCTL_WAIT_VBLANK, 0), neg(syscall::errno::Errno::Eopnotsupp));
    scanout_changed(card, 5, 0);
    let mut w = DrmWaitVblank { ty: DRM_VBLANK_RELATIVE, sequence: 1, ..Default::default() };
    assert_eq!(call(card, &d, DRM_IOCTL_WAIT_VBLANK, &mut w), einval, "no vblank on a disabled CRTC");
    teardown(card);
}

#[test]
fn crtc_get_and_queue_sequence() {
    let _g = crate::TEST_LOCK.lock();
    let (card, d, fd) = setup();
    set_now_ns(T0 + fd + 3);
    let mut g = DrmCrtcGetSequence { crtc_id: crtc_id_for(0), ..Default::default() };
    assert_eq!(call(card, &d, DRM_IOCTL_CRTC_GET_SEQUENCE, &mut g), 0);
    assert_eq!((g.active, g.sequence, g.sequence_ns), (1, 2, (T0 + fd) as i64));
    let mut bad = DrmCrtcGetSequence { crtc_id: 0xdead, ..Default::default() };
    assert_eq!(call(card, &d, DRM_IOCTL_CRTC_GET_SEQUENCE, &mut bad), neg(syscall::errno::Errno::Enoent));
    let mut f = DrmCrtcQueueSequence { crtc_id: crtc_id_for(0), flags: 4, ..Default::default() };
    assert_eq!(call(card, &d, DRM_IOCTL_CRTC_QUEUE_SEQUENCE, &mut f), neg(syscall::errno::Errno::Einval));
    let mut q = DrmCrtcQueueSequence { crtc_id: crtc_id_for(0), flags: DRM_CRTC_SEQUENCE_RELATIVE, sequence: 2, user_data: 0x99 };
    assert_eq!(call(card, &d, DRM_IOCTL_CRTC_QUEUE_SEQUENCE, &mut q), 0);
    assert_eq!(q.sequence, 4);
    set_now_ns(T0 + 3 * fd);
    deliver_due(now_ns());
    let ev = drain(card);
    assert_eq!((u32_at(&ev, 0), u64_at(&ev, 8), u64_at(&ev, 16), u64_at(&ev, 24)),
               (DRM_EVENT_CRTC_SEQUENCE, 0x99, T0 + 3 * fd, 4));
    teardown(card);
}

#[test]
fn event_space_is_bounded_per_file() {
    let _g = crate::TEST_LOCK.lock();
    let (card, d, _fd) = setup();
    let cap = DRM_FILE_EVENT_SPACE / 32;
    for i in 0..cap {
        let mut q = DrmCrtcQueueSequence { crtc_id: crtc_id_for(0), flags: DRM_CRTC_SEQUENCE_RELATIVE, sequence: 100, user_data: i as u64 };
        assert_eq!(call(card, &d, DRM_IOCTL_CRTC_QUEUE_SEQUENCE, &mut q), 0);
    }
    let mut q = DrmCrtcQueueSequence { crtc_id: crtc_id_for(0), flags: DRM_CRTC_SEQUENCE_RELATIVE, sequence: 100, user_data: 0 };
    assert_eq!(call(card, &d, DRM_IOCTL_CRTC_QUEUE_SEQUENCE, &mut q), neg(syscall::errno::Errno::Enomem));
    assert_eq!(super::reserve_event(card, TOKEN), Err(syscall::errno::Errno::Enomem));
    teardown(card);
}
