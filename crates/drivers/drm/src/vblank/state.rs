//! Vblank state owner: one counter per (card, pipe), the last commit's
//! flip-done target, and events armed for a future vblank (`47§11`).
//!
//! Events are built here and handed to `crtc::send_event` (the per-file event
//! queue) after this lock is dropped. Every call takes `now` from the caller.

extern crate alloc;

use alloc::vec::Vec;
use sync::{Spinlock, TaskList as VblankLockClass};
use syscall::errno::Errno;

use super::clock::{arrival, passed, Clock};
use crate::crtc::QueuedEvent;
use crate::{DrmEvent, DrmEventCrtcSequence, DrmEventVblank, DRM_EVENT_CRTC_SEQUENCE,
            DRM_EVENT_FLIP_COMPLETE, DRM_EVENT_VBLANK, DRM_FILE_EVENT_SPACE};

const NS_PER_SEC: u64 = 1_000_000_000;
const NS_PER_US: u64 = 1_000;
const EVENT_BYTES: usize = 32;

/// What an armed event reports when its vblank arrives.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `DRM_EVENT_FLIP_COMPLETE` for a page flip / atomic commit.
    Flip { crtc_id: u32, user_data: u64 },
    /// `DRM_EVENT_VBLANK` for `WAIT_VBLANK | _DRM_VBLANK_EVENT`.
    Vblank { crtc_id: u32, user_data: u64 },
    /// `DRM_EVENT_CRTC_SEQUENCE` for `CRTC_QUEUE_SEQUENCE`.
    Seq { user_data: u64 },
}

#[derive(Copy, Clone)]
struct Crtc { card: u32, pipe: u32, clock: Clock, flip_target: u64 }

#[derive(Copy, Clone)]
struct Pending { card: u32, pipe: u32, token: u64, target: u64, kind: Kind }

struct State { crtcs: Vec<Crtc>, pending: Vec<Pending> }

static STATE: Spinlock<State, VblankLockClass> = Spinlock::new(State { crtcs: Vec::new(), pending: Vec::new() });

/// One event ready for a file: (card, token, record).
pub type Ready = (u32, u64, QueuedEvent);

/// Build the user record for `kind` at count `seq`, timestamp `user_ns`
/// (CLOCK_MONOTONIC). # C: O(1)
pub fn build(kind: Kind, seq: u64, user_ns: u64) -> QueuedEvent {
    let len = EVENT_BYTES as u32;
    let vbl = |ty: u32, crtc_id: u32, user_data: u64| DrmEventVblank {
        base: DrmEvent { ty, length: len }, user_data,
        tv_sec: (user_ns / NS_PER_SEC) as u32, tv_usec: ((user_ns % NS_PER_SEC) / NS_PER_US) as u32,
        sequence: seq as u32, crtc_id,
    };
    match kind {
        Kind::Flip { crtc_id, user_data } => QueuedEvent::Vblank(vbl(DRM_EVENT_FLIP_COMPLETE, crtc_id, user_data)),
        Kind::Vblank { crtc_id, user_data } => QueuedEvent::Vblank(vbl(DRM_EVENT_VBLANK, crtc_id, user_data)),
        Kind::Seq { user_data } => QueuedEvent::Seq(DrmEventCrtcSequence {
            base: DrmEvent { ty: DRM_EVENT_CRTC_SEQUENCE, length: len }, user_data,
            time_ns: user_ns as i64, sequence: seq,
        }),
    }
}

fn find(st: &mut State, card: u32, pipe: u32) -> &mut Crtc {
    let i = match st.crtcs.iter().position(|c| c.card == card && c.pipe == pipe) {
        Some(i) => i,
        None => { st.crtcs.push(Crtc { card, pipe, clock: Clock::default(), flip_target: 0 }); st.crtcs.len() - 1 }
    };
    &mut st.crtcs[i]
}

/// Current (count, timestamp, enabled) of a pipe. # C: O(crtcs)
pub fn count_and_time(card: u32, pipe: u32, now: u64) -> (u64, u64, bool) {
    let mut st = STATE.lock();
    let c = find(&mut st, card, pipe);
    let (seq, t) = c.clock.count_and_time(now);
    (seq, t, c.clock.enabled)
}

/// Instant the pipe's count reaches `req`, or `None` while its counter is off
/// or the target lies behind the count and never arrives. # C: O(crtcs)
pub fn arrival_of(card: u32, pipe: u32, req: u64, now: u64) -> Option<u64> {
    let st = STATE.lock();
    let c = st.crtcs.iter().find(|c| c.card == card && c.pipe == pipe)?;
    arrival(&c.clock, c.clock.count_and_time(now).0, req)
}

/// Flip-done target of the pipe's last commit (0 = none pending). # C: O(crtcs)
pub fn flip_target(card: u32, pipe: u32) -> u64 {
    STATE.lock().crtcs.iter().find(|c| c.card == card && c.pipe == pipe).map_or(0, |c| c.flip_target)
}

/// CRTC enabled: start its counter (Linux `drm_crtc_vblank_on`). # C: O(crtcs)
pub fn on(card: u32, pipe: u32, framedur_ns: u64, now: u64) {
    find(&mut STATE.lock(), card, pipe).clock.on(now, framedur_ns);
}

/// CRTC disabled: freeze its counter and send every event still armed on it
/// with the frozen count (Linux `drm_crtc_vblank_off`). # C: O(pending)
pub fn off(card: u32, pipe: u32, now: u64, user_ns: impl Fn(u64) -> u64) -> Vec<Ready> {
    let mut st = STATE.lock();
    let c = find(&mut st, card, pipe);
    c.clock.off(now);
    c.flip_target = 0;
    let (seq, t) = c.clock.count_and_time(now);
    let mut out = Vec::new();
    st.pending.retain(|p| {
        if p.card != card || p.pipe != pipe { return true; }
        out.push((p.card, p.token, build(p.kind, seq, user_ns(t))));
        false
    });
    out
}

/// True while the last commit on the pipe has not reached its vblank
/// (`flip_done` not yet complete). # C: O(crtcs)
pub fn flip_busy(card: u32, pipe: u32, now: u64) -> bool {
    let mut st = STATE.lock();
    let c = find(&mut st, card, pipe);
    c.flip_target != 0 && !passed(c.clock.count_and_time(now).0, c.flip_target)
}

/// Record a commit on the pipe (Linux `atomic_flush`): with the counter on, the
/// commit completes at the next vblank and its event is armed for it; with the
/// counter off, the commit completes now and its event is sent at once with the
/// frozen count. Returns the flip-done target (0 = already done) and any event
/// to send now. # C: O(crtcs)
pub fn commit(card: u32, pipe: u32, token: u64, event: Option<Kind>, now: u64,
    user_ns: impl Fn(u64) -> u64) -> (u64, Option<Ready>) {
    let mut st = STATE.lock();
    let c = find(&mut st, card, pipe);
    let (seq, t) = c.clock.count_and_time(now);
    if !c.clock.enabled {
        c.flip_target = 0;
        return (0, event.map(|k| (card, token, build(k, seq, user_ns(t)))));
    }
    let target = seq + 1;
    c.flip_target = target;
    if let Some(kind) = event { st.pending.push(Pending { card, pipe, token, target, kind }); }
    (target, None)
}

/// True when one more event fits the file's event space beside the `queued`
/// records already waiting to be read. # C: O(pending)
pub fn space_for_one(card: u32, token: u64, queued: usize) -> bool {
    let armed = STATE.lock().pending.iter().filter(|p| p.card == card && p.token == token).count();
    (queued + armed + 1) * EVENT_BYTES <= DRM_FILE_EVENT_SPACE
}

/// Arm `kind` for vblank `req` (Linux `drm_queue_vblank_event`): `EINVAL` with
/// the counter off, `ENOMEM` past the file's event space; a passed `req` sends
/// at once with the current count. Returns the sequence the reply carries and
/// any event to send now. # C: O(pending)
pub fn queue(card: u32, pipe: u32, token: u64, kind: Kind, req: u64, queued: usize, now: u64,
    user_ns: impl Fn(u64) -> u64) -> Result<(u64, Option<Ready>), Errno> {
    let mut st = STATE.lock();
    let armed = st.pending.iter().filter(|p| p.card == card && p.token == token).count();
    let c = find(&mut st, card, pipe);
    if !c.clock.enabled { return Err(Errno::Einval); }
    if (queued + armed + 1) * EVENT_BYTES > DRM_FILE_EVENT_SPACE { return Err(Errno::Enomem); }
    let (seq, t) = c.clock.count_and_time(now);
    if passed(seq, req) { return Ok((seq, Some((card, token, build(kind, seq, user_ns(t)))))); }
    st.pending.push(Pending { card, pipe, token, target: req, kind });
    Ok((req, None))
}

/// Remove and build every armed event whose vblank has arrived by `now`, and
/// return the earliest instant another one comes due (Linux
/// `drm_handle_vblank_events`). # C: O(pending + crtcs)
pub fn take_due(now: u64, user_ns: impl Fn(u64) -> u64) -> (Vec<Ready>, Option<u64>) {
    let mut st = STATE.lock();
    let State { crtcs, pending } = &mut *st;
    let mut out = Vec::new();
    let mut next: Option<u64> = None;
    pending.retain(|p| {
        let Some(c) = crtcs.iter().find(|c| c.card == p.card && c.pipe == p.pipe) else { return false };
        let (seq, t) = c.clock.count_and_time(now);
        if passed(seq, p.target) {
            out.push((p.card, p.token, build(p.kind, seq, user_ns(t))));
            return false;
        }
        if let Some(at) = arrival(&c.clock, seq, p.target) { next = Some(next.map_or(at, |n| n.min(at))); }
        true
    });
    (out, next)
}

/// Drop armed events owned by a closing file (Linux unlinks them from the
/// file on release; they are never delivered). # C: O(pending)
pub fn drop_file(card: u32, token: u64) {
    STATE.lock().pending.retain(|p| p.card != card || p.token != token);
}

/// Drop all vblank state of an unregistered card. # C: O(pending + crtcs)
pub fn drop_card(card: u32) {
    let mut st = STATE.lock();
    st.pending.retain(|p| p.card != card);
    st.crtcs.retain(|c| c.card != card);
}
