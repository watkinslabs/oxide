//! `WAIT_VBLANK`, `CRTC_GET_SEQUENCE`, `CRTC_QUEUE_SEQUENCE` (`47§11`).
//!
//! The request struct is copied back to the caller after every outcome, as the
//! DRM ioctl core does for read-write ioctls, so a rewritten relative request
//! survives an interrupted wait.

extern crate alloc;

use alloc::sync::Arc;
use syscall::errno::Errno;

use super::clock::{passed, widen_32_to_64};
use super::{platform, state, state::Kind};
use crate::*;

const NS_PER_SEC: u64 = 1_000_000_000;
const NS_PER_US: u64 = 1_000;

fn neg(e: Errno) -> i64 { -(e.as_i32() as i64) }

/// True for the three vblank ioctls this module serves. # C: O(1)
pub fn is_vblank_ioctl(req: u64) -> bool {
    matches!(req, DRM_IOCTL_WAIT_VBLANK | DRM_IOCTL_CRTC_GET_SEQUENCE | DRM_IOCTL_CRTC_QUEUE_SEQUENCE)
}

/// Dispatch one vblank ioctl on a card node. # C: O(pending) + wait
pub fn ioctl(card_id: u32, driver: Option<&Arc<dyn DrmDriver>>, token: u64, req: u64, arg: u64) -> i64 {
    let Some(d) = driver else { return neg(Errno::Eopnotsupp) };
    match req {
        DRM_IOCTL_WAIT_VBLANK => round_trip(arg, |w: &mut DrmWaitVblank| wait_vblank(card_id, d, token, w)),
        DRM_IOCTL_CRTC_GET_SEQUENCE => round_trip(arg, |g: &mut DrmCrtcGetSequence| get_sequence(card_id, d, g)),
        _ => round_trip(arg, |q: &mut DrmCrtcQueueSequence| queue_sequence(card_id, d, token, q)),
    }
}

/// Copy in, run, copy out unconditionally; a failed copy-out is `EFAULT`.
fn round_trip<T: Copy>(arg: u64, f: impl FnOnce(&mut T) -> Result<(), Errno>) -> i64 {
    let Ok(mut v) = crate::uarg::read_arg::<T>(arg) else { return neg(Errno::Efault) };
    let rv = f(&mut v);
    if crate::uarg::write_arg(arg, v).is_err() { return neg(Errno::Efault); }
    match rv { Ok(()) => 0, Err(e) => neg(e) }
}

/// Pipe a `WAIT_VBLANK` request names, after its type-bit validation: `EINVAL`
/// for `_DRM_VBLANK_SIGNAL`, for bits outside the type/flag/high-crtc masks and
/// for a pipe past the card's CRTCs. # C: O(1)
pub fn wait_pipe(ty: u32, num_crtcs: usize) -> Result<u32, Errno> {
    if ty & DRM_VBLANK_SIGNAL != 0 { return Err(Errno::Einval); }
    if ty & !(DRM_VBLANK_TYPES_MASK | DRM_VBLANK_FLAGS_MASK | DRM_VBLANK_HIGH_CRTC_MASK) != 0 { return Err(Errno::Einval); }
    let high = ty & DRM_VBLANK_HIGH_CRTC_MASK;
    let pipe = if high != 0 { high >> DRM_VBLANK_HIGH_CRTC_SHIFT }
        else if ty & DRM_VBLANK_SECONDARY != 0 { 1 } else { 0 };
    if pipe as usize >= num_crtcs { return Err(Errno::Einval); }
    Ok(pipe)
}

/// Target count of a `WAIT_VBLANK` request at current count `seq`, rewriting
/// the request as the reference does: a relative request becomes absolute, and
/// a missed `NEXTONMISS` target becomes the next vblank. # C: O(1)
pub fn wait_target(w: &mut DrmWaitVblank, seq: u64) -> u64 {
    let mut req = if w.ty & DRM_VBLANK_TYPES_MASK == DRM_VBLANK_RELATIVE {
        let r = seq + w.sequence as u64;
        w.sequence = r as u32;
        w.ty &= !DRM_VBLANK_RELATIVE;
        r
    } else { widen_32_to_64(w.sequence, seq) };
    if w.ty & DRM_VBLANK_NEXTONMISS != 0 && passed(seq, req) {
        req = seq + 1;
        w.ty &= !DRM_VBLANK_NEXTONMISS;
        w.sequence = req as u32;
    }
    req
}

fn reply(w: &mut DrmWaitVblank, seq: u64, t: u64) {
    let ns = platform::user_ns(t);
    w.sequence = seq as u32;
    w.word2 = (ns / NS_PER_SEC) as u32 as u64;
    w.word3 = (ns % NS_PER_SEC) / NS_PER_US;
}

fn send(ready: Option<state::Ready>) {
    if let Some((card, token, ev)) = ready { crate::crtc::send_event(card, token, ev); }
}

fn wait_vblank(card_id: u32, d: &Arc<dyn DrmDriver>, token: u64, w: &mut DrmWaitVblank) -> Result<(), Errno> {
    let crtcs = d.crtc_ids();
    let pipe = wait_pipe(w.ty, crtcs.len())?;
    let (seq, _, enabled) = state::count_and_time(card_id, pipe, platform::now());
    if !enabled { return Err(Errno::Einval); }
    let req = wait_target(w, seq);
    if w.ty & DRM_VBLANK_EVENT != 0 {
        let kind = Kind::Vblank { crtc_id: crtcs[pipe as usize], user_data: w.word2 };
        let queued = crate::crtc::queued_len(card_id, token);
        let (reply_seq, ready) = state::queue(card_id, pipe, token, kind, req, queued, platform::now(), platform::user_ns)?;
        w.sequence = reply_seq as u32;
        if ready.is_some() { send(ready); } else { platform::kick(); }
        return Ok(());
    }
    let rv = if req != seq { platform::wait_vblank(card_id, pipe, req) } else { Ok(()) };
    if rv != Err(Errno::Eintr) {
        let (seq, t, _) = state::count_and_time(card_id, pipe, platform::now());
        reply(w, seq, t);
    }
    rv
}

fn crtc_pipe(d: &Arc<dyn DrmDriver>, crtc_id: u32) -> Result<u32, Errno> {
    d.crtc_ids().iter().position(|&id| id == crtc_id).map(|i| i as u32).ok_or(Errno::Enoent)
}

fn get_sequence(card_id: u32, d: &Arc<dyn DrmDriver>, g: &mut DrmCrtcGetSequence) -> Result<(), Errno> {
    let pipe = crtc_pipe(d, g.crtc_id)?;
    let (seq, t, enabled) = state::count_and_time(card_id, pipe, platform::now());
    if !enabled { return Err(Errno::Einval); }
    g.active = (crate::crtc::current_fb(card_id) != 0) as u32;
    g.sequence = seq;
    g.sequence_ns = platform::user_ns(t) as i64;
    Ok(())
}

fn queue_sequence(card_id: u32, d: &Arc<dyn DrmDriver>, token: u64, q: &mut DrmCrtcQueueSequence) -> Result<(), Errno> {
    let pipe = crtc_pipe(d, q.crtc_id)?;
    if q.flags & !(DRM_CRTC_SEQUENCE_RELATIVE | DRM_CRTC_SEQUENCE_NEXT_ON_MISS) != 0 { return Err(Errno::Einval); }
    let (seq, _, enabled) = state::count_and_time(card_id, pipe, platform::now());
    if !enabled { return Err(Errno::Einval); }
    let mut req = q.sequence;
    if q.flags & DRM_CRTC_SEQUENCE_RELATIVE != 0 { req = req.wrapping_add(seq); }
    if q.flags & DRM_CRTC_SEQUENCE_NEXT_ON_MISS != 0 && passed(seq, req) { req = seq + 1; }
    let queued = crate::crtc::queued_len(card_id, token);
    let (reply_seq, ready) = state::queue(card_id, pipe, token, Kind::Seq { user_data: q.user_data }, req,
        queued, platform::now(), platform::user_ns)?;
    q.sequence = reply_seq;
    if ready.is_some() { send(ready); } else { platform::kick(); }
    Ok(())
}
