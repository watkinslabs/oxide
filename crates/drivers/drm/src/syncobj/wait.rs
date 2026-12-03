//! Blocking syncobj waits: `drm_syncobj_find_fence` with WAIT_FOR_SUBMIT
//! and the many-object wait behind SYNCOBJ_WAIT / TIMELINE_WAIT.

use alloc::{sync::Arc, vec::Vec};

use dma_buf::{CallbackId, DmaFence};
use syscall::errno::Errno;

use super::object::{resolve_point, Syncobj, Waiter};
use crate::{
    DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL, DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE,
    DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT,
};

/// How long a submission-wait lookup waits for a fence to appear.
pub(crate) const WAIT_FOR_SUBMIT_TIMEOUT_NS: u64 = 5_000_000_000;

/// Negative errno, or `-ERESTARTSYS` for an interrupted wait.
pub(crate) type WaitResult<T> = Result<T, i64>;

pub(crate) fn neg(e: Errno) -> i64 { -(e.as_i32() as i64) }
fn restart() -> i64 { -syscall::restart::ERESTARTSYS }
fn now() -> u64 { sched::live::timer_list::now_ns() }

/// Sleep on `w` until its generation moves past `snap` or `deadline_ns`
/// (absolute; 0 = none). Ok(false) = timed out. # Sleeps: y
fn park(w: &Waiter, snap: u64, deadline_ns: u64) -> WaitResult<bool> {
    // SAFETY: ioctl process context holding no lock; every waker bumps the
    // generation before waking `w.wq`.
    let out = unsafe {
        sched::live::wait_event(&w.wq, sched::WaitState::Interruptible, deadline_ns, now,
            || w.generation() != snap)
    };
    match out {
        sched::WaitOutcome::Ready => Ok(true),
        sched::WaitOutcome::TimedOut => Ok(false),
        sched::WaitOutcome::Interrupted => Err(restart()),
    }
}

/// `drm_syncobj_find_fence`: the fence for `point`, waiting up to five
/// seconds for it to be submitted when `WAIT_FOR_SUBMIT` is set.
/// # Sleeps: y (WAIT_FOR_SUBMIT only)
pub(crate) fn find_fence(obj: &Arc<Syncobj>, point: u64, flags: u32) -> WaitResult<Arc<DmaFence>> {
    if flags & !DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT != 0 { return Err(neg(Errno::Einval)); }
    if let Some(f) = resolve_point(obj.fence(), point) { return Ok(f); }
    if flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT == 0 { return Err(neg(Errno::Einval)); }
    let w = Waiter::new();
    obj.add_waiter(&w);
    let deadline = now().saturating_add(WAIT_FOR_SUBMIT_TIMEOUT_NS);
    let result = loop {
        let snap = w.generation();
        if let Some(f) = resolve_point(obj.fence(), point) { break Ok(f); }
        match park(&w, snap, deadline) {
            Ok(true) => continue,
            Ok(false) => break resolve_point(obj.fence(), point).ok_or(neg(Errno::Etime)),
            Err(e) => break Err(e),
        }
    };
    obj.remove_waiter(&w);
    result
}

/// Absolute `timeout_nsec` to a wait deadline: `None` = poll (0, or not in
/// the future). # C: O(1)
pub(crate) fn abs_deadline(timeout_nsec: i64, now_ns: u64) -> Option<u64> {
    if timeout_nsec <= 0 || timeout_nsec as u64 <= now_ns { None } else { Some(timeout_nsec as u64) }
}

struct Entry { fence: Option<Arc<DmaFence>>, cb: Option<CallbackId> }

/// Many-object wait. Returns `first_signaled`: the first object found
/// signaled (any-wait), or the first already signaled on entry (all-wait),
/// else `u32::MAX`. # Sleeps: y
pub(crate) fn array_wait(objs: &[Arc<Syncobj>], points: &[u64], flags: u32, timeout_nsec: i64) -> WaitResult<u32> {
    let submit = flags & (DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE) != 0;
    let available = flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE != 0;
    let all = flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL != 0;
    let mut first = u32::MAX;
    let mut entries = Vec::with_capacity(objs.len());
    let mut signaled = 0usize;
    for (i, obj) in objs.iter().enumerate() {
        let fence = resolve_point(obj.fence(), points[i]);
        if fence.is_none() && !submit { return Err(neg(Errno::Einval)); }
        if fence.as_ref().is_some_and(|f| available || f.is_signaled()) {
            if signaled == 0 { first = i as u32; }
            signaled += 1;
        }
        entries.push(Entry { fence, cb: None });
    }
    if signaled == objs.len() || (signaled > 0 && !all) { return Ok(first); }
    let deadline = abs_deadline(timeout_nsec, now());
    let w = Waiter::new();
    if submit { for obj in objs { obj.add_waiter(&w); } }
    let result = loop {
        let snap = w.generation();
        let mut done = 0usize;
        let mut hit = None;
        for (i, e) in entries.iter_mut().enumerate() {
            if e.fence.is_none() && submit { e.fence = resolve_point(objs[i].fence(), points[i]); }
            let Some(f) = e.fence.as_ref() else { continue };
            let ready = available || f.is_signaled() || (e.cb.is_none() && {
                let waker = Arc::clone(&w);
                e.cb = f.add_callback(move |_| waker.wake());
                e.cb.is_none()
            });
            if !ready { continue; }
            if all { done += 1; } else { hit = Some(i as u32); break; }
        }
        if let Some(i) = hit { break Ok(i); }
        if done == objs.len() { break Ok(first); }
        let Some(deadline) = deadline else { break Err(neg(Errno::Etime)) };
        if now() >= deadline { break Err(neg(Errno::Etime)); }
        match park(&w, snap, deadline) { Ok(_) => continue, Err(e) => break Err(e) }
    };
    if submit { for obj in objs { obj.remove_waiter(&w); } }
    for e in entries {
        if let (Some(f), Some(id)) = (e.fence, e.cb) { f.remove_callback(id); }
    }
    result
}
