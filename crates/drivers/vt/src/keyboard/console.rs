// Console callback: the keyboard's VT-level effects (switch, scrollback,
// unblank poke) recorded from IRQ context and applied by one work item in
// process context, which may take the VT slot lock and repaint.

use core::sync::atomic::{AtomicBool, AtomicI8, AtomicIsize, AtomicU8, Ordering};

use crate::MAX_NR_CONSOLES;

const NO_CONSOLE: u8 = 0;

static WANT_CONSOLE: AtomicU8 = AtomicU8::new(NO_CONSOLE);
/// Pending previous/next-allocated-console step (`-1`/`+1`, 0 = none).
static STEP: AtomicI8 = AtomicI8::new(0);
/// Pending half-screen scrolls (positive = back), sized from the VT rows.
static SCROLL_HALVES: AtomicIsize = AtomicIsize::new(0);
static POKE: AtomicBool = AtomicBool::new(false);
static QUEUED: AtomicBool = AtomicBool::new(false);

/// Request foreground VT `n`. # C: O(1) # Ctx: any # Sleeps: no
pub(crate) fn want_console(n: u8) {
    WANT_CONSOLE.store(n, Ordering::Release);
    schedule();
}

/// Request the previous (`fwd` false) or next allocated VT, relative to any
/// switch still pending. # C: O(1) # Ctx: any # Sleeps: no
pub(crate) fn step_console(fwd: bool) {
    STEP.store(if fwd { 1 } else { -1 }, Ordering::Release);
    schedule();
}

/// Scroll half a screen back or forward. # C: O(1) # Ctx: any # Sleeps: no
pub(crate) fn scroll_half(back: bool) {
    SCROLL_HALVES.fetch_add(if back { 1 } else { -1 }, Ordering::AcqRel);
    schedule();
}

/// Any keyboard event pokes a blanked text console awake. # C: O(1) # Ctx: any # Sleeps: no
pub(crate) fn poke_blanked() {
    if !crate::tiocl::blanked() { return; }
    POKE.store(true, Ordering::Release);
    schedule();
}

fn schedule() {
    if QUEUED.swap(true, Ordering::AcqRel) { return; }
    if !sched::live::workqueue::queue_work(callback, 0) { QUEUED.store(false, Ordering::Release); }
}

/// Apply every pending request. # C: O(switch + repaint) # Ctx: process (kworker)
pub(crate) fn callback(_: usize) {
    QUEUED.store(false, Ordering::Release);
    let mut n = WANT_CONSOLE.swap(NO_CONSOLE, Ordering::AcqRel);
    let step = STEP.swap(0, Ordering::AcqRel);
    if step != 0 {
        let cur = if n != NO_CONSOLE { n } else { crate::active().max(1) };
        n = next_allocated(cur, step > 0);
    }
    if n != NO_CONSOLE { let _ = crate::activate(n); }
    let halves = SCROLL_HALVES.swap(0, Ordering::AcqRel);
    let rows = crate::slot(crate::active()).map_or(0, |s| s.rows as isize);
    let delta = halves * (rows / 2);
    if delta != 0 { crate::scrolldelta(delta); }
    if POKE.swap(false, Ordering::AcqRel) && graphics_off(crate::active()) { crate::unblank(); }
}

/// The nearest allocated VT after (or before) `cur`, wrapping; `cur` itself
/// when no other is allocated. # C: O(MAX_NR_CONSOLES)
fn next_allocated(cur: u8, fwd: bool) -> u8 {
    let total = MAX_NR_CONSOLES as u8;
    let mut i = cur;
    loop {
        i = if fwd { if i >= total { 1 } else { i + 1 } } else if i <= 1 { total } else { i - 1 };
        if i == cur || crate::slot(i).is_some_and(|s| s.allocated) { return i; }
    }
}

fn graphics_off(n: u8) -> bool {
    crate::slot(n).is_none_or(|slot| slot.kd_mode != crate::KD_GRAPHICS)
}

/// # C: O(1)
#[cfg(test)]
pub(crate) fn pending_for_tests() -> (u8, isize) {
    (WANT_CONSOLE.load(Ordering::Acquire), SCROLL_HALVES.load(Ordering::Acquire))
}
