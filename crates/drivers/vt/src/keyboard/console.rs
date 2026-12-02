// Console callback: the keyboard's VT-level effects (switch, scrollback,
// unblank poke) recorded from IRQ context and applied by one work item in
// process context, which may take the VT slot lock and repaint.

use core::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, Ordering};

const NO_CONSOLE: u8 = 0;

static WANT_CONSOLE: AtomicU8 = AtomicU8::new(NO_CONSOLE);
static SCROLL_DELTA: AtomicIsize = AtomicIsize::new(0);
static POKE: AtomicBool = AtomicBool::new(false);
static QUEUED: AtomicBool = AtomicBool::new(false);

/// Request foreground VT `n`. # C: O(1) # Ctx: any # Sleeps: no
pub(crate) fn want_console(n: u8) {
    WANT_CONSOLE.store(n, Ordering::Release);
    schedule();
}

/// Accumulate a scrollback request in lines (positive = back). # C: O(1) # Ctx: any # Sleeps: no
pub(crate) fn scroll(lines: isize) {
    SCROLL_DELTA.fetch_add(lines, Ordering::AcqRel);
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
    let n = WANT_CONSOLE.swap(NO_CONSOLE, Ordering::AcqRel);
    if n != NO_CONSOLE { let _ = crate::activate(n); }
    let delta = SCROLL_DELTA.swap(0, Ordering::AcqRel);
    if delta != 0 { crate::scrolldelta(delta); }
    if POKE.swap(false, Ordering::AcqRel) && graphics_off(crate::active()) { crate::unblank(); }
}

fn graphics_off(n: u8) -> bool {
    crate::slot(n).is_none_or(|slot| slot.kd_mode != crate::KD_GRAPHICS)
}

#[cfg(test)]
pub(crate) fn pending_for_tests() -> (u8, isize) {
    (WANT_CONSOLE.load(Ordering::Acquire), SCROLL_DELTA.load(Ordering::Acquire))
}
