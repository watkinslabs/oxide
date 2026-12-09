// The single keyboard state instance and its event lock (`kbd_event_lock`).
// The keyboard handler translates under it from the input core's IRQ-context
// fan-out; the KD* ioctls read and replace tables under it from process
// context. Allocation happens before the lock is taken.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::ioctl::{self, Caps, KbdResult};
use super::kbd::{Diacr, KbdState};
use super::translate::{self, Action, Ctx, Sink};
use super::uapi::{u, KB_STRING_LEN, K_HOLE, MAX_DIACR, NR_KEYS};
use crate::keyboard::irq::KbdLock;
use crate::MAX_NR_CONSOLES;

static KBD: KbdLock<KbdState> = KbdLock::new(KbdState::new());

/// Console index for VT number `n` (1-based); `None` out of range.
/// # C: O(1)
pub fn console_of(n: u8) -> Option<usize> {
    (1..=MAX_NR_CONSOLES).contains(&(n as usize)).then(|| n as usize - 1)
}

/// Bytes go to `put`; the console action, at most one per event, is returned
/// so it runs after the event lock is dropped.
struct Collect<'a, P: FnMut(u8)> { put: &'a mut P, action: Option<Action> }

impl<P: FnMut(u8)> Sink for Collect<'_, P> {
    fn put(&mut self, b: u8) { (self.put)(b); }
    fn action(&mut self, a: Action) { self.action = Some(a); }
}

/// One key transition for the foreground console. # C: O(1) amortised
/// # Ctx: hard IRQ or input event lock, IRQs off # Sleeps: no
pub fn event(ctx: &Ctx, keycode: u16, value: i32, put: &mut impl FnMut(u8)) -> Option<Action> {
    let mut sink = Collect { put, action: None };
    translate::keycode(&mut KBD.lock(), ctx, keycode, value, &mut sink);
    sink.action
}

/// Live modifier state (`shift_state`, bit `KG_*`). # C: O(1)
pub fn shift_state() -> u32 { KBD.lock().core.shift_state }

/// `KDGKBMODE` value of console `c`. # C: O(1)
pub fn kbd_mode(c: usize) -> u32 { KBD.lock().cons[c].kbdmode }

/// Re-derive held modifiers after a console switch. # C: O(NR_KEYS)
pub fn compute_shiftstate() { KBD.lock().compute_shiftstate(); }

/// Keyboard side of a console reset. # C: O(1)
pub fn reset_console(c: usize) { KBD.lock().reset_console(c); }

/// # C: O(1)
pub fn kdgkbent(c: usize, table: u8, index: u8) -> u16 { ioctl::kdgkbent(&KBD.lock(), c, table, index) }

/// # C: see `ioctl::kdskbent`
pub fn kdskbent(c: usize, table: u8, index: u8, val: u16, caps: Caps) -> KbdResult<()> {
    let spare = Box::new([u(K_HOLE); NR_KEYS]);
    ioctl::kdskbent(&mut KBD.lock(), c, table, index, val, caps, spare)
}

/// # C: O(len)
pub fn kdgkbsent(func: u8, buf: &mut [u8; KB_STRING_LEN]) -> KbdResult<usize> {
    ioctl::kdgkbsent(&KBD.lock(), func, buf)
}

/// `KDSKBSENT`: permission, then `fetch` reads the string. # C: O(len)
pub fn kdskbsent(func: u8, caps: Caps, fetch: impl FnOnce() -> KbdResult<Box<[u8]>>) -> KbdResult<()> {
    ioctl::kdskbsent_perm(caps)?;
    let s = fetch()?;
    let old = ioctl::kdskbsent_set(&mut KBD.lock(), func, s);
    drop(old);
    Ok(())
}

/// `KDGKBDIACR`. # C: O(MAX_DIACR)
pub fn kdgkbdiacr() -> Vec<[u8; 3]> {
    let mut v = Vec::with_capacity(MAX_DIACR);
    ioctl::kdgkbdiacr(&KBD.lock(), &mut v);
    v
}

/// `KDGKBDIACRUC`. # C: O(MAX_DIACR)
pub fn kdgkbdiacruc() -> Vec<Diacr> {
    let mut v = Vec::with_capacity(MAX_DIACR);
    ioctl::kdgkbdiacruc(&KBD.lock(), &mut v);
    v
}

/// `KDSKBDIACR`/`KDSKBDIACRUC`: permission, count, bound, then `fetch(ct)`
/// reads the entries. # C: O(ct)
pub fn kdskbdiacr(perm: bool, count: impl FnOnce() -> KbdResult<u32>,
                  fetch: impl FnOnce(usize) -> KbdResult<Vec<Diacr>>) -> KbdResult<()> {
    let ct = ioctl::kdskbdiacr_check(perm, count)?;
    let table = if ct == 0 { Vec::new() } else { fetch(ct)? };
    let old = ioctl::kdskbdiacr_set(&mut KBD.lock(), table);
    drop(old);
    Ok(())
}

/// `KDSKBMODE` (permission already granted). # C: O(NR_KEYS)
pub fn kdskbmode(c: usize, mode: u64) -> KbdResult<()> { ioctl::kdskbmode(&mut KBD.lock(), c, mode) }

/// # C: O(1)
pub fn kdskbmeta(c: usize, arg: u64) -> KbdResult<()> { ioctl::kdskbmeta(&mut KBD.lock(), c, arg) }

/// # C: O(1)
pub fn kdgkbmeta(c: usize) -> u32 { ioctl::kdgkbmeta(&KBD.lock(), c) }

/// # C: O(1)
pub fn kdgkbled(c: usize) -> u8 { ioctl::kdgkbled(&KBD.lock(), c) }

/// # C: O(1)
pub fn kdskbled(c: usize, arg: u64, perm: bool) -> KbdResult<()> { ioctl::kdskbled(&mut KBD.lock(), c, arg, perm) }

/// # C: O(1)
pub fn kdgetled(fg: usize) -> u8 { ioctl::kdgetled(&KBD.lock(), fg) }

/// # C: O(1)
pub fn kdsetled(c: usize, arg: u64, perm: bool) -> KbdResult<()> { ioctl::kdsetled(&mut KBD.lock(), c, arg, perm) }

/// Restore the compiled-in tables and default console state. # C: O(1)
#[cfg(test)]
pub(crate) fn reset_for_tests() { *KBD.lock() = KbdState::new(); }
