//! Hosted sleep: one call of the test's hook stands in for the time a
//! sleeper would spend parked (a hook typically advances the fake ring and
//! reports a period); no wakeup by then reads as the bound expiring.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use super::Slept;

static HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the function each hosted sleep runs once. # C: O(1)
#[cfg(test)]
pub(crate) fn set_hook(hook: Option<fn()>) { HOOK.store(hook.map_or(0, |f| f as usize), Ordering::Release); }

pub(crate) struct Sleep { gen: AtomicU64 }

impl Sleep {
    /// # C: O(1)
    pub(crate) fn new() -> Self { Self { gen: AtomicU64::new(0) } }

    /// # C: O(1)
    pub(crate) fn generation(&self) -> u64 { self.gen.load(Ordering::Acquire) }

    /// # C: O(1)
    pub(crate) fn wake(&self) { self.gen.fetch_add(1, Ordering::AcqRel); }

    /// Run the hook once; woken when it produced a wakeup. An unbounded
    /// sleep nothing wakes ends as interrupted, so a test cannot hang. # C: O(hook)
    pub(crate) fn wait(&self, seen: u64, deadline_ns: u64) -> Slept {
        let hook = HOOK.load(Ordering::Acquire);
        if hook != 0 {
            // SAFETY: HOOK only ever holds 0 or a `fn()` stored by `set_hook`.
            let f: fn() = unsafe { core::mem::transmute::<usize, fn()>(hook) };
            f();
        }
        if self.generation() != seen { Slept::Woken }
        else if deadline_ns == 0 { Slept::Interrupted }
        else { Slept::TimedOut }
    }
}
