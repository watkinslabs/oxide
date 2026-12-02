use core::sync::atomic::{AtomicU32, Ordering};

const LEVEL_SHIFT: u32 = 0;
const RELATIVE_SHIFT: u32 = 5;
const BOOST_DISABLED_SHIFT: u32 = 10;
const FIELD_MASK: u32 = 31;
const RELATIVE_BIAS: i8 = 15;

/// Native priority state of one thread. NT-visible bookkeeping only: the
/// scheduler consumes it solely through [`super::nice_for`] (`13a§8`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NtSchedSnapshot {
    /// Thread priority level `1..=31` (base of the class band plus relative).
    pub base_priority: u8,
    /// Relative priority `-15..=15` last requested through the base-priority call.
    pub relative_priority: i8,
    pub boost_disabled: bool,
}

impl NtSchedSnapshot {
    pub(crate) const fn new(level: u8) -> Self {
        Self { base_priority: level, relative_priority: 0, boost_disabled: false }
    }

    /// Current priority reported to native callers: the level, raised by one for
    /// the process's first thread unless boosting is disabled, never into the
    /// realtime band (`13a§8`). # C: O(1)
    pub const fn current_priority(self, first_thread: bool) -> u8 {
        super::effective_priority(self.base_priority, self.boost_disabled, first_thread)
    }

    fn pack(self) -> u32 {
        debug_assert!((1..=31).contains(&self.base_priority));
        debug_assert!((-15..=15).contains(&self.relative_priority));
        (self.base_priority as u32) << LEVEL_SHIFT
            | ((self.relative_priority + RELATIVE_BIAS) as u32) << RELATIVE_SHIFT
            | (self.boost_disabled as u32) << BOOST_DISABLED_SHIFT
    }

    fn unpack(word: u32) -> Self {
        Self {
            base_priority: ((word >> LEVEL_SHIFT) & FIELD_MASK) as u8,
            relative_priority: ((word >> RELATIVE_SHIFT) & FIELD_MASK) as i8 - RELATIVE_BIAS,
            boost_disabled: word & (1 << BOOST_DISABLED_SHIFT) != 0,
        }
    }
}

pub(crate) struct NtEntityState(AtomicU32);

impl NtEntityState {
    /// # C: O(1)
    pub(crate) fn new(level: u8) -> Self { Self(AtomicU32::new(NtSchedSnapshot::new(level).pack())) }
    /// # C: O(1)
    pub(crate) fn load(&self) -> NtSchedSnapshot { NtSchedSnapshot::unpack(self.0.load(Ordering::Acquire)) }
    /// # C: O(1)
    pub(crate) fn store(&self, state: NtSchedSnapshot) { self.0.store(state.pack(), Ordering::Release); }
}
