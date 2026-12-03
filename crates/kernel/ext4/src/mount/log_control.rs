use core::sync::atomic::{AtomicU32, Ordering};

use crate::Mount;

const DEFAULT_INTERVAL_MS: u32 = 5_000;
const DEFAULT_BURST: u32 = 10;
const NS_PER_MS: u64 = 1_000_000;
const MAX_SIGNED: u32 = i32::MAX as u32;

#[derive(Clone, Copy, Default)]
struct Window { start_ns: u64, emitted: u32, active: bool }

struct RateLimit {
    interval_ms: AtomicU32,
    burst: AtomicU32,
    window: sync::Spinlock<Window, sync::Superblock>,
}

impl RateLimit {
    fn new() -> Self {
        Self { interval_ms: AtomicU32::new(DEFAULT_INTERVAL_MS),
            burst: AtomicU32::new(DEFAULT_BURST), window: sync::Spinlock::new(Window::default()) }
    }

    fn allow_at(&self, now_ns: u64) -> bool {
        let interval_ms = self.interval_ms.load(Ordering::Relaxed);
        let burst = self.burst.load(Ordering::Relaxed);
        if interval_ms == 0 { return true; }
        if burst == 0 { return false; }
        let interval_ns = u64::from(interval_ms).saturating_mul(NS_PER_MS);
        let mut window = self.window.lock();
        if !window.active || now_ns.wrapping_sub(window.start_ns) >= interval_ns {
            *window = Window { start_ns: now_ns, emitted: 1, active: true };
            return true;
        }
        if window.emitted >= burst { return false; }
        window.emitted += 1;
        true
    }

    fn set_interval_ms(&self, value: u32) -> vfs::KResult<()> {
        if value > MAX_SIGNED { return Err(vfs::VfsError::Einval); }
        self.interval_ms.store(value, Ordering::Relaxed);
        Ok(())
    }

    fn set_burst(&self, value: u32) -> vfs::KResult<()> {
        if value > MAX_SIGNED { return Err(vfs::VfsError::Einval); }
        self.burst.store(value, Ordering::Relaxed);
        Ok(())
    }
}

pub(crate) struct LogControls { error: RateLimit }

impl LogControls {
    pub(crate) fn new() -> Self { Self { error: RateLimit::new() } }
}

impl Mount {
    /// Error-log rate-limit interval in milliseconds. # C: O(1)
    pub fn err_ratelimit_interval_ms(&self) -> u32 {
        self.log_controls.error.interval_ms.load(Ordering::Relaxed)
    }

    /// Replace the live error-log interval. # C: O(1)
    pub fn set_err_ratelimit_interval_ms(&self, value: u32) -> vfs::KResult<()> {
        self.log_controls.error.set_interval_ms(value)
    }

    /// Error messages admitted during one interval. # C: O(1)
    pub fn err_ratelimit_burst(&self) -> u32 {
        self.log_controls.error.burst.load(Ordering::Relaxed)
    }

    /// Replace the live error-log burst. # C: O(1)
    pub fn set_err_ratelimit_burst(&self, value: u32) -> vfs::KResult<()> {
        self.log_controls.error.set_burst(value)
    }

    pub(crate) fn allow_error_log(&self) -> bool {
        self.log_controls.error.allow_at(timekeeper::monotonic_ns())
    }

    #[cfg(test)]
    pub(crate) fn allow_error_log_at_for_tests(&self, now_ns: u64) -> bool {
        self.log_controls.error.allow_at(now_ns)
    }
}

#[cfg(test)]
mod tests {
    use super::RateLimit;

    #[test]
    fn zero_interval_disables_limiting_and_zero_burst_suppresses() {
        let limit = RateLimit::new();
        limit.set_burst(0).unwrap();
        assert!(!limit.allow_at(1));
        limit.set_interval_ms(0).unwrap();
        assert!(limit.allow_at(1));
    }

    #[test]
    fn burst_resets_after_the_live_interval() {
        let limit = RateLimit::new();
        limit.set_interval_ms(2).unwrap();
        limit.set_burst(2).unwrap();
        assert!(limit.allow_at(1));
        assert!(limit.allow_at(2));
        assert!(!limit.allow_at(3));
        assert!(limit.allow_at(2_000_001));
    }
}
