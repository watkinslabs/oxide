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

pub(crate) struct LogControls {
    error: RateLimit,
    warning: RateLimit,
    message: RateLimit,
    warning_count: AtomicU32,
    message_count: AtomicU32,
}

impl LogControls {
    pub(crate) fn new() -> Self {
        Self { error: RateLimit::new(), warning: RateLimit::new(), message: RateLimit::new(),
            warning_count: AtomicU32::new(0), message_count: AtomicU32::new(0) }
    }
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

    /// Warning-log rate-limit interval in milliseconds. # C: O(1)
    pub fn warning_ratelimit_interval_ms(&self) -> u32 {
        self.log_controls.warning.interval_ms.load(Ordering::Relaxed)
    }

    /// Replace the live warning-log interval. # C: O(1)
    pub fn set_warning_ratelimit_interval_ms(&self, value: u32) -> vfs::KResult<()> {
        self.log_controls.warning.set_interval_ms(value)
    }

    /// Warning messages admitted during one interval. # C: O(1)
    pub fn warning_ratelimit_burst(&self) -> u32 {
        self.log_controls.warning.burst.load(Ordering::Relaxed)
    }

    /// Replace the live warning-log burst. # C: O(1)
    pub fn set_warning_ratelimit_burst(&self, value: u32) -> vfs::KResult<()> {
        self.log_controls.warning.set_burst(value)
    }

    /// General-message rate-limit interval in milliseconds. # C: O(1)
    pub fn msg_ratelimit_interval_ms(&self) -> u32 {
        self.log_controls.message.interval_ms.load(Ordering::Relaxed)
    }

    /// Replace the live general-message interval. # C: O(1)
    pub fn set_msg_ratelimit_interval_ms(&self, value: u32) -> vfs::KResult<()> {
        self.log_controls.message.set_interval_ms(value)
    }

    /// General messages admitted during one interval. # C: O(1)
    pub fn msg_ratelimit_burst(&self) -> u32 {
        self.log_controls.message.burst.load(Ordering::Relaxed)
    }

    /// Replace the live general-message burst. # C: O(1)
    pub fn set_msg_ratelimit_burst(&self, value: u32) -> vfs::KResult<()> {
        self.log_controls.message.set_burst(value)
    }

    /// Warning calls made since this mount was opened. # C: O(1)
    pub fn warning_count(&self) -> u32 {
        self.log_controls.warning_count.load(Ordering::Relaxed)
    }

    /// General-message calls made since this mount was opened. # C: O(1)
    pub fn msg_count(&self) -> u32 {
        self.log_controls.message_count.load(Ordering::Relaxed)
    }

    pub(crate) fn allow_error_log(&self) -> bool {
        self.log_controls.error.allow_at(timekeeper::monotonic_ns())
    }

    fn allow_warning_log_at(&self, now_ns: u64) -> bool {
        self.log_controls.warning_count.fetch_add(1, Ordering::Relaxed);
        self.log_controls.warning.allow_at(now_ns)
    }

    fn allow_message_log_at(&self, now_ns: u64) -> bool {
        self.log_controls.message_count.fetch_add(1, Ordering::Relaxed);
        self.log_controls.message.allow_at(now_ns)
    }

    pub(crate) fn warn_mmp_read_failure(&self) {
        if self.allow_warning_log_at(timekeeper::monotonic_ns()) {
            klog::write_raw(b"EXT4-fs warning: error while reading MMP block\n");
        }
    }

    pub(crate) fn message_remount_readonly(&self) {
        if self.allow_message_log_at(timekeeper::monotonic_ns()) {
            klog::write_raw(b"EXT4-fs: remounting filesystem read-only\n");
        }
    }

    pub(crate) fn message_unmount(&self) {
        if self.allow_message_log_at(timekeeper::monotonic_ns()) {
            klog::write_raw(b"EXT4-fs: unmounting filesystem\n");
        }
    }

    pub(crate) fn message_error_report(&self, record: crate::errstat::ErrRecord) {
        if self.allow_message_log_at(timekeeper::monotonic_ns()) {
            klog::write_raw(b"EXT4-fs: error count since last fsck: ");
            klog::write_dec_u64(u64::from(record.count));
            klog::write_raw(b"\n");
        }
        write_error_event(b"EXT4-fs: initial error time=", record.first);
        write_error_event(b"EXT4-fs: last error time=", record.last);
    }

    #[cfg(test)]
    pub(crate) fn allow_error_log_at_for_tests(&self, now_ns: u64) -> bool {
        self.log_controls.error.allow_at(now_ns)
    }

    #[cfg(test)]
    pub(crate) fn allow_warning_log_at_for_tests(&self, now_ns: u64) -> bool {
        self.allow_warning_log_at(now_ns)
    }

    #[cfg(test)]
    pub(crate) fn allow_message_log_at_for_tests(&self, now_ns: u64) -> bool {
        self.allow_message_log_at(now_ns)
    }
}

fn write_error_event(prefix: &'static [u8], event: crate::errstat::ErrEvent) {
    if !event.is_set() { return; }
    klog::write_raw(prefix); klog::write_dec_u64(event.time_secs);
    klog::write_raw(b" inode="); klog::write_dec_u64(u64::from(event.ino));
    klog::write_raw(b" block="); klog::write_dec_u64(event.block);
    klog::write_raw(b" code="); klog::write_dec_u64(u64::from(event.errcode));
    klog::write_raw(b"\n");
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
