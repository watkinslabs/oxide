// Foreground-VT tty endpoints of the keyboard: the flip-buffer sink and the
// DECCKM query, plus the event clock. The tty live layer exists only in the
// kernel and in hosted test builds; any other hosted build has no VT tty to
// feed. Hosted builds have no monotonic clock; their clock reads zero.

#[cfg(any(target_os = "oxide-kernel", test))]
mod imp {
    /// Linux `put_queue`: stage one byte for the foreground VT. # C: O(1)
    pub(crate) fn put_queue(b: u8) { tty::live::input_push_byte(b); }
    /// Foreground VT application-cursor mode. # C: O(1) + query
    pub(crate) fn app_cursor() -> bool { tty::live::fg_app_cursor() }
}

#[cfg(not(any(target_os = "oxide-kernel", test)))]
mod imp {
    /// # C: O(1)
    pub(crate) fn put_queue(_: u8) {}
    /// # C: O(1)
    pub(crate) fn app_cursor() -> bool { false }
}

#[cfg(target_os = "oxide-kernel")]
mod clock {
    const NSEC_PER_MSEC: u64 = 1_000_000;
    /// Monotonic milliseconds. # C: O(1)
    pub(crate) fn now_ms() -> u64 { timekeeper::monotonic_ns() / NSEC_PER_MSEC }
}

#[cfg(not(target_os = "oxide-kernel"))]
mod clock {
    /// # C: O(1)
    pub(crate) fn now_ms() -> u64 { 0 }
}

pub(crate) use clock::now_ms;
pub(crate) use imp::{app_cursor, put_queue};
