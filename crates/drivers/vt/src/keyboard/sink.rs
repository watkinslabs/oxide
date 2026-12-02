// Foreground-VT tty endpoints of the keyboard: the flip-buffer sink and the
// DECCKM query. The tty live layer exists only in the kernel and in hosted
// test builds; any other hosted build has no VT tty to feed.

#[cfg(any(target_os = "oxide-kernel", test))]
mod imp {
    /// Linux `put_queue`: stage one byte for the foreground VT. # C: O(1)
    pub(crate) fn put_queue(b: u8) { tty::live::input_push_byte(b); }
    /// Foreground VT application-cursor mode. # C: O(1) + query
    pub(crate) fn app_cursor() -> bool { tty::live::fg_app_cursor() }
}

#[cfg(not(any(target_os = "oxide-kernel", test)))]
mod imp {
    pub(crate) fn put_queue(_: u8) {}
    pub(crate) fn app_cursor() -> bool { false }
}

pub(crate) use imp::{app_cursor, put_queue};
