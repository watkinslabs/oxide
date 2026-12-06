//! The user-mode callback table user32 publishes in its PEB: the ids window
//! work calls back through, and the synchronous callback owner (`31fd`).
//!
//! Module manifest: `sync_layout.rs` builds the user-stack images; `sync.rs`
//! runs a callback level and completes it on `NtCallbackReturn`, and serves a
//! Unix library's `KeUserModeCallback`; `unix_admit.rs` decides whether that
//! call may run.

/// Callback ordinals, in the order the client's callback table declares them.
/// The kernel issues no id outside this list (`31fd§1`).
pub(crate) const NT_USER_CALL_ENUM_DISPLAY_MONITOR: u32 = 1;
pub(crate) const NT_USER_CALL_WIN_EVENT_HOOK: u32 = 3;
pub(crate) const NT_USER_CALL_WIN_PROC: u32 = 4;
pub(crate) const NT_USER_CALL_WINDOWS_HOOK: u32 = 5;
pub(crate) const NT_USER_COPY_IMAGE: u32 = 6;
pub(crate) const NT_USER_DRAW_SCROLL_BAR: u32 = 8;
pub(crate) const NT_USER_FREE_CACHED_CLIPBOARD_DATA: u32 = 10;
pub(crate) const NT_USER_INIT_BUILTIN_CLASSES: u32 = 13;
pub(crate) const NT_USER_LOAD_IMAGE: u32 = 15;
pub(crate) const NT_USER_RENDER_SYNTHESIZED_FORMAT: u32 = 18;

// Synchronous callback user-stack images (`31fd§3`).
#[path = "nt_user_callback/sync_layout.rs"]
pub(crate) mod sync_layout;
#[path = "nt_user_callback/sync.rs"]
pub(crate) mod sync;
#[path = "nt_user_callback/unix_admit.rs"]
pub(crate) mod unix_admit;

#[cfg(test)]
#[path = "nt_user_callback/tests.rs"]
mod tests;
#[cfg(test)]
#[path = "nt_user_callback/tests/unix_admit.rs"]
mod unix_admit_tests;
