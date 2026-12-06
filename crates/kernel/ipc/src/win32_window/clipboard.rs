//! Window-station clipboard: format store, sequence number, viewer chain and
//! format listeners. One owner; the syscall shim holds no clipboard state.
//!
//! Module manifest:
//! - `formats.rs`  — clipboard format identifiers and the synthesis table.
//! - `store.rs`    — format store, get/set requests, enumeration.
//! - `transaction.rs` — open/close/empty/release and close-time synthesis.
//! - `listeners.rs` — viewer chain, listeners, window/thread cleanup.
//! - `cache.rs`    — per-process client handle cache.
//! - `client.rs`   — client read loop: cache, render, retry.
//! - `tests/`      — admission ladder, synthesis, listener and client contracts.

use alloc::vec::Vec;
use super::WindowId;

#[path = "clipboard/formats.rs"]
mod formats;
pub use formats::{CF_BITMAP, CF_DIB, CF_DIBV5,
    CF_ENHMETAFILE, CF_LOCALE, CF_MAX, CF_METAFILEPICT, CF_OEMTEXT, CF_PALETTE, CF_TEXT, CF_UNICODETEXT, SYNTHESIS};
#[path = "clipboard/cache.rs"]
mod cache;
pub use cache::{release_kind, CacheRelease, CachedFormat, ClientCache};
#[path = "clipboard/client.rs"]
pub mod client;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ClipboardError {
    /// A second thread holds the clipboard open on a different window.
    InvalidLockSequence,
    /// The operation requires this thread to hold the open transaction.
    NotOpen,
    InvalidParameter,
    /// A named window does not exist.
    InvalidWindow,
    NoMemory,
    /// No such format is present in the store.
    NotFound,
    /// The viewer chain has to be walked by the caller with WM_CHANGECBCHAIN.
    Pending,
    InvalidOwner,
    /// The stored bytes exceed the caller's buffer; the reply names the size.
    BufferOverflow,
}

/// The record a get-data request answers beside its bytes: the format a
/// synthesized entry derives from, the stored size, the entry's sequence
/// number and the owner that renders a delayed entry.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct GetReply { pub from: u32, pub total: u64, pub seqno: u32, pub owner: Option<WindowId> }

/// One stored format. `data` absent marks a delay-rendered format; `from`
/// names the format a synthesized entry would be generated from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClipFormat { pub id: u32, pub from: u32, pub seqno: u32, pub data: Option<Vec<u8>> }

/// What a close, release or cleanup owes. `updates` counts the content
/// changes the transaction made: each posts WM_CLIPBOARDUPDATE to every
/// listener once; an unchanged transaction posts nothing. `viewer`, when
/// named, receives WM_DRAWCLIPBOARD with `owner`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
pub struct ClipboardNotify { pub viewer: Option<WindowId>, pub owner: Option<WindowId>, pub updates: u32 }

pub struct ClipboardManager {
    open_thread: Option<u64>, open_window: Option<WindowId>,
    owner: Option<WindowId>, viewer: Option<WindowId>,
    lcid: u32, seqno: u32, open_seqno: u32, rendering: u32,
    formats: Vec<ClipFormat>, format_map: u32,
    listeners: Vec<WindowId>,
}

#[path = "clipboard/store.rs"]
mod store;
#[path = "clipboard/transaction.rs"]
mod transaction;
#[path = "clipboard/listeners.rs"]
mod listeners;

impl Default for ClipboardManager { fn default() -> Self { Self::new() } }

#[cfg(test)]
#[path = "clipboard/tests/admission.rs"]
mod admission_tests;
#[cfg(test)]
#[path = "clipboard/tests/synthesis.rs"]
mod synthesis_tests;
#[cfg(test)]
#[path = "clipboard/tests/client.rs"]
mod client_tests;
