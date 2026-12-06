//! Window-procedure calls (`31fd`): the one owner that runs a window's
//! procedure from kernel work — sizes and packs the message, runs the
//! procedure hooks, enters the client's window-procedure callback through
//! `nt_user_callback::sync` and copies the reply back.
//!
//! Module manifest:
//! - `uapi.rs`   — message numbers, 64-bit record sizes, call/hook record layouts.
//! - `memory.rs` — lParam address space (client memory or a kernel record), string reads.
//! - `size.rs`   — packed and reply size per message.
//! - `pack.rs`   — the packed record the procedure receives.
//! - `params.rs` — `win_proc_params`, procedure flavours, payload and reply split.
//! - `result.rs` — reply copy-back into the caller's lParam.
//! - `hook.rs`   — `win_hook_params` and the procedure-hook records.
//! - `cbt.rs`    — `WH_CBT` codes, records, copy-back and veto.
//! - `cross.rs`  — packing a send for another process and its reply copy-back.
//! - `kernel.rs` — live call: window snapshot, hooks, callback, usercopy (target-gated).
//! - `tests/`    — sizing coverage, packing, header, copy-back and hook layouts.

#[path = "winproc/uapi.rs"]
pub(crate) mod uapi;
#[path = "winproc/memory.rs"]
pub(crate) mod memory;
#[path = "winproc/size.rs"]
pub(crate) mod size;
#[path = "winproc/pack.rs"]
pub(crate) mod pack;
#[path = "winproc/params.rs"]
pub(crate) mod params;
#[path = "winproc/result.rs"]
pub(crate) mod result;
#[path = "winproc/hook.rs"]
pub(crate) mod hook;
#[path = "winproc/cbt.rs"]
pub(crate) mod cbt;
#[path = "winproc/cross.rs"]
pub(crate) mod cross;
#[cfg(target_os = "oxide-kernel")]
#[path = "winproc/kernel.rs"]
mod kernel;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use kernel::{call_cbt, call_hook, call_msg_filter, call_packed, call_timer_proc, call_window_proc, call_window_proc_header, dispatch_message, window_call_header};
#[cfg(target_os = "oxide-kernel")]
pub(crate) use kernel::User as UserMemory;

pub(crate) use memory::LParam;
#[cfg(any(test, target_os = "oxide-kernel"))]
pub(crate) use memory::KERNEL_LPARAM;
pub(crate) use uapi::{CharMapping, MessageType};

/// What the caller's delivery decides about one procedure call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CallKind {
    /// How the message was sent; `OtherProcess` packs string inputs too.
    pub message: MessageType,
    /// Sender and receiver are the same thread (the procedure hooks' wParam).
    pub same_thread: bool,
    /// Whose `WM_CHAR` mapping an A→W conversion applies.
    pub mapping: CharMapping,
    /// The message is ANSI for the destination.
    pub ansi_dst: bool,
}

impl CallKind {
    /// A message the window manager itself sends a window of the calling
    /// thread: Unicode, same thread, the send mapping.
    pub(crate) const SENT: Self = Self { message: MessageType::Unicode, same_thread: true,
        mapping: CharMapping::SendMessage, ansi_dst: false };
}

#[cfg(test)]
#[path = "winproc/tests.rs"]
mod tests;
