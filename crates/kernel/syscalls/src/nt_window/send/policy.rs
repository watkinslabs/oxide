//! Message-call send policy: which client send flavour runs, how it waits,
//! which messages it refuses, and which windows a broadcast reaches. Decision
//! code only; `entry.rs` carries it out.

/// Client send flavours of the message call, by selector.
pub(crate) const SEND_MESSAGE: u64 = 0x02b1;
pub(crate) const SEND_MESSAGE_TIMEOUT: u64 = 0x02b3;
pub(crate) const SEND_NOTIFY_MESSAGE: u64 = 0x02b7;
/// `SendMessageTimeout` flags.
pub(crate) const SMTO_BLOCK: u32 = 0x0001;
pub(crate) const SMTO_ABORTIFHUNG: u32 = 0x0002;
/// Broadcast targets: every top-level window.
pub(crate) const HWND_BROADCAST: u64 = 0xffff;
pub(crate) const HWND_TOPMOST: u64 = u64::MAX;
/// Last errors the send flavours leave.
pub(crate) const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;
pub(crate) const ERROR_MESSAGE_SYNC_ONLY: u32 = 1159;
pub(crate) const ERROR_TIMEOUT: u32 = 1460;
/// `send_message_timeout_params` (64-bit client): flags, timeout, then the result.
pub(crate) const TIMEOUT_PARAMS_BYTES: usize = 8;
pub(crate) const TIMEOUT_RESULT_OFFSET: u64 = 8;
/// First message number no broadcast carries, and the first registered one it does.
const WM_USER: u32 = 0x0400;
const FIRST_REGISTERED: u32 = 0xc000;
/// Style bits telling a child window from a top-level one.
const WS_CHILD: u32 = 0x4000_0000;
const WS_POPUP: u32 = 0x8000_0000;
const NS_PER_MS: u64 = 1_000_000;

/// How one waited send waits for its reply.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Wait {
    /// Monotonic deadline; zero waits without one.
    pub deadline_ns: u64,
    /// Do not run this thread's own incoming sends while waiting.
    pub block: bool,
    /// Fail at once when the receiving thread is hung.
    pub abort_if_hung: bool,
}

/// `SendMessageTimeout`'s wait: a timeout of zero or `INFINITE` waits without
/// a deadline; a negative one counts as zero (the reference reads it signed).
/// # C: O(1)
pub(crate) const fn timeout_wait(flags: u32, timeout_ms: u32, now_ns: u64) -> Wait {
    const INFINITE: u32 = u32::MAX;
    let deadline_ns = if timeout_ms == 0 || timeout_ms == INFINITE { 0 } else {
        let ms = if (timeout_ms as i32) < 0 { 0 } else { timeout_ms as u64 };
        let at = now_ns.saturating_add(ms * NS_PER_MS); if at == 0 { 1 } else { at }
    };
    Wait { deadline_ns, block: flags & SMTO_BLOCK != 0, abort_if_hung: flags & SMTO_ABORTIFHUNG != 0 }
}

/// # C: O(1)
pub(crate) const fn is_broadcast(hwnd: u64) -> bool { hwnd == HWND_BROADCAST || hwnd == HWND_TOPMOST }

/// System and registered messages are broadcast; application-private ones are not. # C: O(1)
pub(crate) const fn broadcastable(message: u32) -> bool { message < WM_USER || message >= FIRST_REGISTERED }

/// A broadcast skips pure child windows. # C: O(1)
pub(crate) const fn broadcast_reaches(style: u32) -> bool { style & (WS_POPUP | WS_CHILD) != WS_CHILD }

#[cfg(test)]
#[path = "tests/policy.rs"]
mod tests;
