//! Windows-side state of one socket and the readiness decisions made over
//! it: which host readiness to watch, how host readiness becomes
//! `AFD_POLL_*` events, which events are posted to an event-select or
//! message-select owner, and which errors are remembered per event.

use alloc::{sync::Arc, vec::Vec};
use syscall::errno::Errno;
use vfs::{POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT, POLL_PRI};
use super::uapi::*;
use crate::nt_object::NtEvent;

/// Connection state of a Windows socket.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Conn { Listening, Unconnected, Connecting, Connected, Connectionless }

/// One stored Windows socket address.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct WinAddr { pub bytes: [u8; WIN_SOCKADDR_MAX], pub len: usize }

impl WinAddr {
    pub const EMPTY: Self = Self { bytes: [0; WIN_SOCKADDR_MAX], len: 0 };
    /// Address from encoded bytes; a longer input is cut to the largest form. # C: O(1)
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let len = bytes.len().min(WIN_SOCKADDR_MAX);
        let mut out = Self::EMPTY;
        out.bytes[..len].copy_from_slice(&bytes[..len]);
        out.len = len;
        out
    }
    pub fn as_bytes(&self) -> &[u8] { &self.bytes[..self.len] }
}

/// Facts about a socket's queued operations the readiness decisions need.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Queued { pub read: bool, pub write: bool, pub accept: bool, pub accept_recv: bool }

/// A message a message-select owner is posted.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SockMessage { pub window: u64, pub message: u32, pub wparam: u64, pub lparam: u64 }

/// Windows-side state; `ty == 0` until `IOCTL_AFD_WINE_CREATE`.
pub struct SockState {
    pub family: u16,
    pub ty: u16,
    pub proto: u16,
    pub conn: Conn,
    /// Selected `AFD_POLL_*` events.
    pub mask: u32,
    /// Events signalled and not yet consumed by `IOCTL_AFD_GET_EVENTS`.
    pub pending: u32,
    /// Events already reported; not selected again until a call resets them.
    pub reported: u32,
    pub event: Option<Arc<NtEvent>>,
    pub window: u64,
    pub message: u32,
    pub wparam: u64,
    /// Host errno remembered per event bit.
    pub errors: [i32; AFD_POLL_BIT_COUNT],
    pub connect_time_ns: u64,
    pub addr: WinAddr,
    pub peer_addr: WinAddr,
    pub rcvbuf: u32,
    pub sndbuf: u32,
    pub rcvtimeo: u32,
    pub sndtimeo: u32,
    pub rd_shutdown: bool,
    pub wr_shutdown: bool,
    pub wr_shutdown_pending: bool,
    pub hangup: bool,
    pub aborted: bool,
    pub nonblocking: bool,
    pub bound: bool,
    pub reset: bool,
    pub reuseaddr: bool,
    pub exclusiveaddruse: bool,
}

impl Default for SockState { fn default() -> Self { Self::new() } }

impl SockState {
    pub const fn new() -> Self {
        Self { family: 0, ty: 0, proto: 0, conn: Conn::Unconnected, mask: 0, pending: 0, reported: 0, event: None,
            window: 0, message: 0, wparam: 0, errors: [0; AFD_POLL_BIT_COUNT], connect_time_ns: 0,
            addr: WinAddr::EMPTY, peer_addr: WinAddr::EMPTY, rcvbuf: 0, sndbuf: 0, rcvtimeo: 0, sndtimeo: 0,
            rd_shutdown: false, wr_shutdown: false, wr_shutdown_pending: false, hangup: false, aborted: false,
            nonblocking: false, bound: false, reset: false, reuseaddr: false, exclusiveaddruse: false }
    }

    /// Whether `IOCTL_AFD_WINE_CREATE` has run. # C: O(1)
    pub fn initialized(&self) -> bool { self.ty != 0 }

    /// Whether this is a TCP stream socket. # C: O(1)
    pub fn is_tcp(&self) -> bool {
        (self.family == WS_AF_INET || self.family == WS_AF_INET6) && self.ty == WS_SOCK_STREAM
    }

    /// `AFD_POLL_*` flags host readiness `event` stands for. A never-connected
    /// connection-mode socket reports neither write nor hangup. # C: O(1)
    pub fn poll_flags(&self, mut event: u32, oobinline: bool) -> u32 {
        let mut flags = 0;
        if self.conn == Conn::Unconnected { event &= !(POLL_OUT | POLL_HUP); }
        if event & POLL_IN != 0 { flags |= if self.conn == Conn::Listening { AFD_POLL_ACCEPT } else { AFD_POLL_READ }; }
        if event & POLL_PRI != 0 { flags |= if oobinline { AFD_POLL_READ } else { AFD_POLL_OOB }; }
        if event & POLL_OUT != 0 { flags |= AFD_POLL_WRITE; }
        if self.conn == Conn::Connected { flags |= AFD_POLL_CONNECT; }
        if event & POLL_HUP != 0 { flags |= AFD_POLL_HUP; }
        if event & POLL_ERR != 0 { flags |= AFD_POLL_CONNECT_ERR; }
        if self.reset { flags |= AFD_POLL_RESET; }
        flags
    }

    /// Host readiness a poll for `flags` watches; `None` for a socket that
    /// is not watched at all (never connected). # C: O(1)
    pub fn poll_interest(&self, flags: u32, oobinline: bool) -> Option<u32> {
        if self.conn == Conn::Unconnected { return None; }
        let mut ev = 0;
        if flags & (AFD_POLL_READ | AFD_POLL_ACCEPT) != 0 { ev |= POLL_IN; }
        if flags & AFD_POLL_HUP != 0 && self.ty == WS_SOCK_STREAM { ev |= POLL_IN; }
        if flags & AFD_POLL_OOB != 0 { ev |= if oobinline { POLL_IN } else { POLL_PRI }; }
        if flags & AFD_POLL_WRITE != 0 { ev |= POLL_OUT; }
        Some(ev)
    }

    /// Host readiness a poll request's issue scan delivers for an entry
    /// asking `flags`, given the host's current readiness `revents`; `None`
    /// when the entry is not scanned (never connected). The scan polls the
    /// entry's own interest, not `interest`: an aborted or reset socket the
    /// pump no longer watches still answers a new request's write or
    /// connect interest. # C: O(1)
    pub fn issue_scan_event(&self, flags: u32, oobinline: bool, revents: u32) -> Option<u32> {
        self.poll_interest(flags, oobinline).map(|ev| revents & (ev | POLL_ERR | POLL_HUP))
    }

    /// Host readiness the socket watches; `None` when it is not watched, so
    /// not even an error or hangup is reported. `polls` is the union of the
    /// pending poll requests' interest for this socket. # C: O(1)
    pub fn interest(&self, queued: Queued, polls: u32) -> Option<u32> {
        if !self.initialized() { return None; }
        let mask = self.mask & !self.reported;
        let mut ev = polls;
        match self.conn {
            Conn::Unconnected => return None,
            Conn::Connecting => return Some(POLL_OUT),
            Conn::Listening => if queued.accept || mask & AFD_POLL_ACCEPT != 0 { ev |= POLL_IN; },
            Conn::Connected | Conn::Connectionless => {
                if self.hangup && self.wr_shutdown && !self.wr_shutdown_pending { return None; }
                if self.aborted || self.reset { return None; }
                if queued.accept_recv { ev |= POLL_IN; }
                else if queued.read { ev |= POLL_IN | POLL_PRI; }
                else {
                    if !self.hangup {
                        if mask & AFD_POLL_READ != 0 { ev |= POLL_IN; }
                        if mask & AFD_POLL_OOB != 0 { ev |= POLL_PRI; }
                    }
                    if self.conn == Conn::Connected && mask & AFD_POLL_HUP != 0 && self.reported & AFD_POLL_READ == 0 { ev |= POLL_IN; }
                }
                if queued.write { ev |= POLL_OUT; }
                else if !self.wr_shutdown && mask & AFD_POLL_WRITE != 0 { ev |= POLL_OUT; }
            }
        }
        Some(ev)
    }

    /// Fold host `SO_ERROR` value `so_error` into the per-event errors and
    /// return the error the event reports. A connectionless socket ignores
    /// unreachable and reset reports (and drops `POLL_ERR`); a reset or
    /// broken pipe marks a connected socket reset. # C: O(1)
    pub fn absorb_error(&mut self, so_error: i32, event: Option<&mut u32>) -> i32 {
        let mut error = so_error;
        match self.conn {
            Conn::Unconnected => {}
            Conn::Connecting => {
                if error != 0 { self.errors[AFD_POLL_BIT_CONNECT_ERR] = error; } else { error = self.errors[AFD_POLL_BIT_CONNECT_ERR]; }
            }
            Conn::Listening => {
                if error != 0 { self.errors[AFD_POLL_BIT_ACCEPT] = error; } else { error = self.errors[AFD_POLL_BIT_ACCEPT]; }
            }
            Conn::Connectionless | Conn::Connected => {
                if self.conn == Conn::Connectionless && [Errno::Enetunreach, Errno::Ehostunreach, Errno::Econnreset].iter().any(|e| *e as i32 == error) {
                    if let Some(event) = event { *event &= !POLL_ERR; }
                    return 0;
                }
                if error == Errno::Econnreset as i32 || error == Errno::Epipe as i32 { self.reset = true; error = 0; }
                else if error != 0 { self.errors[AFD_POLL_BIT_HUP] = error; }
                else { error = self.errors[AFD_POLL_BIT_HUP]; }
            }
        }
        error
    }

    /// Whether a host-readiness transition needs a one-byte peek to tell a
    /// stream's end from data. # C: O(1)
    pub fn needs_hangup_peek(&self, event: u32) -> bool {
        matches!(self.conn, Conn::Connected | Conn::Connectionless) && !self.reset
            && self.ty == WS_SOCK_STREAM && event & POLL_IN != 0
    }

    /// State transition for host readiness `event`; returns the event the
    /// dispatchers see. `peek` is the one-byte peek's result (bytes or host
    /// errno) when `needs_hangup_peek` asked for it. # C: O(1)
    pub fn transition(&mut self, mut event: u32, peek: Option<Result<usize, i32>>, error: &mut i32, now_ns: u64) -> u32 {
        match self.conn {
            Conn::Unconnected | Conn::Listening => {}
            Conn::Connecting => {
                if event & (POLL_ERR | POLL_HUP) != 0 { self.conn = Conn::Unconnected; event &= !POLL_OUT; }
                else if event & POLL_OUT != 0 {
                    self.conn = Conn::Connected;
                    self.connect_time_ns = now_ns;
                    self.errors[AFD_POLL_BIT_CONNECT_ERR] = 0;
                }
            }
            Conn::Connected | Conn::Connectionless => {
                if self.reset { event &= !(POLL_IN | POLL_ERR | POLL_HUP); }
                let mut hangup_seen = false;
                if self.ty == WS_SOCK_STREAM && event & POLL_IN != 0 {
                    match peek {
                        Some(Ok(0)) => { hangup_seen = true; event &= !POLL_IN; }
                        Some(Err(errno)) => {
                            event &= !POLL_IN;
                            if errno == Errno::Econnreset as i32 || errno == Errno::Epipe as i32 { self.reset = true; }
                            else if errno != Errno::Eagain as i32 {
                                *error = errno;
                                event |= POLL_ERR;
                                self.errors[AFD_POLL_BIT_HUP] = errno;
                            }
                        }
                        _ => {}
                    }
                }
                if hangup_seen { self.hangup = true; }
                else if event & (POLL_HUP | POLL_ERR) != 0 { self.aborted = true; }
                if hangup_seen { event |= POLL_HUP; }
            }
        }
        event
    }

    /// Post one event bit once until it is reset; true when the selected
    /// event object must be set. # C: O(1)
    pub fn post_event(&mut self, bit: usize) -> bool {
        let event = 1u32 << bit;
        if self.reported & event != 0 { return false; }
        self.pending |= event;
        self.reported |= event;
        self.mask & event != 0 && self.event.is_some()
    }

    /// Post the events host readiness `event` stands for in state `prev`;
    /// returns whether the select event must be set and the messages a
    /// message-select owner is posted. # C: O(bits)
    pub fn dispatch_events(&mut self, prev: Conn, event: u32) -> (bool, Vec<SockMessage>) {
        let mut set = false;
        match prev {
            Conn::Unconnected => {}
            Conn::Connecting => {
                if event & POLL_OUT != 0 { set |= self.post_event(AFD_POLL_BIT_CONNECT); set |= self.post_event(AFD_POLL_BIT_WRITE); }
                if event & (POLL_ERR | POLL_HUP) != 0 { set |= self.post_event(AFD_POLL_BIT_CONNECT_ERR); }
            }
            Conn::Listening => if event & (POLL_IN | POLL_ERR | POLL_HUP) != 0 { set |= self.post_event(AFD_POLL_BIT_ACCEPT); },
            Conn::Connected | Conn::Connectionless => {
                if self.reset { set |= self.post_event(AFD_POLL_BIT_RESET); }
                if event & POLL_IN != 0 { set |= self.post_event(AFD_POLL_BIT_READ); }
                if event & POLL_OUT != 0 { set |= self.post_event(AFD_POLL_BIT_WRITE); }
                if event & POLL_PRI != 0 { set |= self.post_event(AFD_POLL_BIT_OOB); }
                if event & (POLL_ERR | POLL_HUP) != 0 { set |= self.post_event(AFD_POLL_BIT_HUP); }
            }
        }
        (set, self.take_messages())
    }

    /// Messages for every pending selected event, in posting order; the
    /// pending set is consumed. Nothing without a message-select window. # C: O(bits)
    pub fn take_messages(&mut self) -> Vec<SockMessage> {
        let mut out = Vec::new();
        if self.window == 0 { return out; }
        let events = self.pending & self.mask;
        for bit in EVENT_BITORDER {
            if events & (1 << bit) == 0 { continue; }
            let lparam = if bit == AFD_POLL_BIT_RESET { FD_CLOSE | (WSAECONNABORTED << 16) }
                else { afd_poll_flag_to_win32(1 << bit) | (super::status::wsa_error(self.errors[bit]) << 16) };
            out.push(SockMessage { window: self.window, message: self.message, wparam: self.wparam, lparam: u64::from(lparam) });
        }
        self.pending = 0;
        out
    }

    /// `IOCTL_AFD_GET_EVENTS`: the pending selected events and the status of
    /// each event's error; the selected pending events are consumed. # C: O(bits)
    pub fn take_events(&mut self) -> (u32, [u32; AFD_POLL_BIT_COUNT]) {
        let flags = self.pending & self.mask;
        let mut status = [0u32; AFD_POLL_BIT_COUNT];
        for (slot, errno) in status.iter_mut().zip(self.errors.iter()) { *slot = super::status::ntstatus(*errno); }
        self.pending &= !self.mask;
        (flags, status)
    }

    /// First remembered event error, for `SO_ERROR` after the host's. # C: O(bits)
    pub fn first_error(&self) -> i32 { self.errors.iter().copied().find(|e| *e != 0).unwrap_or(0) }

    /// Consume event bits `bits`: they may be posted again. # C: O(1)
    pub fn reset_events(&mut self, bits: u32) { self.pending &= !bits; self.reported &= !bits; }
}

/// `WSAAsyncSelect` flags for `AFD_POLL_*` flags. # C: O(bits)
pub fn afd_poll_flag_to_win32(flags: u32) -> u32 {
    const MAP: [u32; 9] = [FD_READ, FD_OOB, FD_WRITE, FD_CLOSE, FD_CLOSE, 0, FD_CONNECT, FD_ACCEPT, FD_CONNECT];
    MAP.iter().enumerate().filter(|(bit, _)| flags & (1 << bit) != 0).fold(0, |acc, (_, flag)| acc | flag)
}
