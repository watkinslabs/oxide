use alloc::{vec::Vec};

use vfs;

use super::{UnixPair, UnixStreamError, UnixStreamSendError};
use super::super::{GcRights, UnixEnd};
#[cfg(feature = "debug-dbus")]
use super::trace::trace_dbus_stream;

impl UnixPair {
    /// Append `data` from `end` into the ring it writes to.
    /// Returns the number of bytes accepted (full byte count for v1).
    /// # C: O(data.len())
    pub fn write(&self, end: UnixEnd, data: &[u8]) -> Result<usize, UnixStreamError> {
        self.write_bounded(end, data, usize::MAX).map_err(|_| UnixStreamError::PeerClosed)
    }

    /// Append as many bytes as fit under the sender's queue cap. # C: O(data.len())
    pub fn write_bounded(&self, end: UnixEnd, data: &[u8], cap: usize) -> Result<usize, UnixStreamSendError> {
        self.write_inner(end, data, GcRights::from_files(Vec::new()), None, true, cap, false, None)
    }

    /// Enqueue an already-imported payload by transferring its allocation into
    /// the receive queue. Callers use this only when the whole payload fits.
    /// # C: O(1) amortized
    pub fn write_owned(&self, end: UnixEnd, data: Vec<u8>, cap: usize)
        -> Result<usize, (UnixStreamSendError, Vec<u8>)> {
        let len = data.len();
        let mut owned = Some(data);
        let result = self.write_inner(end, &[], GcRights::from_files(Vec::new()),
            None, true, cap, false, Some(&mut owned));
        match result {
            Ok(_) => Ok(len),
            Err(e) => Err((e, owned.take().unwrap())),
        }
    }

    /// Transfer a syscall-imported payload, omitting the ancillary record when
    /// neither endpoint requested an implicit sender identity. # C: O(1)
    pub fn write_owned_maybe_cred(&self, end: UnixEnd, data: Vec<u8>, cap: usize,
        implicit_cred: bool) -> Result<usize, (UnixStreamSendError, Vec<u8>)> {
        let len = data.len();
        let mut owned = Some(data);
        let result = self.write_inner(end, &[], GcRights::from_files(Vec::new()),
            None, implicit_cred, cap, false, Some(&mut owned));
        match result {
            Ok(_) => Ok(len),
            Err(e) => Err((e, owned.take().unwrap())),
        }
    }

    /// Append `data` plus a SCM_RIGHTS burst, tagging the fds to the
    /// stream offset of `data`'s first byte so the peer's recvmsg
    /// delivers them exactly with that byte (Linux skb-`fp` semantics)
    /// rather than popping them ahead of their D-Bus message.
    /// # C: O(data.len() + fds)
    pub fn write_with_fds(&self, end: UnixEnd, data: &[u8], fds: Vec<vfs::FileRef>) -> Result<usize, UnixStreamError> {
        self.write_with_rights(end, data, GcRights::from_files(fds))
    }

    /// Enqueue a classified canonical SCM_RIGHTS batch. # C: O(data.len() + rights)
    pub fn write_with_rights(&self, end: UnixEnd, data: &[u8], rights: GcRights) -> Result<usize, UnixStreamError> {
        self.write_inner(end, data, rights, None, true, usize::MAX, false, None).map_err(|_| UnixStreamError::PeerClosed)
    }

    /// Enqueue one rights-bearing stream segment under a byte cap. # C: O(data.len() + rights)
    pub fn write_with_rights_bounded(&self, end: UnixEnd, data: &[u8], rights: GcRights,
        cap: usize) -> Result<usize, UnixStreamSendError>
    { self.write_inner(end, data, rights, None, true, cap, false, None) }

    /// Syscall stream send with Linux's conditional implicit-credential rule.
    /// # C: O(data.len() + rights)
    pub fn write_with_rights_bounded_maybe_cred(&self, end: UnixEnd, data: &[u8],
        rights: GcRights, implicit_cred: bool, cap: usize) -> Result<usize, UnixStreamSendError>
    { self.write_inner(end, data, rights, None, implicit_cred, cap, false, None) }

    /// Enqueue rights with an explicitly validated SCM_CREDENTIALS record. # C: O(data.len() + rights)
    pub fn write_with_rights_and_creds(&self, end: UnixEnd, data: &[u8], rights: GcRights, creds: (u32, u32, u32)) -> Result<usize, UnixStreamError> {
        self.write_inner(end, data, rights, Some(creds), true, usize::MAX, false, None).map_err(|_| UnixStreamError::PeerClosed)
    }

    /// Enqueue one credential-bearing stream segment under a byte cap. # C: O(data.len() + rights)
    pub fn write_with_rights_and_creds_bounded(&self, end: UnixEnd, data: &[u8], rights: GcRights,
        creds: (u32, u32, u32), cap: usize) -> Result<usize, UnixStreamSendError>
    { self.write_inner(end, data, rights, Some(creds), true, cap, false, None) }

    /// `oob` marks the byte as the one awaiting `recv(MSG_OOB)`; its offset is
    /// recorded under the same ring lock that queues it, so no concurrent
    /// in-band write can be mistaken for it. # C: O(data.len() + rights)
    pub(super) fn write_inner(&self, end: UnixEnd, data: &[u8], rights: GcRights,
        supplied_creds: Option<(u32, u32, u32)>, implicit_cred: bool, cap: usize, oob: bool,
        owned: Option<&mut Option<Vec<u8>>>) -> Result<usize, UnixStreamSendError> {
        let owned_data = owned.as_ref().and_then(|slot| slot.as_ref()).map(Vec::as_slice);
        let data_len = owned_data.map_or(data.len(), |payload| payload.len());
        if data_len == 0 { return Ok(0); }
        // DIAG (debug-dbus): dump AF_UNIX SOCK_STREAM messages that mention the
        // login1 session interface or carry a D-Bus error reply. dbus-broker
        // relays every method call/reply through these streams, so this captures
        // mutter's Properties.GetAll on /org/freedesktop/login1/session/<id> AND
        // logind's reply (method_return or org.freedesktop.DBus.Error.*). D-Bus
        // encodes object paths / interface / error names as inline ASCII, so a
        // substring scan of the wire buffer surfaces the exact failing call -
        // pinning why mutter's get_session_proxy() returns NULL ("no matching
        // session"). Default-off; zero bytes on the hot path.
        #[cfg(feature = "debug-dbus")]
        trace_dbus_stream(owned_data.unwrap_or(data));
        let stable_cred = match end { UnixEnd::A => self.cred_a.get(), UnixEnd::B => self.cred_b.get() }.ids();
        let sender_cred = match supplied_creds {
            Some(ids) => Some(crate::unix_sock::MsgCred::from_supplied(ids)),
            None if implicit_cred => Some(crate::unix_sock::MsgCred::of_current(stable_cred)),
            None => None,
        };
        if self.peer_gone(end) { return Err(UnixStreamSendError::PeerClosed); }
        // Descriptor-free traffic never enters the AF_UNIX cycle graph. The
        // transition pin exists only to bridge publishing SCM_RIGHTS edges;
        // taking it for every ordinary byte write adds two atomic operations
        // to a queue that the collector cannot reach through this message.
        let transition = if rights.is_empty() {
            None
        } else {
            let receiver = self.gc_node(end.other());
            let transition = receiver.pin();
            rights.register(&receiver);
            Some(transition)
        };
        let mut g = match end {
            UnixEnd::A => self.a_to_b.lock(),
            UnixEnd::B => self.b_to_a.lock(),
        };
        if self.peer_gone(end) || g.closed_writer || g.reader_shutdown {
            return Err(UnixStreamSendError::PeerClosed);
        }
        let take = core::cmp::min(data_len, cap.saturating_sub(g.queued_len()));
        if take == 0 { return Err(UnixStreamSendError::WouldBlock); }
        // Do not publish ancillary state until ownership is certain. A queued
        // owned record must be all-or-nothing; the caller retries it through
        // the borrowed path when the existing queue prevents transfer.
        if owned.is_some() && (take != data_len || !g.buf.is_empty()) {
            return Err(UnixStreamSendError::WouldBlock);
        }
        // Tag the burst to the offset of the first byte of THIS write so a
        // reader delivers it with (never before) that byte.
        if !rights.is_empty() {
            // [SCMW] AF_UNIX SOCK_STREAM SCM_RIGHTS send probe: logs the
            // sender vpid + fd count of every fd-carrying write. On the
            // D-Bus system bus the only fd-carrying stream messages are
            // logind's CreateSessionWithPIDFD (leader pidfd) and its reply
            // (session_fd), so this maps every hop of the two-hop broker
            // relay with near-zero noise. Kept permanently behind the
            // `debug-scmfd` cargo feature (default-off).
            #[cfg(feature = "debug-scmfd")]
            {
                let vpid = sched::live::current().map(|c| c.visible_pid()).unwrap_or(0);
                klog::write_raw(b"[SCMW pid=");
                klog::write_dec_u64(vpid as u64);
                klog::write_raw(b" nfds=");
                klog::write_dec_u64(rights.len() as u64);
                klog::write_raw(b"]\n");
            }
        }
        if !rights.is_empty() || sender_cred.is_some() {
            let off = g.produced;
            g.ancillary.push_back((off, rights, sender_cred));
        }
        if oob { g.oob = Some(g.produced); }
        if let Some(payload) = owned {
            debug_assert_eq!(take, data_len);
            debug_assert!(g.buf.is_empty());
            g.append_owned(payload.take().unwrap());
        } else {
            g.append_borrowed(&data[..take]);
        }
        let n = take;
        g.produced += n as u64;
        drop(g);
        drop(transition);
        // Urgent arrival signals the RECEIVER's owner (Linux `sk_send_sigurg`
        // on the peer socket), unconditionally: neither `O_ASYNC` nor a
        // fasync registration is required, which is what makes a plain
        // `fcntl(F_SETOWN)` receiver see the signal at all. The `F_SETSIG`
        // half rides the `POLL_PRI` readiness wake below — its one owner —
        // and is not raised here.
        if oob { crate::sock::oob_notify::sk_send_sigurg(self.gc_node(end.other()).owner_file()); }
        #[cfg(target_os = "oxide-kernel")]
        {
            // debug-syscost DIAG: log dbus-broker's / polkit's connected-socket
            // writes (pair ptr + end + nbytes) to trace the polkit-broker reply
            // path. dbus-broker writing end A to a_to_b IS the reply polkit waits
            // for on its ppoll (fd=6, empty read queue = no reply landed).
            #[cfg(feature = "debug-syscost")]
            {
                let cur = sched::live::current();
                let target = cur.map(|c| {
                    c.security.creds.euid.load(core::sync::atomic::Ordering::Acquire) == 1000
                        || c.with_exe_path(|p| p.map(|s| s.contains("dbus-broker") || s.contains("polkit")).unwrap_or(false))
                }).unwrap_or(false);
                if target {
                    if let Some(c) = cur {
                        let nm = c.exe_path().unwrap_or_default();
                        klog::write_raw(b"[UXWRITE tid="); klog::write_dec_u64(c.tid as u64);
                        klog::write_raw(b" comm="); klog::write_raw(nm.as_bytes());
                        klog::write_raw(b" pair="); klog::write_hex_u64(self as *const _ as u64);
                        klog::write_raw(if matches!(end, UnixEnd::A) { b" end=A" } else { b" end=B" });
                        klog::write_raw(b" n="); klog::write_dec_u64(n as u64);
                        klog::write_raw(b"]\n");
                    }
                }
            }
        }
        // Writer on `end` feeds the ring the OTHER end reads from.
        let waiters = match end {
            UnixEnd::A => &self.a_to_b_waiters,
            UnixEnd::B => &self.b_to_a_waiters,
        };
        if waiters.has_waiters() { waiters.wake_all(); }
        // Targeted epoll wake, ungated: a wake that only compiles into the
        // kernel target is one the hosted suite can never prove fires. An
        // out-of-band byte also raises the receiver's priority readiness,
        // which is what a description that asked for signal-driven I/O turns
        // into `SIGURG`.
        let events = if oob { vfs::POLL_IN | vfs::POLL_PRI } else { vfs::POLL_IN };
        super::super::wake_peer_subs(self, end, events);
        Ok(n)
    }
}
