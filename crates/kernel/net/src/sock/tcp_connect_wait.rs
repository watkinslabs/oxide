use crate::netdev::NetError;
use crate::sock::{drain_loopback, InetSocket};
use crate::stack::TcpConnectWait;
use crate::stack::TcpEntry;

/// Blocking wait for an active open to settle. `pending` is what an expired
/// `SO_SNDTIMEO` reports: `EINPROGRESS` for the connect that started the
/// attempt, `EALREADY` for a later one. Success marks the socket connected;
/// a closed transport reports its error and returns the socket to
/// unconnected. # C: blocks until Established or Closed
pub(crate) fn connect_wait_established(
    sock: &InetSocket,
    entry: &alloc::sync::Arc<TcpEntry>,
    pending: NetError) -> Result<(), NetError>
{
    let deadline_ns = crate::sock_clock::compute_deadline_ns(
        sock.opts.base.sndtimeo_ns.load(core::sync::atomic::Ordering::Acquire));
    loop {
        drain_loopback();
        #[cfg(target_os = "oxide-kernel")]
        // Linux `__inet_stream_connect`:
        // `err = sock_intr_errno(timeo);` where `timeo = sock_sndtimeo(...)`.
        if sched::live::interruptible_work_pending_self() {
            return Err(crate::sock_intr::sock_intr_net(deadline_ns));
        }
        if crate::sock_clock::deadline_expired(deadline_ns) {
            // Linux leaves the active open in progress when SO_SNDTIMEO
            // expires; the socket stays connecting.
            return Err(pending);
        }
        match entry.arm_connect_wait(deadline_ns) {
            TcpConnectWait::Established => {
                sock.set_conn_state(super::connect_state::SS_CONNECTED);
                return Ok(());
            }
            TcpConnectWait::Closed =>
                return Err(super::tcp_disconnect::reap_failed_connect(sock, entry)),
            TcpConnectWait::Parked => {
                // SAFETY: arm_connect_wait registered current under conn.
                unsafe { entry.poll_subs.sleep().wait(); }
                entry.poll_subs.sleep().remove_current();
            }
        }
    }
}
