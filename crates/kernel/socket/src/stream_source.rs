// AF_UNIX SOCK_STREAM send from a deferred-copy iterator: user bytes are
// copied one bounded record at a time, after the record is admitted, never
// the whole iterator up front. A nonblocking 3 MiB writev that the queue can
// take 208 KiB of copies ~208 KiB, not 3 MiB twice.

use alloc::vec::Vec;

use crate::{Error, KResult};

/// Page granule a stream record's head and fragments are sized in.
pub(crate) const STREAM_PAGE: usize = 4096;
/// Head bytes left in one page after the shared-info trailer (x86_64 layout).
pub(crate) const STREAM_HEAD_MAX: usize = STREAM_PAGE - 320;
/// Fragment bytes one stream record may carry beside its head.
pub(crate) const STREAM_FRAGS_MAX: usize = 32 * 1024;
/// Bytes reserved below half the send buffer so two records stay in flight.
pub(crate) const STREAM_SNDBUF_SLACK: usize = 64;

/// Payload bytes of the next stream record: at most half the send buffer less
/// slack (two records in flight), and at most one head plus fragment area.
/// # C: O(1)
pub(crate) fn stream_record_len(left: usize, sndbuf: usize) -> usize {
    let half = (sndbuf >> 1).saturating_sub(STREAM_SNDBUF_SLACK).max(1);
    left.min(half).min(STREAM_HEAD_MAX + STREAM_FRAGS_MAX)
}

/// Copy the next `len` source bytes into one owned record. # C: O(len)
fn copy_record(source: &dyn vfs::WriteSource, len: usize) -> KResult<Vec<u8>> {
    let mut parts = source.copy_prefix(len).map_err(Error::from)?;
    if parts.len() == 1 { return Ok(parts.pop().unwrap()); }
    let mut record = Vec::new();
    record.try_reserve_exact(len).map_err(|_| Error::Enomem)?;
    for part in &parts { record.extend_from_slice(part); }
    Ok(record)
}

/// Send `source` into `pair` from `end`, one record per iteration. `wait` is
/// called when the queue admitted nothing; `Ok` retries, `Err` stops. Errors
/// after a partial transfer report the transferred count (`sent ?: err`).
/// Consumes exactly the accepted bytes from `source`.
/// # C: O(accepted + record) per call
pub(crate) fn send_stream_source<W>(pair: &net::UnixPair, end: net::UnixEnd, cap: usize,
    implicit_cred: bool, source: &mut dyn vfs::WriteSource, mut wait: W) -> KResult<usize>
where W: FnMut(usize) -> KResult<()>
{
    let len = source.remaining();
    let mut total = 0usize;
    let stop = |total: usize, error: Error| if total != 0 { Ok(total) } else { Err(error) };
    #[cfg(feature = "debug-present-lat")]
    let lat = klog::latwin::active().is_some() && len >= (1 << 20);
    #[cfg(feature = "debug-present-lat")]
    let clock = || klog::monotonic_ns().unwrap_or(0);
    #[cfg(feature = "debug-present-lat")]
    let mut wait = |left: usize| {
        let t = clock();
        let r = wait(left);
        if lat { klog::latwin::acc_add(klog::latwin::ACC_TX_WAIT, clock() - t); klog::latwin::acc_add(klog::latwin::ACC_TX_WAITS, 1); }
        r
    };
    while total < len {
        let size = stream_record_len(len - total, cap);
        #[cfg(feature = "debug-present-lat")]
        let t = clock();
        let record = copy_record(source, size);
        #[cfg(feature = "debug-present-lat")]
        let t = if lat { let n = clock(); klog::latwin::acc_add(klog::latwin::ACC_TX_COPY, n - t); klog::latwin::acc_add(klog::latwin::ACC_TX_RECORDS, 1); n } else { t };
        let record = match record {
            Ok(record) => record,
            Err(error) => return stop(total, error),
        };
        #[cfg(feature = "debug-present-lat")]
        crate::present_scan::trace(&record, true);
        let queued = match pair.write_owned(end, record, cap, implicit_cred) {
            Ok(n) => Ok(n),
            Err((net::unix_sock::UnixStreamSendError::WouldBlock, record)) =>
                pair.write_with_rights_bounded(end, &record, net::GcRights::from_files(Vec::new()),
                    implicit_cred, cap),
            Err((error, _)) => Err(error),
        };
        #[cfg(feature = "debug-present-lat")]
        if lat { klog::latwin::acc_add(klog::latwin::ACC_TX_WRITE, clock() - t); }
        match queued {
            Ok(n) => { source.advance(n); total += n; }
            Err(net::unix_sock::UnixStreamSendError::PeerClosed) => return stop(total, Error::Epipe),
            Err(net::unix_sock::UnixStreamSendError::WouldBlock) => {
                if let Err(error) = wait(len - total) { return stop(total, error); }
            }
        }
    }
    Ok(total)
}
