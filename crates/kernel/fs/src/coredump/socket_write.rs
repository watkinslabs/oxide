// Bounded AF_UNIX stream writes by the kernel collector.

use net::{UnixEnd, UnixPair};
use net::unix_sock::{stream::ArmStreamWrite, UnixStreamSendError};
use super::stream::Chunk;

pub(super) fn send(pair: &UnixPair, end: UnixEnd, cap: usize, bytes: &[u8],
    mut interrupted: impl FnMut() -> bool) -> Chunk {
    let mut sent = 0;
    while sent < bytes.len() {
        match pair.write_bounded(end, &bytes[sent..], cap) {
            Ok(0) | Err(UnixStreamSendError::PeerClosed) => break,
            Ok(n) => { sent += n; continue; }
            Err(UnixStreamSendError::WouldBlock) => {}
        }
        match pair.arm_stream_write(end, cap, 0) {
            ArmStreamWrite::Retry => continue,
            ArmStreamWrite::PeerClosed => break,
            ArmStreamWrite::Parked => {
                let queue = pair.writer_waiters(end);
                if interrupted() { queue.cancel_current_park(); break }
                // SAFETY: the peer's queue registered this writer and released its ring lock.
                unsafe { queue.wait() }
                queue.remove_current();
                if interrupted() { break }
            }
        }
    }
    if sent == 0 && !bytes.is_empty() { Chunk::Refused } else { Chunk::Took(sent) }
}
