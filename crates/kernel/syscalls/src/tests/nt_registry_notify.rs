// The notification stream's handshake over a real socket pair, record
// reassembly across arbitrary read splits, and early-fired ids.

extern crate std;

use super::*;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

struct Socket(UnixStream);
impl Stream for Socket {
    fn send(&self, bytes: &[u8]) -> Result<usize, crate::nt_registry_exchange::Fault> { (&self.0).write(bytes).map_err(|_| crate::nt_registry_exchange::Fault::Broken) }
    fn receive(&self, bytes: &mut [u8]) -> Result<usize, crate::nt_registry_exchange::Fault> { (&self.0).read(bytes).map_err(|_| crate::nt_registry_exchange::Fault::Broken) }
}

/// The attach frame is `len u32, NOTIFY_ATTACH, token u64`, and the attach
/// holds only once the service echoes the same token.
#[test]
fn attach_sends_the_frame_and_waits_for_the_echo() {
    for (echo, admitted) in [(0x1122_3344_5566_7788u64, true), (7, false)] {
        let (kernel, mut service) = UnixStream::pair().unwrap();
        let peer = std::thread::spawn(move || {
            let mut frame = [0u8; 13];
            service.read_exact(&mut frame).unwrap();
            service.write_all(&echo.to_le_bytes()).unwrap();
            frame
        });
        assert_eq!(attach(&Socket(kernel), 0x1122_3344_5566_7788).is_some(), admitted);
        let frame = peer.join().unwrap();
        assert_eq!(&frame[..5], &[9, 0, 0, 0, registry_wire::NOTIFY_ATTACH]);
        assert_eq!(u64::from_le_bytes(frame[5..].try_into().unwrap()), 0x1122_3344_5566_7788);
    }
    let (kernel, service) = UnixStream::pair().unwrap();
    drop(service);
    assert!(attach(&Socket(kernel), 1).is_none(), "a closed service attaches nothing");
}

#[test]
fn records_reassemble_across_any_split() {
    let ids = [1u64, 0x4000_0000_0000_0005, u64::MAX];
    let bytes: Vec<u8> = ids.iter().flat_map(|id| id.to_le_bytes()).collect();
    for split in 1..bytes.len() {
        let mut records = Records::default(); let mut out = Vec::new();
        for chunk in bytes.chunks(split) { records.feed(chunk, &mut out); }
        assert_eq!(out, ids, "split {split}");
    }
}

#[test]
fn an_id_fired_before_its_watch_is_claimed_once_and_the_backlog_is_bounded() {
    let mut early = Unclaimed::default();
    early.keep(5);
    assert!(early.claim(5));
    assert!(!early.claim(5));
    for id in 0..(MAX_UNCLAIMED as u64 + 1) { early.keep(100 + id); }
    assert!(!early.claim(100), "the oldest is dropped past the bound");
    assert!(early.claim(100 + MAX_UNCLAIMED as u64));
}
