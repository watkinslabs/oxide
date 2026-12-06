// AF_UNIX stream send from a deferred-copy iterator: each record is copied
// only after the queue can take it, and errors after progress report progress.

use alloc::vec::Vec;
use core::cell::Cell;

use crate::stream_source::{send_stream_source, stream_record_len, STREAM_FRAGS_MAX, STREAM_HEAD_MAX};
use crate::Error;

/// Send-buffer default a stream socket starts with.
const SNDBUF: usize = 212_992;
/// One software-presented 1280x633 XRGB frame plus its request header.
const FRAME: usize = 3_244_068;

/// User iovec stand-in that counts copied bytes and may fault past a mark.
struct Source { segs: Vec<Vec<u8>>, consumed: usize, copied: Cell<usize>, fault_at: usize }

impl Source {
    fn new(segs: Vec<Vec<u8>>) -> Self {
        Self { segs, consumed: 0, copied: Cell::new(0), fault_at: usize::MAX }
    }
    fn total(&self) -> usize { self.segs.iter().map(Vec::len).sum() }
}

impl vfs::WriteSource for Source {
    fn remaining(&self) -> usize { self.total() - self.consumed }
    fn copy_prefix(&self, len: usize) -> vfs::KResult<Vec<Vec<u8>>> {
        if self.consumed + len > self.fault_at { return Err(vfs::VfsError::Efault); }
        let (mut skip, mut left, mut out) = (self.consumed, len, Vec::new());
        for seg in &self.segs {
            if skip >= seg.len() { skip -= seg.len(); continue; }
            let take = left.min(seg.len() - skip);
            if take != 0 { out.push(seg[skip..skip + take].to_vec()); }
            left -= take;
            skip = 0;
            if left == 0 { break; }
        }
        self.copied.set(self.copied.get() + len);
        Ok(out)
    }
    fn advance(&mut self, len: usize) { self.consumed += len; }
}

fn pattern(len: usize) -> Vec<u8> { (0..len).map(|i| (i * 7 + i / 251) as u8).collect() }

fn drain(pair: &net::UnixPair, out: &mut Vec<u8>) {
    loop {
        let bytes = pair.read(net::UnixEnd::B, 1 << 20);
        if bytes.is_empty() { return; }
        out.extend_from_slice(&bytes);
    }
}

#[test]
fn record_len_is_half_sndbuf_and_one_head_plus_frags() {
    assert_eq!(stream_record_len(10, SNDBUF), 10);
    assert_eq!(stream_record_len(FRAME, SNDBUF), STREAM_HEAD_MAX + STREAM_FRAGS_MAX);
    assert_eq!(stream_record_len(FRAME, 4096), 4096 / 2 - 64);
}

#[test]
fn nonblocking_writev_copies_only_what_the_queue_admits() {
    let _graph = crate::test_support::scm_graph();
    let pair = net::UnixPair::new();
    let data = pattern(FRAME);
    let mut source = Source::new(alloc::vec![data.clone(), Vec::new()]);
    let sent = send_stream_source(&pair, net::UnixEnd::A, SNDBUF, false, &mut source,
        |_| Err(Error::Eagain));
    assert_eq!(sent, Ok(SNDBUF));
    assert_eq!(vfs::WriteSource::remaining(&source), FRAME - SNDBUF);
    // The queue-full probe re-copies at most one record; the rest of the
    // iterator is never touched.
    assert!(source.copied.get() <= SNDBUF + 2 * stream_record_len(FRAME, SNDBUF),
        "copied {} for {} accepted", source.copied.get(), SNDBUF);
    let mut got = Vec::new();
    drain(&pair, &mut got);
    assert_eq!(got, data[..SNDBUF]);
    // Full queue, nothing admitted: EAGAIN, nothing consumed.
    let sent = send_stream_source(&pair, net::UnixEnd::A, 0, false, &mut source, |_| Err(Error::Eagain));
    assert_eq!(sent, Err(Error::Eagain));
    assert_eq!(vfs::WriteSource::remaining(&source), FRAME - SNDBUF);
}

#[test]
fn blocking_writev_transfers_every_byte_across_segments() {
    let _graph = crate::test_support::scm_graph();
    let pair = net::UnixPair::new();
    let (a, b) = (pattern(70_001), pattern(FRAME));
    let mut source = Source::new(alloc::vec![a.clone(), Vec::new(), b.clone()]);
    let mut got = Vec::new();
    let mut waits = 0;
    let sent = send_stream_source(&pair, net::UnixEnd::A, SNDBUF, false, &mut source, |_| {
        waits += 1;
        drain(&pair, &mut got);
        Ok(())
    });
    drain(&pair, &mut got);
    assert_eq!(sent, Ok(a.len() + b.len()));
    assert!(waits > 0);
    assert_eq!(got.len(), a.len() + b.len());
    assert!(got[..a.len()] == a[..] && got[a.len()..] == b[..]);
    assert!(source.copied.get() <= got.len() + 2 * waits * stream_record_len(FRAME, SNDBUF));
}

#[test]
fn errors_after_progress_report_progress() {
    let _graph = crate::test_support::scm_graph();
    let pair = net::UnixPair::new();
    let mut source = Source::new(alloc::vec![pattern(FRAME)]);
    source.fault_at = 100_000;
    let sent = send_stream_source(&pair, net::UnixEnd::A, SNDBUF, false, &mut source, |_| Ok(()));
    let first = stream_record_len(FRAME, SNDBUF);
    assert_eq!(sent, Ok(first * 2));
    let mut fresh = Source::new(alloc::vec![pattern(10)]);
    fresh.fault_at = 0;
    assert_eq!(send_stream_source(&pair, net::UnixEnd::A, SNDBUF, false, &mut fresh, |_| Ok(())),
        Err(Error::Efault));
    pair.release_end(net::UnixEnd::B);
    let mut late = Source::new(alloc::vec![pattern(10)]);
    assert_eq!(send_stream_source(&pair, net::UnixEnd::A, SNDBUF, false, &mut late, |_| Ok(())),
        Err(Error::Epipe));
}

/// Matched workload: one nonblocking 3 MiB present drained by the peer,
/// whole-iterator import (previous shape) against per-record copy.
#[test]
#[ignore]
fn bench_frame_present() {
    let _graph = crate::test_support::scm_graph();
    let data = pattern(FRAME);
    let iters = 20;
    let pair = net::UnixPair::new();
    let mut sink = Vec::new();
    let t = std::time::Instant::now();
    for _ in 0..iters {
        let mut done = 0;
        while done < FRAME {
            let mut whole = alloc::vec![0u8; FRAME - done];
            whole.copy_from_slice(&data[done..]);
            let mut payload = Vec::with_capacity(whole.len());
            payload.extend_from_slice(&whole);
            done += pair.write_with_rights_bounded(net::UnixEnd::A, &payload,
                net::GcRights::from_files(Vec::new()), false, SNDBUF).unwrap();
            sink.clear(); drain(&pair, &mut sink);
        }
    }
    let old = t.elapsed() / iters;
    let t = std::time::Instant::now();
    for _ in 0..iters {
        let mut source = Source::new(alloc::vec![data.clone()]);
        while vfs::WriteSource::remaining(&source) != 0 {
            send_stream_source(&pair, net::UnixEnd::A, SNDBUF, false, &mut source,
                |_| Err(Error::Eagain)).unwrap();
            sink.clear(); drain(&pair, &mut sink);
        }
    }
    let new = t.elapsed() / iters;
    std::println!("frame present: whole-import={:?} per-record={:?}", old, new);
}
