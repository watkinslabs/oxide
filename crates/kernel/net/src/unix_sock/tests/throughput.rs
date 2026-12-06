use super::*;
use alloc::vec::Vec;

/// Borrowed-queue bytes survive ring wraparound, offset peeks and partial drains.
#[test]
fn borrowed_queue_copies_across_wrap() {
    let _serial = test_guard();
    let pair = UnixPair::new();
    let mut expect: alloc::collections::VecDeque<u8> = alloc::collections::VecDeque::new();
    let mut next = 0u8;
    for round in 0..64usize {
        let n = 1 + (round * 37) % 300;
        let data: Vec<u8> = (0..n).map(|_| { next = next.wrapping_add(13); next }).collect();
        assert_eq!(pair.write_bounded(UnixEnd::A, &data, 1 << 20), Ok(n));
        expect.extend(&data);
        let peek = pair.peek(UnixEnd::B, 7, false);
        assert_eq!(peek, expect.iter().take(7).copied().collect::<Vec<u8>>());
        let got = pair.read(UnixEnd::B, n / 2 + 1);
        let want: Vec<u8> = expect.drain(..got.len()).collect();
        assert_eq!(got, want);
    }
    assert_eq!(pair.read(UnixEnd::B, 1 << 20), expect.into_iter().collect::<Vec<u8>>());
}

/// Matched bench: one 208 KiB record through the borrowed and owned queues.
#[test]
#[ignore]
fn bench_stream_record_208k() {
    let _serial = test_guard();
    let pair = UnixPair::new();
    let data = alloc::vec![0x5au8; 212_992];
    let iters = 200;
    let t = std::time::Instant::now();
    for _ in 0..iters {
        assert_eq!(pair.write_bounded(UnixEnd::A, &data, 212_992), Ok(212_992));
        let mut got = 0;
        while got < data.len() { got += pair.read(UnixEnd::B, 1 << 20).len(); }
    }
    let borrowed = t.elapsed() / iters;
    let t = std::time::Instant::now();
    for _ in 0..iters {
        assert_eq!(pair.write_owned(UnixEnd::A, data.clone(), 212_992, false).ok(), Some(212_992));
        let mut got = 0;
        while got < data.len() { got += pair.read(UnixEnd::B, 1 << 20).len(); }
    }
    let owned = t.elapsed() / iters;
    std::println!("borrowed={:?} owned={:?}", borrowed, owned);
}
