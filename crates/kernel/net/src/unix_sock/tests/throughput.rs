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

/// A receive spanning several owned records hands the reader each record's own
/// allocation, in order, with no intermediate snapshot; the bytes arrive whole.
#[test]
fn multi_record_receive_reads_record_allocations_in_place() {
    let _serial = test_guard();
    let pair = UnixPair::new();
    let records: Vec<Vec<u8>> = (0..4u8).map(|i| alloc::vec![i.wrapping_mul(31).wrapping_add(7); 36_544]).collect();
    let ptrs: Vec<*const u8> = records.iter().map(|r| r.as_ptr()).collect();
    for r in &records { assert!(pair.write_owned(UnixEnd::A, r.clone(), 1 << 20, false).is_ok()); }
    // `clone` gives each queued record its own allocation: capture those.
    let queued: Vec<*const u8> = {
        let g = pair.a_to_b.lock();
        g.records.iter().filter_map(|r| r.owned.as_ref().map(|c| c.as_ptr())).collect()
    };
    assert_eq!(queued.len(), 4);
    assert!(queued.iter().zip(&ptrs).all(|(q, p)| q != p));
    let mut seen = Vec::new();
    let got = pair.read_stream_parts(UnixEnd::B, 1 << 20, false, 0, false, None, false, |parts, _, _| {
        seen = parts.iter().map(|p| (p.as_ptr(), p.len())).collect::<Vec<_>>();
        let flat: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        let n = flat.len();
        Ok::<_, ()>((flat, n))
    }).unwrap().unwrap().0;
    assert_eq!(seen, queued.iter().map(|&p| (p, 36_544)).collect::<Vec<_>>(), "parts are the queued allocations");
    assert_eq!(got, records.concat());
}

/// A receive that starts inside one record and stops inside a later one, then
/// continues into bytes held by the borrowed buffer, delivers exactly the
/// logical stream.
#[test]
fn partial_multi_record_receive_spans_owned_and_borrowed_bytes() {
    let _serial = test_guard();
    let pair = UnixPair::new();
    let a: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
    let b: Vec<u8> = (0..1000u32).map(|i| (i * 3) as u8).collect();
    let c: Vec<u8> = (0..500u32).map(|i| (i * 7 + 1) as u8).collect();
    assert!(pair.write_owned(UnixEnd::A, a.clone(), 1 << 20, false).is_ok());
    assert!(pair.write_owned(UnixEnd::A, b.clone(), 1 << 20, false).is_ok());
    assert_eq!(pair.write_bounded(UnixEnd::A, &c, 1 << 20), Ok(500));
    let all = [a, b, c].concat();
    assert_eq!(pair.read(UnixEnd::B, 800), all[..800].to_vec());
    let mid = pair.read_stream_parts(UnixEnd::B, 1500, false, 0, false, None, false, |parts, _, _| {
        let flat: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        let n = flat.len();
        Ok::<_, ()>((flat, n))
    }).unwrap().unwrap().0;
    assert_eq!(mid, all[800..2300].to_vec());
    assert_eq!(pair.read(UnixEnd::B, 1 << 20), all[2300..].to_vec());
}

/// A peek continuing at a logical offset inside a later record starts there.
#[test]
fn peek_at_offset_starts_inside_the_right_record() {
    let _serial = test_guard();
    let pair = UnixPair::new();
    let a: Vec<u8> = (0..700u32).map(|i| i as u8).collect();
    let b: Vec<u8> = (0..900u32).map(|i| (i * 5 + 3) as u8).collect();
    assert!(pair.write_owned(UnixEnd::A, a.clone(), 1 << 20, false).is_ok());
    assert!(pair.write_owned(UnixEnd::A, b.clone(), 1 << 20, false).is_ok());
    let all = [a, b].concat();
    let got = pair.read_stream_parts(UnixEnd::B, 400, true, 1000, false, None, false, |parts, _, _| {
        let flat: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        let n = flat.len();
        Ok::<_, ()>((flat, n))
    }).unwrap().unwrap().0;
    assert_eq!(got, all[1000..1400].to_vec());
}

/// Matched bench: one 4 MB X put-image frame as the stream send path queues it
/// (36 544-byte records under a 212 992-byte cap), drained by a receiver that
/// takes everything queued per call. `snapshot` is the receive shape before
/// B3977 (flatten the queued records into one buffer, then copy); `in_place`
/// hands the records to the copy directly. `zeroed`/`unzeroed` are the two
/// record-fill shapes on the send side.
#[test]
#[ignore]
fn bench_frame_4m_record_receive() {
    let _serial = test_guard();
    const FRAME: usize = 4_096_036;
    const RECORD: usize = 36_544;
    const CAP: usize = 212_992;
    let src = alloc::vec![0x5au8; FRAME];
    let mut dst = alloc::vec![0u8; FRAME];
    let run = |in_place: bool, zeroed: bool, dst: &mut Vec<u8>| {
        let pair = UnixPair::new();
        let (mut sent, mut got) = (0usize, 0usize);
        while got < FRAME {
            while sent < FRAME && pair.a_to_b.lock().queued_len() < CAP {
                let n = RECORD.min(FRAME - sent);
                let rec = if zeroed {
                    let mut v = alloc::vec![0u8; n]; v.copy_from_slice(&src[sent..sent + n]); v
                } else {
                    let mut v = Vec::with_capacity(n); v.extend_from_slice(&src[sent..sent + n]); v
                };
                assert!(pair.write_owned(UnixEnd::A, rec, usize::MAX, false).is_ok());
                sent += n;
            }
            let at = got;
            if in_place {
                pair.read_stream_parts(UnixEnd::B, FRAME - got, false, 0, false, None, false, |parts, _, _| {
                    let mut o = at;
                    for p in parts { dst[o..o + p.len()].copy_from_slice(p); o += p.len(); }
                    Ok::<_, ()>(((), o - at))
                }).unwrap().unwrap();
            } else {
                pair.read_stream_with_offset(UnixEnd::B, FRAME - got, false, 0, false, None, false, |flat, _, _| {
                    // `flat` is the snapshot the pre-B3977 receive built.
                    dst[at..at + flat.len()].copy_from_slice(flat);
                    Ok::<_, ()>(((), flat.len()))
                }).unwrap().unwrap();
            }
            got = FRAME - pair.a_to_b.lock().queued_len() - (FRAME - sent);
        }
    };
    for (name, in_place, zeroed) in [("before: zeroed records + snapshot receive", false, true),
                                     ("after: unzeroed records + in-place receive", true, false)] {
        let iters = 50;
        let t = std::time::Instant::now();
        for _ in 0..iters { run(in_place, zeroed, &mut dst); }
        std::println!("{name}: {:?} per 4 MB frame", t.elapsed() / iters);
        assert!(dst.iter().all(|&b| b == 0x5a));
    }
}
