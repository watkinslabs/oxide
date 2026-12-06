// Write boundaries when ordinary sends carry no implicit credentials (neither
// endpoint asked for them). Every send stays its own record: a descriptor
// batch ends the receive after its own bytes, and a credential-less write is a
// writer distinct from one stamped with a credential.
use crate::{classify_files, UnixEnd, UnixPair};
use super::{anon_file, test_guard};

const CAP: usize = 1 << 20;

fn send_fds(pair: &UnixPair, data: &[u8], n: usize) {
    let fds = (0..n).map(|_| anon_file()).collect();
    pair.write_with_rights_bounded(UnixEnd::A, data, classify_files(fds), false, CAP).unwrap();
}

// The send path: owned transfer onto an empty queue, else the borrowed copy.
fn send_plain_as(pair: &UnixPair, data: &[u8], implicit_cred: bool) {
    if pair.write_owned(UnixEnd::A, data.to_vec(), CAP, implicit_cred).is_err() {
        pair.write_with_rights_bounded(UnixEnd::A, data, classify_files(alloc::vec![]),
            implicit_cred, CAP).unwrap();
    }
}

fn send_plain(pair: &UnixPair, data: &[u8]) { send_plain_as(pair, data, false) }

#[test]
fn descriptors_arrive_only_with_the_bytes_of_the_write_that_carried_them() {
    let _serial = test_guard();
    // Bus client pattern: plain call, fd-bearing call, plain call, fd-bearing
    // call, back to back; the bus reads with a large buffer.
    let pair = UnixPair::new();
    send_plain(&pair, b"call1");
    send_fds(&pair, b"call2", 2);
    send_plain(&pair, b"call3");
    send_plain(&pair, b"call4");
    send_fds(&pair, b"call5", 1);
    let (data, files, _) = pair.read_stream(UnixEnd::B, 4096);
    assert_eq!(data, b"call1call2", "plain bytes glue before a descriptor batch, never after it");
    assert_eq!(files.len(), 2);
    let (data, files, _) = pair.read_stream(UnixEnd::B, 4096);
    assert_eq!(data, b"call3call4call5");
    assert_eq!(files.len(), 1);
    assert!(pair.read_stream(UnixEnd::B, 4096).0.is_empty());
}

#[test]
fn chunked_reads_spanning_messages_keep_each_batch_with_its_write() {
    let _serial = test_guard();
    let pair = UnixPair::new();
    send_fds(&pair, b"AAAAAA", 1);
    send_plain(&pair, b"BBBB");
    send_fds(&pair, b"CCCCCC", 3);
    send_plain(&pair, b"DD");
    // Fixed small receive buffer: the first chunk ends inside A.
    let mut got = alloc::vec::Vec::new();
    loop {
        let (data, files, _) = pair.read_stream(UnixEnd::B, 4);
        if data.is_empty() { break; }
        got.push((data, files.len()));
    }
    // A partly drained write ends its receive; a batch rides the first byte of
    // its write delivered, and a fully drained batch-bearing write ends the run.
    let expect: &[(&[u8], usize)] = &[(b"AAAA", 1), (b"AABB", 0), (b"BBCC", 3), (b"CCCC", 0),
        (b"DD", 0)];
    assert_eq!(got.len(), expect.len(), "{:?}", got);
    for ((data, n), (want, wn)) in got.iter().zip(expect) {
        assert_eq!((data.as_slice(), *n), (*want, *wn));
    }
}

#[test]
fn bytes_queued_before_the_receiver_enabled_passcred_are_a_distinct_writer() {
    let _serial = test_guard();
    let pair = UnixPair::new();
    // Queued while neither side asked for credentials.
    send_plain(&pair, b"early");
    // The receiver then enabled SO_PASSCRED, so the next send is stamped.
    send_plain_as(&pair, b"late", true);
    let (data, _, _) = pair.read_stream_passcred(UnixEnd::B, 64, true);
    assert_eq!(data, b"early", "a credential-less write is never glued to a stamped one");
    assert_eq!(pair.read_stream_passcred(UnixEnd::B, 64, true).0, b"late");
}

#[test]
fn a_credential_less_write_after_a_stamped_one_is_a_distinct_writer() {
    let _serial = test_guard();
    let pair = UnixPair::new();
    send_plain_as(&pair, b"stamped", true);
    send_plain(&pair, b"bare");
    assert_eq!(pair.read_stream_passcred(UnixEnd::B, 64, true).0, b"stamped");
    assert_eq!(pair.read_stream_passcred(UnixEnd::B, 64, true).0, b"bare");
    // Without credential passing the identity change is no boundary.
    let plain = UnixPair::new();
    send_plain_as(&plain, b"stamped", true);
    send_plain(&plain, b"bare");
    assert_eq!(plain.read_stream(UnixEnd::B, 64).0, b"stampedbare");
}

#[test]
fn every_credential_free_plain_write_keeps_its_record() {
    let _serial = test_guard();
    let pair = UnixPair::new();
    send_plain(&pair, b"one");
    send_plain(&pair, b"two");
    let g = pair.a_to_b.lock();
    assert_eq!(g.records.len(), 2, "one record per write even without ancillary data");
    assert!(g.records.iter().all(|record| record.rights.is_empty() && record.cred.is_none()));
    drop(g);
    assert_eq!(pair.read_stream(UnixEnd::B, 64).0, b"onetwo");
}
