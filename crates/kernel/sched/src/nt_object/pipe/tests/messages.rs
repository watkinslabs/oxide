//! Message framing, quota-held writes, flush, peek and transceive.

use alloc::vec::Vec;

use super::connection_tests::{connected, log, op};
use super::uapi::*;
use super::*;
use crate::nt_object::IoCancel;

fn data(status: u32, bytes: &[u8]) -> Issued { Issued::Done(PipeResult { status, information: bytes.len(), data: bytes.to_vec() }) }

#[test]
fn message_read_returns_one_message_and_reports_its_remainder() {
    let (server, client) = connected(true);
    let log = log();
    assert_eq!(client.set_modes(1, 0), STATUS_SUCCESS);
    server.write(b"header-body".to_vec(), op(&log, 1, 0x10));
    server.write(b"next".to_vec(), op(&log, 1, 0x18));
    assert_eq!(client.read(6, op(&log, 2, 0x20)), data(STATUS_BUFFER_OVERFLOW, b"header"));
    assert_eq!(client.read(64, op(&log, 2, 0x28)), data(STATUS_SUCCESS, b"-body"));
    assert_eq!(client.read(64, op(&log, 2, 0x30)), data(STATUS_SUCCESS, b"next"));
}

#[test]
fn byte_read_spans_messages() {
    let (server, client) = connected(true);
    let log = log();
    server.write(b"ab".to_vec(), op(&log, 1, 0x10));
    server.write(b"cd".to_vec(), op(&log, 1, 0x18));
    assert_eq!(client.read(3, op(&log, 2, 0x20)), data(STATUS_SUCCESS, b"abc"));
    assert_eq!(client.read(3, op(&log, 2, 0x28)), data(STATUS_SUCCESS, b"d"));
}

#[test]
fn a_zero_length_message_wakes_one_byte_mode_read() {
    let (server, client) = connected(true);
    let log = log();
    assert_eq!(client.read(0, op(&log, 2, 0x10)), Issued::Pending);
    assert_eq!(client.read(1, op(&log, 2, 0x18)), Issued::Pending);
    server.write(Vec::new(), op(&log, 1, 0x20));
    assert_eq!(*log.lock().unwrap(), [PipeResult::transferred(STATUS_SUCCESS, 0)],
        "the empty message completes the first read; the second stays held");
    server.write(b"x".to_vec(), op(&log, 1, 0x28));
    assert_eq!(log.lock().unwrap()[1], PipeResult { status: STATUS_SUCCESS, information: 1, data: b"x".to_vec() });
}

#[test]
fn a_byte_mode_read_stops_at_its_size_before_an_empty_message() {
    let (server, client) = connected(true);
    let log = log();
    server.write(b"abc".to_vec(), op(&log, 1, 0x10));
    server.write(Vec::new(), op(&log, 1, 0x18));
    server.write(b"de".to_vec(), op(&log, 1, 0x20));
    assert_eq!(client.read(3, op(&log, 2, 0x28)), data(STATUS_SUCCESS, b"abc"));
    assert_eq!(client.peek(16).unwrap().available, 2);
    assert_eq!(client.read(10, op(&log, 2, 0x30)), data(STATUS_SUCCESS, b"de"), "the empty message is passed over");
}

#[test]
fn zero_length_read_waits_for_data_without_consuming_it() {
    let (server, client) = connected(true);
    let log = log();
    assert_eq!(client.set_modes(1, 0), STATUS_SUCCESS);
    assert_eq!(client.read(0, op(&log, 2, 0x10)), Issued::Pending);
    assert_eq!(server.write(b"bind".to_vec(), op(&log, 1, 0x18)), Issued::Done(PipeResult::transferred(STATUS_SUCCESS, 4)));
    assert_eq!(*log.lock().unwrap(), [PipeResult::transferred(STATUS_BUFFER_OVERFLOW, 0)]);
    assert_eq!(client.read(16, op(&log, 2, 0x20)), data(STATUS_SUCCESS, b"bind"));
}

#[test]
fn pending_read_retires_with_the_peers_write() {
    let (server, client) = connected(true);
    let log = log();
    assert_eq!(server.read(16, op(&log, 1, 0x10)), Issued::Pending);
    assert_eq!(client.write(b"request".to_vec(), op(&log, 2, 0x18)), Issued::Done(PipeResult::transferred(STATUS_SUCCESS, 7)));
    assert_eq!(*log.lock().unwrap(), [PipeResult { status: STATUS_SUCCESS, information: 7, data: b"request".to_vec() }]);
}

#[test]
fn write_beyond_the_readers_quota_is_held_until_read() {
    let (server, client) = connected(false);
    let log = log();
    let big: Vec<u8> = (0..100u8).collect();
    assert_eq!(server.write(big.clone(), op(&log, 1, 0x10)), Issued::Pending);
    assert!(log.lock().unwrap().is_empty());
    assert_eq!(client.read(50, op(&log, 2, 0x18)), data(STATUS_SUCCESS, &big[..50]));
    assert_eq!(*log.lock().unwrap(), [PipeResult::transferred(STATUS_SUCCESS, 100)]);
    assert_eq!(client.read(64, op(&log, 2, 0x20)), data(STATUS_SUCCESS, &big[50..]));
}

#[test]
fn nonblocking_writer_that_does_not_fit_writes_nothing() {
    let (server, _client) = connected(false);
    let log = log();
    assert_eq!(server.set_modes(0, 1), STATUS_SUCCESS);
    assert_eq!(server.write(alloc::vec![1u8; 100], op(&log, 1, 0x10)), Issued::Done(PipeResult::transferred(STATUS_SUCCESS, 0)));
}

#[test]
fn empty_write_queues_a_message_only_on_message_pipes() {
    let (server, client) = connected(false);
    let log = log();
    assert_eq!(server.write(Vec::new(), op(&log, 1, 0x10)), Issued::Done(PipeResult::status(STATUS_SUCCESS)));
    assert_eq!(client.peek(8).unwrap().available, 0);
    let (server, client) = connected(true);
    assert_eq!(server.write(Vec::new(), op(&log, 1, 0x18)), Issued::Done(PipeResult::status(STATUS_SUCCESS)));
    assert_eq!(client.read(8, op(&log, 2, 0x20)), data(STATUS_SUCCESS, b""));
}

#[test]
fn nonblocking_read_of_an_empty_pipe_is_refused() {
    let (_server, client) = connected(true);
    let log = log();
    assert_eq!(client.set_modes(0, 1), STATUS_SUCCESS);
    assert_eq!(client.read(8, op(&log, 2, 0x10)), Issued::Failed(STATUS_PIPE_EMPTY));
}

#[test]
fn flush_is_held_until_the_peer_reads_everything() {
    let (server, client) = connected(true);
    let log = log();
    assert_eq!(server.flush(op(&log, 1, 0x10)), Issued::Done(PipeResult::status(STATUS_SUCCESS)));
    server.write(b"x".to_vec(), op(&log, 1, 0x18));
    assert_eq!(server.flush(op(&log, 1, 0x20)), Issued::Pending);
    assert_eq!(client.read(8, op(&log, 2, 0x28)), data(STATUS_SUCCESS, b"x"));
    assert_eq!(*log.lock().unwrap(), [PipeResult::status(STATUS_SUCCESS)]);
}

#[test]
fn peek_reports_the_head_message_without_consuming() {
    let (server, client) = connected(true);
    let log = log();
    server.write(b"peek-me".to_vec(), op(&log, 1, 0x10));
    server.write(b"two".to_vec(), op(&log, 1, 0x18));
    let peek = client.peek(4).unwrap();
    assert_eq!((peek.status, peek.state, peek.available, peek.message_length, peek.data.as_slice()),
        (STATUS_BUFFER_OVERFLOW, FILE_PIPE_CONNECTED_STATE, 10, 7, &b"peek"[..]));
    assert_eq!(client.read(16, op(&log, 2, 0x20)), data(STATUS_SUCCESS, b"peek-metwo"));
}

#[test]
fn peek_of_a_drained_closing_end_is_broken() {
    // PeekNamedPipe after the writer exits: data first, then PIPE_BROKEN
    // (ERROR_BROKEN_PIPE), which output pumps read as end of stream.
    let (server, client) = connected(false);
    let log = log();
    assert_eq!(client.write(b"end".to_vec(), op(&log, 2, 0x10)), Issued::Done(PipeResult::transferred(STATUS_SUCCESS, 3)));
    drop(client);
    let peek = server.peek(8).unwrap();
    assert_eq!((peek.state, peek.available, peek.data.as_slice()), (FILE_PIPE_CLOSING_STATE, 3, &b"end"[..]));
    assert_eq!(server.read(8, op(&log, 1, 0x20)), data(STATUS_SUCCESS, b"end"));
    assert_eq!(server.peek(8).err(), Some(STATUS_PIPE_BROKEN));
}

#[test]
fn transceive_writes_then_reads_one_reply_message() {
    let (server, client) = connected(true);
    let log = log();
    assert_eq!(client.transceive(b"call".to_vec(), 16, op(&log, 2, 0x10)), Issued::Failed(STATUS_INVALID_READ_MODE));
    assert_eq!(client.set_modes(1, 0), STATUS_SUCCESS);
    assert_eq!(client.transceive(b"call".to_vec(), 16, op(&log, 2, 0x10)), Issued::Pending);
    assert_eq!(server.read(16, op(&log, 1, 0x18)), data(STATUS_SUCCESS, b"call"));
    server.write(b"reply".to_vec(), op(&log, 1, 0x20));
    assert_eq!(*log.lock().unwrap(), [PipeResult { status: STATUS_SUCCESS, information: 5, data: b"reply".to_vec() }]);
}

#[test]
fn cancelled_held_write_drops_its_message() {
    let (server, client) = connected(false);
    let log = log();
    assert_eq!(server.write(alloc::vec![9u8; 100], op(&log, 1, 0x10)), Issued::Pending);
    assert!(server.cancel(IoCancel::Process { pid: 7, io_status: Some(0x10) }));
    assert_eq!(*log.lock().unwrap(), [PipeResult::status(STATUS_CANCELLED)]);
    assert_eq!(client.peek(8).unwrap().available, 0);
}

#[test]
fn cancelling_the_held_write_releases_the_writers_flush() {
    let (server, client) = connected(false);
    let log = log();
    let big = alloc::vec![7u8; 200];
    assert_eq!(server.write(big, op(&log, 1, 0x10)), Issued::Pending, "the write exceeds the reader's buffer");
    assert_eq!(server.flush(op(&log, 1, 0x18)), Issued::Pending);
    assert!(server.cancel(IoCancel::Process { pid: 7, io_status: Some(0x10) }));
    assert_eq!(*log.lock().unwrap(), [PipeResult::status(STATUS_CANCELLED), PipeResult::status(STATUS_SUCCESS)],
        "the write is cancelled, then the flush finds the queue empty");
}
