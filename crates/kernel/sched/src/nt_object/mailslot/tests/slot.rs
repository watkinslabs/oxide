//! Mailslot message order, whole-message reads, timeouts, writer sharing,
//! information and naming.

extern crate std;

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use std::sync::Mutex;

use super::uapi::*;
use super::*;
use crate::nt_object::namespace::{create_mailslot, lookup_mailslot, mailslot_name, resolve_symbolic_links};
use crate::nt_object::{IoCancel, IoOwner, NtPipeIssued as Issued, PipeOp, PipeResult};

type Log = Arc<Mutex<Vec<PipeResult>>>;

fn log() -> Log { Arc::new(Mutex::new(Vec::new())) }

fn op(log: &Log, tid: u32) -> PipeOp {
    let log = Arc::clone(log);
    PipeOp::new(IoOwner { pid: 7, tid, io_status: 0x10, port_bound: false, blocking: false }, Box::new(move |result| log.lock().unwrap().push(result)))
}

fn data(bytes: &[u8]) -> Issued { Issued::Done(PipeResult { status: STATUS_SUCCESS, information: bytes.len(), data: bytes.to_vec() }) }

fn word(info: &[u8], at: usize) -> u32 { u32::from_le_bytes(info[at..at + 4].try_into().unwrap()) }

#[test]
fn messages_are_read_whole_in_order_and_zero_length_ones_count() {
    let slot = NtMailslot::new(0, READ_TIMEOUT_NONE);
    let log = log();
    assert_eq!(slot.write(b"a".to_vec()), PipeResult::transferred(STATUS_SUCCESS, 1));
    slot.write(b"bc".to_vec());
    slot.write(Vec::new());
    let info = slot.query();
    assert_eq!((word(&info, 8), word(&info, 12)), (1, 3), "next size, count");
    assert_eq!(slot.read(16, op(&log, 1)), data(b"a"));
    assert_eq!(word(&slot.query(), 8), 2);
    assert_eq!(slot.read(16, op(&log, 1)), data(b"bc"));
    assert_eq!((word(&slot.query(), 8), word(&slot.query(), 12)), (0, 1), "a zero-length message is next");
    assert_eq!(slot.read(16, op(&log, 1)), data(b""));
    assert_eq!(word(&slot.query(), 8), MAILSLOT_NO_MESSAGE);
}

#[test]
fn a_short_buffer_fails_without_consuming_the_message() {
    let slot = NtMailslot::new(0, 0);
    let log = log();
    slot.write(b"xy".to_vec());
    assert_eq!(slot.read(1, op(&log, 1)), Issued::Failed(STATUS_BUFFER_TOO_SMALL));
    assert_eq!(word(&slot.query(), 12), 1);
    assert_eq!(slot.read(2, op(&log, 1)), data(b"xy"));
}

#[test]
fn a_zero_timeout_fails_at_once_and_no_timeout_holds_the_read() {
    let log = log();
    let immediate = NtMailslot::new(0, 0);
    assert_eq!(immediate.read(16, op(&log, 1)), Issued::Failed(STATUS_IO_TIMEOUT));
    let held = NtMailslot::new(0, READ_TIMEOUT_NONE);
    let read = op(&log, 1);
    let id = read.id();
    assert_eq!(held.read(16, read), Issued::Pending);
    assert!(!held.retired(id));
    held.write(b"data".to_vec());
    assert!(held.retired(id));
    assert_eq!(*log.lock().unwrap(), [PipeResult { status: STATUS_SUCCESS, information: 4, data: b"data".to_vec() }]);
}

#[test]
fn a_held_read_too_small_for_the_arriving_message_fails_and_the_next_read_gets_it() {
    let slot = NtMailslot::new(0, READ_TIMEOUT_NONE);
    let log = log();
    assert_eq!(slot.read(1, op(&log, 1)), Issued::Pending);
    assert_eq!(slot.read(8, op(&log, 2)), Issued::Pending);
    slot.write(b"abc".to_vec());
    assert_eq!(*log.lock().unwrap(), [PipeResult::status(STATUS_BUFFER_TOO_SMALL),
        PipeResult { status: STATUS_SUCCESS, information: 3, data: b"abc".to_vec() }]);
}

#[test]
fn query_reports_size_quota_and_timeout_as_created_and_set() {
    let slot = NtMailslot::new(u32::MAX, i64::MAX);
    let info = slot.query();
    assert_eq!(word(&info, 0), u32::MAX);
    assert_eq!(word(&info, 4), 0, "no quota");
    assert_eq!(i64::from_le_bytes(info[16..24].try_into().unwrap()), i64::MAX);
    slot.set_read_timeout(-10_000_000);
    assert_eq!(i64::from_le_bytes(slot.query()[16..24].try_into().unwrap()), -10_000_000);
}

#[test]
fn writers_must_share_reading_and_coexist_only_sharing_writing() {
    let slot = NtMailslot::new(0, 0);
    assert_eq!(slot.add_writer(GENERIC_WRITE, FILE_GENERIC_WRITE, 0), Err(STATUS_SHARING_VIOLATION));
    let first = slot.add_writer(GENERIC_WRITE, FILE_GENERIC_WRITE, FILE_SHARE_READ).unwrap();
    assert_eq!(slot.add_writer(GENERIC_WRITE, FILE_GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE), Err(STATUS_SHARING_VIOLATION),
        "the existing writer does not share writing");
    slot.remove_writer(first);
    slot.add_writer(GENERIC_WRITE, FILE_GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE).unwrap();
    assert_eq!(slot.add_writer(GENERIC_WRITE, FILE_GENERIC_WRITE, FILE_SHARE_READ), Err(STATUS_SHARING_VIOLATION));
    slot.add_writer(GENERIC_WRITE, FILE_GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE).unwrap();
}

#[test]
fn cancel_and_close_retire_held_reads() {
    let slot = Arc::new(NtMailslot::new(0, READ_TIMEOUT_NONE));
    let reader = NtMailslotReader::new(Arc::clone(&slot), 0);
    let log = log();
    assert_eq!(reader.read(8, op(&log, 1)), Issued::Pending);
    assert_eq!(reader.read(8, op(&log, 2)), Issued::Pending);
    assert!(reader.cancel(IoCancel::Thread { pid: 7, tid: 1 }));
    NtMailslotEnd::Reader(reader).close_end();
    assert_eq!(*log.lock().unwrap(), [PipeResult::status(crate::nt_object::STATUS_CANCELLED), PipeResult::status(crate::nt_object::STATUS_HANDLES_CLOSED)]);
}

#[test]
fn the_name_is_flat_below_the_device_and_lives_while_a_writer_holds_it() {
    let resolved = resolve_symbolic_links("\\??\\MAILSLOT\\R:\\FRED").unwrap();
    assert_eq!(resolved, "\\Device\\MailSlot\\R:\\FRED");
    assert_eq!(mailslot_name(&resolved), Some("R:\\FRED"));
    assert_eq!(mailslot_name(MAILSLOT_DEVICE), None);
    let path = "\\Device\\MailSlot\\hosted\\lifetime";
    let reader = create_mailslot(path, NtMailslot::new(0, 0), 0).unwrap();
    assert_eq!(create_mailslot(path, NtMailslot::new(0, 0), 0).err(), Some(0xc000_0035), "a second create collides");
    let writer = NtMailslotWriter::open(&lookup_mailslot(path).unwrap().unwrap(), GENERIC_WRITE, FILE_GENERIC_WRITE, FILE_SHARE_READ).unwrap();
    drop(reader);
    assert!(lookup_mailslot(path).unwrap().is_some(), "the writer keeps the name");
    writer.write(b"m".to_vec());
    drop(writer);
    assert!(lookup_mailslot(path).unwrap().is_none(), "the name goes with the last reference");
    assert!(create_mailslot("\\Device\\NamedPipe\\x", NtMailslot::new(0, 0), 0).is_err());
}
