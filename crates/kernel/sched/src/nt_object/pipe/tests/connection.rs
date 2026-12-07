//! Pipe naming, instance admission, connection and teardown.

extern crate std;

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use std::sync::Mutex;

use super::uapi::*;
use super::*;
use crate::nt_object::namespace::{create_pipe_instance, lookup_object, pipe_name, published_pipe_name, resolve_symbolic_links};
use crate::nt_object::{IoCancel, IoOwner, NtObjectType};

pub(super) type Log = Arc<Mutex<Vec<PipeResult>>>;

pub(super) fn config(message: bool, max_instances: u32) -> NtPipeConfig {
    NtPipeConfig { pipe_type: u32::from(message), read_mode: u32::from(message), completion_mode: 0,
        max_instances, inbound_quota: 64, outbound_quota: 64, timeout_100ns: -50_000_000, sharing: FILE_SHARE_READ | FILE_SHARE_WRITE }
}

pub(super) fn op(log: &Log, tid: u32, io_status: u64) -> PipeOp {
    let log = Arc::clone(log);
    PipeOp::new(IoOwner { pid: 7, tid, io_status, port_bound: false, blocking: false }, Box::new(move |result| log.lock().unwrap().push(result)))
}

pub(super) fn log() -> Log { Arc::new(Mutex::new(Vec::new())) }

/// A server end on a fresh unnamed-in-namespace pipe and a connected client.
pub(super) fn connected(message: bool) -> (NtPipeEndpoint, NtPipeEndpoint) {
    let pipe = Arc::new(NtPipe::new(config(message, 4)));
    assert!(pipe.reserve_instance(true));
    let server = NtPipeEndpoint::server(pipe.start_instance(), 0);
    let client = NtPipeEndpoint::connect(&pipe, GENERIC_READ | GENERIC_WRITE, 0).unwrap();
    (server, client)
}

#[test]
fn dos_pipe_link_reaches_the_device_and_the_rest_is_one_name() {
    let resolved = resolve_symbolic_links("\\??\\pipe\\lrpc\\pipe\\OLE_0000148300001483").unwrap();
    assert_eq!(resolved, "\\Device\\NamedPipe\\lrpc\\pipe\\OLE_0000148300001483");
    assert_eq!(pipe_name(&resolved), Some("lrpc\\pipe\\OLE_0000148300001483"));
    assert_eq!(pipe_name("\\device\\namedpipe\\svcctl"), Some("svcctl"));
    assert_eq!(pipe_name("\\Device\\NamedPipe"), None);
    assert_eq!(pipe_name("\\Device\\NamedPipeX\\a"), None);
}

#[test]
fn instance_admission_follows_disposition_sharing_and_limit() {
    let path = "\\Device\\NamedPipe\\lrpc\\admission-test";
    assert_eq!(create_pipe_instance(path, config(true, 2), FILE_OPEN).err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
    assert_eq!(create_pipe_instance(path, config(true, 2), 5).err(), Some(STATUS_INVALID_PARAMETER));
    let (pipe, created) = create_pipe_instance(path, config(true, 2), FILE_OPEN_IF).unwrap();
    assert!(created);
    let first = NtPipeEndpoint::server(pipe.start_instance(), 0);
    assert!(lookup_object("\\DEVICE\\NAMEDPIPE\\LRPC\\ADMISSION-TEST", NtObjectType::NamedPipe).is_some());
    assert_eq!(create_pipe_instance(path, config(true, 2), FILE_CREATE).err(), Some(STATUS_ACCESS_DENIED));
    let other_sharing = NtPipeConfig { sharing: FILE_SHARE_READ, ..config(true, 2) };
    assert_eq!(create_pipe_instance(path, other_sharing, FILE_OPEN_IF).err(), Some(STATUS_ACCESS_DENIED));
    let (again, created) = create_pipe_instance(path, config(true, 2), FILE_OPEN_IF).unwrap();
    assert!(!created && Arc::ptr_eq(&again, &pipe));
    let second = NtPipeEndpoint::server(again.start_instance(), 0);
    assert_eq!(pipe.instances(), 2);
    assert_eq!(create_pipe_instance(path, config(true, 2), FILE_OPEN_IF).err(), Some(STATUS_INSTANCE_NOT_AVAILABLE));
    drop(first);
    assert!(lookup_object(path, NtObjectType::NamedPipe).is_some());
    drop(second);
    assert!(lookup_object(path, NtObjectType::NamedPipe).is_none());
}

/// FileNameInformation of a pipe end names the pipe below the device, as it
/// was created; the name goes with the last server instance.
#[test]
fn a_published_pipe_reports_its_name_below_the_device() {
    let path = "\\Device\\NamedPipe\\lrpc\\Name-Test";
    let (pipe, _) = create_pipe_instance(path, config(true, 1), FILE_OPEN_IF).unwrap();
    let server = NtPipeEndpoint::server(pipe.start_instance(), 0);
    assert_eq!(published_pipe_name(&pipe).as_deref(), Some("lrpc\\Name-Test"));
    drop(server);
    assert_eq!(published_pipe_name(&pipe), None);
}

#[test]
fn create_admission_checks_sharing_mode_then_access() {
    assert_eq!(config(true, 1).admit(1), Ok(()));
    assert_eq!(NtPipeConfig { pipe_type: 1, read_mode: 0, ..config(true, 1) }.admit(1), Ok(()));
    assert_eq!(NtPipeConfig { pipe_type: 0, read_mode: 1, ..config(true, 1) }.admit(1), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(NtPipeConfig { sharing: 4, ..config(true, 1) }.admit(1), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(NtPipeConfig { sharing: 0, ..config(true, 1) }.admit(0), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(config(true, 1).admit(0), Err(STATUS_ACCESS_DENIED));
    assert_eq!(NtPipeConfig { inbound_quota: 0, outbound_quota: 0, max_instances: 0, ..config(true, 1) }.admit(1), Ok(()));
}

#[test]
fn new_instance_listens_before_any_listen_request() {
    let pipe = Arc::new(NtPipe::new(config(true, 1)));
    assert_eq!(NtPipeEndpoint::connect(&pipe, GENERIC_READ, 0).err(), Some(STATUS_PIPE_NOT_AVAILABLE));
    assert!(pipe.reserve_instance(true));
    let server = NtPipeEndpoint::server(pipe.start_instance(), 0);
    assert!(pipe.has_listener());
    let _client = NtPipeEndpoint::connect(&pipe, GENERIC_READ | GENERIC_WRITE, 0).unwrap();
    assert!(!pipe.has_listener());
    let log = log();
    assert_eq!(server.listen(op(&log, 1, 0x10)), Issued::Failed(STATUS_PIPE_CONNECTED));
    assert_eq!(NtPipeEndpoint::connect(&pipe, GENERIC_READ, 0).err(), Some(STATUS_PIPE_NOT_AVAILABLE));
}

#[test]
fn pending_listen_retires_when_a_client_connects() {
    let pipe = Arc::new(NtPipe::new(config(true, 1)));
    assert!(pipe.reserve_instance(true));
    let server = NtPipeEndpoint::server(pipe.start_instance(), 0);
    let log = log();
    assert_eq!(server.listen(op(&log, 1, 0x10)), Issued::Pending);
    assert!(log.lock().unwrap().is_empty());
    let _client = NtPipeEndpoint::connect(&pipe, GENERIC_READ | GENERIC_WRITE, 0).unwrap();
    assert_eq!(*log.lock().unwrap(), [PipeResult::status(STATUS_SUCCESS)]);
}

#[test]
fn sharing_refuses_client_access_the_pipe_does_not_allow() {
    let pipe = Arc::new(NtPipe::new(NtPipeConfig { sharing: FILE_SHARE_WRITE, ..config(false, 1) }));
    assert!(pipe.reserve_instance(true));
    let _server = NtPipeEndpoint::server(pipe.start_instance(), 0);
    assert_eq!(NtPipeEndpoint::connect(&pipe, GENERIC_READ, 0).err(), Some(STATUS_ACCESS_DENIED));
    assert!(NtPipeEndpoint::connect(&pipe, GENERIC_WRITE, 0).is_ok());
}

#[test]
fn disconnect_cuts_off_the_old_client_and_relisten_admits_a_new_one() {
    let (server, old) = connected(true);
    let log = log();
    assert_eq!(server.write(b"stale".to_vec(), op(&log, 1, 0x20)), Issued::Done(PipeResult::transferred(STATUS_SUCCESS, 5)));
    assert_eq!(server.disconnect(), STATUS_SUCCESS);
    assert_eq!(old.read(8, op(&log, 2, 0x30)), Issued::Failed(STATUS_PIPE_DISCONNECTED));
    assert_eq!(server.read(8, op(&log, 1, 0x40)), Issued::Failed(STATUS_PIPE_DISCONNECTED));
    assert_eq!(server.disconnect(), STATUS_PIPE_DISCONNECTED);
    assert_eq!(server.listen(op(&log, 1, 0x50)), Issued::Pending);
    assert_eq!(server.disconnect(), STATUS_PIPE_LISTENING);
    let fresh = NtPipeEndpoint::connect(server.pipe(), GENERIC_READ | GENERIC_WRITE, 0).unwrap();
    assert_eq!(fresh.write(b"new".to_vec(), op(&log, 3, 0x60)), Issued::Done(PipeResult::transferred(STATUS_SUCCESS, 3)));
    assert_eq!(old.write(b"x".to_vec(), op(&log, 2, 0x70)), Issued::Failed(STATUS_PIPE_DISCONNECTED));
    drop(old);
    let read = server.read(8, op(&log, 1, 0x80));
    assert_eq!(read, Issued::Done(PipeResult { status: STATUS_SUCCESS, information: 3, data: b"new".to_vec() }));
}

#[test]
fn closing_one_end_breaks_the_peer_after_its_data_drains() {
    let (server, client) = connected(false);
    let log = log();
    assert_eq!(client.write(b"bye".to_vec(), op(&log, 2, 0x10)), Issued::Done(PipeResult::transferred(STATUS_SUCCESS, 3)));
    drop(client);
    assert_eq!(server.read(8, op(&log, 1, 0x20)), Issued::Done(PipeResult { status: STATUS_SUCCESS, information: 3, data: b"bye".to_vec() }));
    assert_eq!(server.read(8, op(&log, 1, 0x30)), Issued::Failed(STATUS_PIPE_BROKEN));
    assert_eq!(server.write(b"x".to_vec(), op(&log, 1, 0x40)), Issued::Failed(STATUS_PIPE_CLOSING));
    assert_eq!(server.disconnect(), STATUS_SUCCESS);
}

#[test]
fn closing_the_server_retires_the_clients_pending_read_as_broken() {
    let (server, client) = connected(true);
    let log = log();
    assert_eq!(client.read(8, op(&log, 2, 0x10)), Issued::Pending);
    drop(server);
    assert_eq!(*log.lock().unwrap(), [PipeResult::status(STATUS_PIPE_BROKEN)]);
}

#[test]
fn cancel_by_status_block_reaches_another_threads_read() {
    let (_server, client) = connected(true);
    let log = log();
    assert_eq!(client.read(8, op(&log, 2, 0x10)), Issued::Pending);
    assert!(!client.cancel(IoCancel::Thread { pid: 7, tid: 3 }));
    assert!(!client.cancel(IoCancel::Process { pid: 7, io_status: Some(0x18) }));
    assert!(client.cancel(IoCancel::Process { pid: 7, io_status: Some(0x10) }));
    assert_eq!(*log.lock().unwrap(), [PipeResult::status(STATUS_CANCELLED)]);
    assert_eq!(client.read(8, op(&log, 2, 0x20)), Issued::Pending);
    assert!(client.cancel(IoCancel::Thread { pid: 7, tid: 2 }));
}

#[test]
fn local_information_reports_end_state_and_quota() {
    let (server, client) = connected(true);
    let info = server.local_information().unwrap();
    assert_eq!(info, [1, FILE_PIPE_FULL_DUPLEX, 4, 1, 64, 0, 64, 64, FILE_PIPE_CONNECTED_STATE, FILE_PIPE_SERVER_END]);
    assert_eq!(client.local_information().unwrap()[9], FILE_PIPE_CLIENT_END);
    assert_eq!(client.modes(), Ok([0, 0]));
    assert_eq!(server.modes(), Ok([1, 0]));
    assert_eq!(client.set_modes(1, 0), STATUS_SUCCESS);
    assert_eq!(client.modes(), Ok([1, 0]));
    let (byte_server, _byte_client) = connected(false);
    assert_eq!(byte_server.set_modes(1, 0), STATUS_INVALID_PARAMETER);
}

#[test]
fn pipe_control_codes_follow_ctl_code_encoding() {
    const fn ctl(function: u32, method: u32, access: u32) -> u32 { (0x11 << 16) | (access << 14) | (function << 2) | method }
    assert_eq!(FSCTL_PIPE_DISCONNECT, ctl(1, 0, 0));
    assert_eq!(FSCTL_PIPE_LISTEN, ctl(2, 0, 0));
    assert_eq!(FSCTL_PIPE_PEEK, ctl(3, 0, 1));
    assert_eq!(FSCTL_PIPE_TRANSCEIVE, ctl(5, 3, 3));
    assert_eq!(FSCTL_PIPE_WAIT, ctl(6, 0, 0));
    assert_eq!(FSCTL_PIPE_IMPERSONATE, ctl(7, 0, 0));
}

/// A thread blocked in a read keeps its own reference to the end; closing
/// the last handle must still close the end and retire the read broken.
#[test]
fn last_handle_close_retires_a_blocked_read_held_by_the_reader() {
    let (server, _client) = connected(false);
    let table = crate::nt_object::NtHandleTable::new();
    let object = table.new_named_pipe_endpoint(server);
    let handle = table.insert(object.clone(), 0).unwrap();
    let held = object.pipe_endpoint().unwrap();
    let log = log();
    assert_eq!(held.read(8, op(&log, 1, 0x10)), Issued::Pending);
    assert!(table.close(handle));
    assert_eq!(*log.lock().unwrap(), [PipeResult::status(STATUS_PIPE_BROKEN)]);
}

/// A blocked listen retires with STATUS_HANDLES_CLOSED on last close.
#[test]
fn last_handle_close_retires_a_blocked_listen() {
    let pipe = Arc::new(NtPipe::new(config(true, 1)));
    assert!(pipe.reserve_instance(true));
    let table = crate::nt_object::NtHandleTable::new();
    let object = table.new_named_pipe_endpoint(NtPipeEndpoint::server(pipe.start_instance(), 0));
    let handle = table.insert(object.clone(), 0).unwrap();
    let held = object.pipe_endpoint().unwrap();
    let log = log();
    assert_eq!(held.listen(op(&log, 1, 0x10)), Issued::Pending);
    assert!(table.close(handle));
    assert_eq!(*log.lock().unwrap(), [PipeResult::status(STATUS_HANDLES_CLOSED)]);
}

/// Either end answers the process id of each side; another attribute name
/// is an illegal function, a short output a length mismatch.
#[test]
fn connection_attributes_report_both_process_ids() {
    let (server, client) = connected(false);
    server.set_process(0x40);
    client.set_process(0x58);
    for end in [&server, &client] {
        assert_eq!(end.connection_attribute(CLIENT_PROCESS_ID, 4), Ok(0x58u32.to_le_bytes()));
        assert_eq!(end.connection_attribute(SERVER_PROCESS_ID, 8), Ok(0x40u32.to_le_bytes()));
    }
    assert_eq!(server.connection_attribute(b"ClientProcessId", 4), Err(STATUS_ILLEGAL_FUNCTION), "the name includes its terminator");
    assert_eq!(server.connection_attribute(b"ClientSessionId\0", 4), Err(STATUS_ILLEGAL_FUNCTION));
    assert_eq!(server.connection_attribute(SERVER_PROCESS_ID, 3), Err(STATUS_INFO_LENGTH_MISMATCH));
}

/// A nameless pipe is published under no name; a client reaches it through
/// its server end's pipe, and only a creating disposition makes one.
#[test]
fn an_unnamed_pipe_is_reached_through_its_server_end() {
    use crate::nt_object::namespace::create_unnamed_pipe;
    assert_eq!(create_unnamed_pipe(config(false, 1), FILE_OPEN).err(), Some(STATUS_INVALID_PARAMETER));
    let pipe = create_unnamed_pipe(config(false, 1), FILE_CREATE).unwrap();
    let server = NtPipeEndpoint::server(pipe.start_instance(), 0);
    assert_eq!(published_pipe_name(&pipe), None);
    let client = NtPipeEndpoint::connect(server.pipe(), GENERIC_READ | GENERIC_WRITE, 0).unwrap();
    assert!(Arc::ptr_eq(client.instance(), server.instance()));
}

#[test]
fn a_client_cut_off_by_disconnect_is_disconnected_but_not_by_server_close() {
    let (server, client) = connected(false);
    assert!(!client.disconnected_client() && !server.disconnected_client());
    assert_eq!(server.disconnect(), STATUS_SUCCESS);
    assert!(client.disconnected_client(), "the server's disconnect cuts the client off");
    assert!(!server.disconnected_client(), "a server end is never a disconnected client");
    let (server, client) = connected(false);
    server.close_end();
    assert!(!client.disconnected_client(), "a closed server leaves the client's pipe");
}
