//! Many clients against one message-mode pipe served the way an RPC
//! runtime serves it: one instance listens at a time, each accepted
//! instance is handed to its own reader, the next instance is created after
//! the handoff, and replies are written while the next read is held.

extern crate std;

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use std::sync::mpsc::{channel, Sender};
use std::thread;
use std::time::Duration;

use super::connection_tests::config;
use super::uapi::*;
use super::*;
use crate::nt_object::namespace::create_pipe_instance;
use crate::nt_object::IoOwner;

const CLIENTS: usize = 32;
const CALLS: usize = 24;
const HEADER: usize = 16;

fn owner(tid: u32) -> IoOwner { IoOwner { pid: 9, tid, io_status: 0, port_bound: false, blocking: false } }

/// Issue `start` and return its result whether it finished at once or later.
fn run(tid: u32, start: impl FnOnce(PipeOp) -> Issued) -> PipeResult {
    let (tx, rx) = channel::<PipeResult>();
    let tx: Sender<PipeResult> = tx;
    let op = PipeOp::new(owner(tid), Box::new(move |result| { let _ = tx.send(result); }));
    match start(op) {
        Issued::Done(result) => result,
        Issued::Failed(status) => PipeResult::status(status),
        // A held operation that never retires fails the test instead of hanging it.
        Issued::Pending => rx.recv_timeout(Duration::from_secs(10)).expect("a held operation never retired"),
    }
}

/// One frame: a header whose first word is the frame length, then the body.
fn frame(tag: u32, call: u32, body: usize) -> Vec<u8> {
    let length = HEADER + body;
    let mut bytes = Vec::with_capacity(length);
    bytes.extend_from_slice(&(length as u32).to_le_bytes());
    bytes.extend_from_slice(&tag.to_le_bytes());
    bytes.extend_from_slice(&call.to_le_bytes());
    bytes.extend_from_slice(&[0u8; 4]);
    bytes.extend((0..body).map(|index| (index as u32 ^ tag ^ call) as u8));
    bytes
}

/// Read one frame in message mode: the header (the rest of the message
/// remains), then the remainder. `None` once the end is broken.
fn read_frame(end: &NtPipeEndpoint, tid: u32) -> Option<Vec<u8>> {
    let head = run(tid, |op| end.read(HEADER, op));
    if head.status != STATUS_BUFFER_OVERFLOW && head.status != STATUS_SUCCESS { return None; }
    assert_eq!(head.information, HEADER, "a header read returns the whole header");
    let length = u32::from_le_bytes([head.data[0], head.data[1], head.data[2], head.data[3]]) as usize;
    let mut bytes = head.data;
    if length > HEADER {
        assert_eq!(head.status, STATUS_BUFFER_OVERFLOW, "the body is still queued");
        let rest = run(tid, |op| end.read(length - HEADER, op));
        assert_eq!((rest.status, rest.information), (STATUS_SUCCESS, length - HEADER), "the body read returns the rest of the message");
        bytes.extend_from_slice(&rest.data);
    }
    Some(bytes)
}

/// Serve one accepted instance: read each request, reply from another
/// thread while the next read is already held.
fn serve(server: NtPipeEndpoint) {
    let server = Arc::new(server);
    while let Some(request) = read_frame(&server, 1) {
        let replier = Arc::clone(&server);
        thread::spawn(move || {
            let reply = run(2, |op| replier.write(request.clone(), op));
            assert!(reply.status == STATUS_SUCCESS || reply.status == STATUS_PIPE_BROKEN, "reply write failed: {:#x}", reply.status);
        });
    }
}

#[test]
fn thirty_two_clients_complete_every_call_on_a_message_pipe() {
    let path = "\\Device\\NamedPipe\\concurrency\\rpc-reconnect";
    let listening = thread::spawn(move || {
        let mut served = Vec::new();
        for _ in 0..CLIENTS {
            let (pipe, _) = create_pipe_instance(path, config(true, 255), FILE_OPEN_IF).unwrap();
            let server = NtPipeEndpoint::server(pipe.start_instance(), 0);
            let listen = run(3, |op| server.listen(op));
            assert!(listen.status == STATUS_SUCCESS || listen.status == STATUS_PIPE_CONNECTED, "listen: {:#x}", listen.status);
            served.push(thread::spawn(move || serve(server)));
        }
        served
    });
    let clients: Vec<_> = (0..CLIENTS as u32).map(|tag| thread::spawn(move || {
        let client = loop {
            let Some(pipe) = crate::nt_object::namespace::lookup_object(path, crate::nt_object::NtObjectType::NamedPipe).and_then(|object| object.pipe())
                else { thread::yield_now(); continue; };
            match NtPipeEndpoint::connect(&pipe, GENERIC_READ | GENERIC_WRITE, 0) {
                Ok(client) => break client,
                Err(STATUS_PIPE_NOT_AVAILABLE) => thread::yield_now(),
                Err(status) => panic!("connect: {status:#x}"),
            }
        };
        assert_eq!(client.set_modes(1, 0), STATUS_SUCCESS);
        for call in 0..CALLS as u32 {
            let request = frame(tag, call, 8 + (call as usize * 37 + tag as usize * 11) % 48);
            let sent = run(100 + tag, |op| client.write(request.clone(), op));
            assert_eq!((sent.status, sent.information), (STATUS_SUCCESS, request.len()), "client {tag} call {call} write");
            assert_eq!(read_frame(&client, 100 + tag).as_deref(), Some(&request[..]), "client {tag} call {call} reply");
        }
        client
    })).collect();
    let clients: Vec<NtPipeEndpoint> = clients.into_iter().map(|client| client.join().unwrap()).collect();
    let served = listening.join().unwrap();
    drop(clients);
    for server in served { server.join().unwrap(); }
}
