// One registry connection shared by a launched NT process and its NT child,
// driven over a real stream socket against a server that answers each request
// in order on that connection, as the registry service does.

extern crate std;

use super::*;
use alloc::sync::Arc;
use alloc::vec::Vec;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

const ROUNDS: u32 = 400;
const PARENT_TID: u64 = 185;
const CHILD_TID: u64 = 278;
const REPLY_WAIT: Duration = Duration::from_secs(2);

impl Stream for UnixStream {
    fn send(&self, bytes: &[u8]) -> Option<usize> { (&*self).write(bytes).ok() }
    fn receive(&self, bytes: &mut [u8]) -> Option<usize> { (&*self).read(bytes).ok() }
}

/// Answer every request with its own payload, header and body written
/// separately so a reply can be split between two concurrent readers.
fn echo_server(mut peer: UnixStream) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || loop {
        let mut length = [0u8; 4];
        if peer.read_exact(&mut length).is_err() { return; }
        let mut frame = alloc::vec![0u8; u32::from_le_bytes(length) as usize];
        if peer.read_exact(&mut frame).is_err() { return; }
        if peer.write_all(&length).is_err() { return; }
        std::thread::yield_now();
        if peer.write_all(&frame).is_err() { return; }
    })
}

fn connected() -> (Arc<NtRegistryEndpoint<UnixStream>>, std::thread::JoinHandle<()>) {
    let (client, server) = UnixStream::pair().unwrap();
    client.set_read_timeout(Some(REPLY_WAIT)).unwrap();
    (Arc::new(NtRegistryEndpoint::new(client)), echo_server(server))
}

fn enter(gate: &sched::nt_object::NtMutant, tid: u64) { while !gate.try_acquire(tid) { std::thread::yield_now(); } }

/// Issue tagged requests through the inherited endpoint; return the replies
/// that did not answer this caller's own request.
fn client(endpoint: Arc<NtRegistryEndpoint<UnixStream>>, tid: u64) -> std::thread::JoinHandle<Vec<u32>> {
    std::thread::spawn(move || {
        let mut wrong = Vec::new();
        for round in 0..ROUNDS {
            let mut frame = Vec::from(tid.to_le_bytes()); frame.extend_from_slice(&round.to_le_bytes());
            enter(endpoint.exchange(), tid);
            let reply = exchange(&endpoint, endpoint.stream(), &frame);
            endpoint.exchange().release(tid).unwrap();
            if reply.as_deref() != Some(&frame[..]) { wrong.push(round); }
        }
        wrong
    })
}

#[test]
fn processes_sharing_one_connection_each_receive_their_own_replies() {
    let (endpoint, server) = connected();
    // NT process creation hands the child the parent's endpoint object.
    let parent = client(Arc::clone(&endpoint), PARENT_TID);
    let child = client(Arc::clone(&endpoint), CHILD_TID);
    assert_eq!(parent.join().unwrap(), Vec::<u32>::new());
    assert_eq!(child.join().unwrap(), Vec::<u32>::new());
    assert!(!endpoint.is_torn());
    drop(endpoint);
    server.join().unwrap();
}

#[test]
fn the_exchange_gate_belongs_to_the_connection_not_the_holder() {
    let (endpoint, _server) = connected();
    let inherited = Arc::clone(&endpoint);
    assert!(endpoint.exchange().try_acquire(PARENT_TID));
    assert!(!inherited.exchange().try_acquire(CHILD_TID));
    endpoint.exchange().release(PARENT_TID).unwrap();
    assert!(inherited.exchange().try_acquire(CHILD_TID));
}

#[test]
fn a_reply_missed_by_its_requester_is_never_read_by_the_next_exchange() {
    let (client, mut server) = UnixStream::pair().unwrap();
    client.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let endpoint = NtRegistryEndpoint::new(client);
    // No reply arrives in time: the request left, its answer is still owed.
    assert_eq!(exchange(&endpoint, endpoint.stream(), b"late"), None);
    assert!(endpoint.is_torn());
    let mut request = [0u8; 8]; server.read_exact(&mut request).unwrap();
    server.write_all(&4u32.to_le_bytes()).unwrap(); server.write_all(b"late").unwrap();
    // The late reply must not satisfy a later, different request.
    assert_eq!(exchange(&endpoint, endpoint.stream(), b"next"), None);
    server.set_nonblocking(true).unwrap();
    let mut extra = [0u8; 1];
    assert!(server.read(&mut extra).is_err(), "a torn endpoint sent another request");
}

#[test]
fn an_oversized_reply_length_tears_the_endpoint() {
    let (client, mut server) = UnixStream::pair().unwrap();
    let endpoint = NtRegistryEndpoint::new(client);
    server.write_all(&(registry_wire::MAX_FRAME as u32 + 1).to_le_bytes()).unwrap();
    assert_eq!(exchange(&endpoint, endpoint.stream(), b"q"), None);
    assert!(endpoint.is_torn());
}
