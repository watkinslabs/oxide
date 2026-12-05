// Per-process registry connections driven over real stream sockets against a
// listening service that answers each connection's requests in order, as the
// registry service does.  A child endpoint is made by the production
// `child_endpoint` decision with a hosted connect to the recorded address.

extern crate std;

use super::*;
use crate::nt_registry_endpoint::child_endpoint;
use alloc::sync::Arc;
use alloc::vec::Vec;
use sched::nt_object::NtRegistryEndpoint;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const ROUNDS: u32 = 400;
const PARENT_TAG: u64 = 185;
const CHILD_TAG: u64 = 278;
const REPLY_WAIT: Duration = Duration::from_secs(2);
const PROGRESS_WAIT: Duration = Duration::from_secs(5);
/// A request the service accepts and never answers: the requester stays
/// blocked in its reply read, as a thread killed mid-exchange was.
const STALL: &[u8] = b"stall";

fn fault(error: std::io::Error) -> Fault {
    if error.kind() == std::io::ErrorKind::Interrupted { Fault::Interrupted } else { Fault::Broken }
}

impl Stream for UnixStream {
    fn send(&self, bytes: &[u8]) -> Result<usize, Fault> { (&*self).write(bytes).map_err(fault) }
    fn receive(&self, bytes: &mut [u8]) -> Result<usize, Fault> { (&*self).read(bytes).map_err(fault) }
}

/// Answer every request on one connection with its own payload, header and
/// body written separately so a reply can be split between two readers.
fn serve(mut peer: UnixStream) {
    loop {
        let mut length = [0u8; 4];
        if peer.read_exact(&mut length).is_err() { return; }
        let mut frame = alloc::vec![0u8; u32::from_le_bytes(length) as usize];
        if peer.read_exact(&mut frame).is_err() { return; }
        if frame == STALL { let mut rest = Vec::new(); let _ = peer.read_to_end(&mut rest); return; }
        if peer.write_all(&length).is_err() { return; }
        std::thread::yield_now();
        if peer.write_all(&frame).is_err() { return; }
    }
}

struct Service { address: std::path::PathBuf, accepted: Arc<AtomicUsize>, _dir: std::path::PathBuf }

impl Drop for Service { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self._dir); } }

fn service(name: &str) -> Service {
    let dir = std::env::temp_dir().join(std::format!("oxide-nt-registry-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir); std::fs::create_dir_all(&dir).unwrap();
    let address = dir.join("socket");
    let listener = UnixListener::bind(&address).unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    std::thread::spawn(move || for peer in listener.incoming() {
        let Ok(peer) = peer else { return; };
        count.fetch_add(1, Ordering::SeqCst);
        std::thread::spawn(move || serve(peer));
    });
    Service { address, accepted, _dir: dir }
}

fn connect(address: &[u8]) -> Result<UnixStream, u64> {
    use std::os::unix::ffi::OsStrExt;
    let stream = UnixStream::connect(std::ffi::OsStr::from_bytes(address)).map_err(|_| 0xc000_0022u64)?;
    stream.set_read_timeout(Some(REPLY_WAIT)).unwrap();
    Ok(stream)
}

/// The launch's own endpoint, connected by the launcher to the service.
fn launched(service: &Service) -> Arc<NtRegistryEndpoint<UnixStream>> {
    use std::os::unix::ffi::OsStrExt;
    let address = service.address.as_os_str().as_bytes().to_vec();
    Arc::new(NtRegistryEndpoint::new(connect(&address).unwrap(), address))
}

fn enter(endpoint: &NtRegistryEndpoint<UnixStream>) -> sched::nt_object::RegistryExchange<'_, UnixStream> {
    loop { if let Some(held) = endpoint.try_enter() { return held; } std::thread::yield_now(); }
}

fn ask(endpoint: &NtRegistryEndpoint<UnixStream>, frame: &[u8]) -> Option<Vec<u8>> {
    let held = enter(endpoint);
    exchange(&held, held.stream(), frame)
}

/// Issue tagged requests; return the rounds whose reply was not this
/// caller's own request.
fn client(endpoint: Arc<NtRegistryEndpoint<UnixStream>>, tag: u64) -> std::thread::JoinHandle<Vec<u32>> {
    std::thread::spawn(move || {
        let mut wrong = Vec::new();
        for round in 0..ROUNDS {
            let mut frame = Vec::from(tag.to_le_bytes()); frame.extend_from_slice(&round.to_le_bytes());
            if ask(&endpoint, &frame).as_deref() != Some(&frame[..]) { wrong.push(round); }
        }
        wrong
    })
}

#[test]
fn a_child_gets_its_own_connection_to_the_parents_service() {
    let service = service("own");
    let parent = launched(&service);
    let child = child_endpoint(&parent, connect).unwrap();
    assert!(!Arc::ptr_eq(&parent, &child));
    assert_eq!(child.service(), parent.service());
    let deadline = Instant::now() + PROGRESS_WAIT;
    while service.accepted.load(Ordering::SeqCst) < 2 && Instant::now() < deadline { std::thread::yield_now(); }
    assert_eq!(service.accepted.load(Ordering::SeqCst), 2, "the child reused its creator's stream");
}

#[test]
fn concurrent_parent_and_child_exchanges_each_receive_their_own_replies() {
    let service = service("concurrent");
    let parent = launched(&service);
    let child = child_endpoint(&parent, connect).unwrap();
    let parent_side = client(Arc::clone(&parent), PARENT_TAG);
    let child_side = client(Arc::clone(&child), CHILD_TAG);
    assert_eq!(parent_side.join().unwrap(), Vec::<u32>::new());
    assert_eq!(child_side.join().unwrap(), Vec::<u32>::new());
    assert!(!parent.is_torn() && !child.is_torn());
}

#[test]
fn a_parent_thread_stuck_mid_exchange_never_blocks_the_child() {
    let service = service("stuck");
    let parent = launched(&service);
    let child = child_endpoint(&parent, connect).unwrap();
    // A parent thread enters its exchange and never gets a reply.
    let held = parent.try_enter().expect("idle gate");
    held.stream().send(&(STALL.len() as u32).to_le_bytes()).unwrap();
    held.stream().send(STALL).unwrap();
    let (done, finished) = std::sync::mpsc::channel();
    let child_side = Arc::clone(&child);
    std::thread::spawn(move || { let _ = done.send(ask(&child_side, b"child")); });
    assert_eq!(finished.recv_timeout(PROGRESS_WAIT).expect("child blocked behind the parent's exchange"),
        Some(b"child".to_vec()));
    drop(held);
}

#[test]
fn a_failed_exchange_releases_the_gate_and_tears_only_its_process() {
    let service = service("interrupted");
    let parent = launched(&service);
    let child = child_endpoint(&parent, connect).unwrap();
    // The reply read fails as a stream error (a read timeout here).
    assert_eq!(ask(&parent, STALL), None);
    assert!(parent.is_torn());
    assert!(parent.try_enter().is_some(), "the gate stayed held after the exchange returned");
    assert_eq!(ask(&parent, b"next"), None);
    assert_eq!(ask(&child, b"child"), Some(b"child".to_vec()));
    assert!(!child.is_torn());
}

#[test]
fn a_reply_missed_by_its_requester_is_never_read_by_the_next_exchange() {
    let (client, mut server) = UnixStream::pair().unwrap();
    client.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let endpoint = NtRegistryEndpoint::new(client, Vec::from(&b"/registry"[..]));
    // No reply arrives in time: the request left, its answer is still owed.
    assert_eq!(ask(&endpoint, b"late"), None);
    assert!(endpoint.is_torn());
    let mut request = [0u8; 8]; server.read_exact(&mut request).unwrap();
    server.write_all(&4u32.to_le_bytes()).unwrap(); server.write_all(b"late").unwrap();
    // The late reply must not satisfy a later, different request.
    assert_eq!(ask(&endpoint, b"next"), None);
    server.set_nonblocking(true).unwrap();
    let mut extra = [0u8; 1];
    assert!(server.read(&mut extra).is_err(), "a torn endpoint sent another request");
}

#[test]
fn an_oversized_reply_length_tears_the_endpoint() {
    let (client, mut server) = UnixStream::pair().unwrap();
    let endpoint = NtRegistryEndpoint::new(client, Vec::from(&b"/registry"[..]));
    server.write_all(&(registry_wire::MAX_FRAME as u32 + 1).to_le_bytes()).unwrap();
    assert_eq!(ask(&endpoint, b"q"), None);
    assert!(endpoint.is_torn());
}

#[path = "nt_registry_exchange_signal.rs"]
mod signal;
