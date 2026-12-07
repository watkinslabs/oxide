//! Real daemon lock/socket lifetime boundary; no private registry implementation.
#![cfg(target_os = "linux")]

use std::{fs, io::{Read, Write}, os::unix::{fs::MetadataExt, net::UnixStream}, path::{Path, PathBuf},
    process::{Child, Command, Stdio}, thread, time::{Duration, Instant}};
use syscall::registry_wire;

const DEADLINE: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(10);
const CURRENT_USER: u8 = 1;

struct Fixture { directory: PathBuf, children: Vec<Child> }
impl Fixture {
    fn new() -> Self {
        let base = std::env::temp_dir();
        fs::create_dir_all(&base).unwrap();
        let base = base.canonicalize().unwrap();
        let output = Command::new("mktemp").arg("-d").arg(base.join("registry-lifetime.XXXXXX")).output().unwrap();
        assert!(output.status.success());
        Self { directory: PathBuf::from(String::from_utf8(output.stdout).unwrap().trim()), children: Vec::new() }
    }
    fn spawn(&mut self) -> u32 {
        let child = Command::new(env!("CARGO_BIN_EXE_registryd"))
            .arg(self.directory.join("registry.sock")).arg(self.directory.join("registry.db"))
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::inherit()).spawn().unwrap();
        let pid = child.id(); self.children.push(child); pid
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        for child in &mut self.children { let _ = child.kill(); let _ = child.wait(); }
        // Only the unique directory allocated by this fixture is removed, after child reaping.
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn wait_until(label: &str, mut ready: impl FnMut() -> bool) {
    let end = Instant::now() + DEADLINE;
    while !ready() { assert!(Instant::now() < end, "timed out: {label}"); thread::sleep(POLL); }
}

#[allow(dead_code)]
fn blocked_on_owner(owner: u32, waiter: u32) -> bool {
    let locks = fs::read_to_string("/proc/locks").expect("hosted Linux test requires /proc/locks");
    let mut owner_lock = None;
    for line in locks.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let blocked = fields.get(1) == Some(&"->");
        let start = if blocked { 2 } else { 1 };
        if fields.get(start) != Some(&"FLOCK") { continue; }
        let pid = fields.get(start + 3).and_then(|pid| pid.parse::<u32>().ok());
        if !blocked && pid == Some(owner) { owner_lock = fields.get(start + 4).copied(); }
        if blocked && pid == Some(waiter) && owner_lock.is_some()
            && fields.get(start + 4).copied() == owner_lock { return true; }
    }
    false
}

fn socket_identity(socket: &Path) -> (u64, u64) {
    let metadata = fs::symlink_metadata(socket).expect("live owner's socket must remain linked");
    (metadata.dev(), metadata.ino())
}

fn query_root(socket: &Path) {
    let mut stream = UnixStream::connect(socket).expect("fresh client must reach the original owner");
    request_handle(&mut stream, registry_wire::OPEN, "");
}

fn request_handle(stream: &mut UnixStream, operation: u8, name: &str) -> u64 {
    stream.set_read_timeout(Some(DEADLINE)).unwrap(); stream.set_write_timeout(Some(DEADLINE)).unwrap();
    let mut request = vec![operation, CURRENT_USER];
    request.extend_from_slice(&(name.len() as u32).to_le_bytes()); request.extend_from_slice(name.as_bytes());
    // Options precede a create's access; a create also names no descriptor
    // and no class text.
    if operation == registry_wire::CREATE { request.extend_from_slice(&0u32.to_le_bytes()); }
    request.extend_from_slice(&windows_registry::ntsec::access::KEY_ALL_ACCESS.to_le_bytes());
    // An open's options follow its access.
    if operation == registry_wire::CREATE { request.extend_from_slice(&0u32.to_le_bytes()); request.extend_from_slice(&0u32.to_le_bytes()); }
    else { request.extend_from_slice(&0u32.to_le_bytes()); }
    stream.write_all(&(request.len() as u32).to_le_bytes()).unwrap(); stream.write_all(&request).unwrap();
    let mut length = [0; 4]; stream.read_exact(&mut length).unwrap();
    let expected = if operation == registry_wire::CREATE { 14 } else { 13 };
    assert_eq!(u32::from_le_bytes(length), expected, "root open must return a typed handle");
    let mut response = [0; 14]; stream.read_exact(&mut response[..expected as usize]).unwrap();
    assert_eq!(response[0], if operation == registry_wire::CREATE { registry_wire::RESPONSE_CREATED } else { registry_wire::RESPONSE_HANDLE });
    let handle = u64::from_le_bytes(response[1..9].try_into().unwrap());
    assert_ne!(handle, 0); handle
}

fn send_frame(stream: &mut UnixStream, request: &[u8]) {
    stream.write_all(&(request.len() as u32).to_le_bytes()).unwrap(); stream.write_all(request).unwrap();
}
fn read_frame(stream: &mut UnixStream) -> Vec<u8> {
    let mut length = [0; 4]; stream.read_exact(&mut length).unwrap();
    let length = u32::from_le_bytes(length) as usize;
    assert!(length > 0 && length <= registry_wire::MAX_FRAME);
    let mut response = vec![0; length]; stream.read_exact(&mut response).unwrap(); response
}
fn value_request(operation: u8, key: u64, name: &str) -> Vec<u8> {
    let mut frame = vec![operation]; frame.extend_from_slice(&key.to_le_bytes());
    frame.extend_from_slice(&(name.len() as u32).to_le_bytes()); frame.extend_from_slice(name.as_bytes()); frame
}
fn set_dword(stream: &mut UnixStream, key: u64, name: &str, value: u32) {
    let mut frame = value_request(registry_wire::SET, key, name);
    frame.extend_from_slice(&(windows_registry::ValueType::Dword.raw()).to_le_bytes());
    frame.extend_from_slice(&4u32.to_le_bytes()); frame.extend_from_slice(&value.to_le_bytes());
    send_frame(stream, &frame); assert_eq!(read_frame(stream), [registry_wire::RESPONSE_SUCCESS]);
}
fn expect_dword(stream: &mut UnixStream, value: u32) {
    let mut expected = vec![registry_wire::RESPONSE_VALUE];
    expected.extend_from_slice(&(windows_registry::ValueType::Dword.raw()).to_le_bytes());
    expected.extend_from_slice(&4u32.to_le_bytes()); expected.extend_from_slice(&value.to_le_bytes());
    assert_eq!(read_frame(stream), expected);
}

#[test]
fn idle_persistent_client_does_not_block_another_client_or_split_store() {
    let mut fixture = Fixture::new(); let socket = fixture.directory.join("registry.sock");
    fixture.spawn();
    wait_until("daemon socket", || { assert!(fixture.children[0].try_wait().unwrap().is_none()); socket.exists() });
    let mut first = UnixStream::connect(&socket).unwrap();
    request_handle(&mut first, registry_wire::OPEN, "");
    // First has completed a real request and remains connected: accept order is established.
    let mut second = UnixStream::connect(&socket).unwrap();
    // A create makes only the last element; the Default profile provides Software.
    request_handle(&mut second, registry_wire::CREATE, "Software");
    let created = request_handle(&mut second, registry_wire::CREATE, "Software\\ConcurrentClients");
    let opened = request_handle(&mut first, registry_wire::OPEN, "Software\\ConcurrentClients");
    assert_ne!(created, opened, "both connections allocate from one canonical handle sequence");
    set_dword(&mut second, created, "from-second", 41);
    set_dword(&mut first, opened, "from-first", 73);
    // Requests outstanding on both connections; distinct payloads expose response misrouting.
    send_frame(&mut first, &value_request(registry_wire::QUERY, opened, "from-second"));
    send_frame(&mut second, &value_request(registry_wire::QUERY, created, "from-first"));
    expect_dword(&mut second, 73); expect_dword(&mut first, 41);
    drop(second);
    request_handle(&mut first, registry_wire::OPEN, "Software\\ConcurrentClients");
}

#[test]
fn partial_frame_client_does_not_hold_registry_owner() {
    let mut fixture = Fixture::new(); let socket = fixture.directory.join("registry.sock");
    fixture.spawn();
    wait_until("daemon socket", || { assert!(fixture.children[0].try_wait().unwrap().is_none()); socket.exists() });
    let mut first = UnixStream::connect(&socket).unwrap();
    request_handle(&mut first, registry_wire::OPEN, "");
    first.write_all(&[6, 0]).unwrap();
    query_root(&socket);
    drop(first);
    query_root(&socket);
}

#[test]
fn second_daemon_declines_and_leaves_the_live_owner_serving() {
    let mut fixture = Fixture::new(); let socket = fixture.directory.join("registry.sock");
    fixture.spawn();
    wait_until("first daemon socket", || { assert!(fixture.children[0].try_wait().unwrap().is_none()); socket.exists() });
    query_root(&socket); let original = socket_identity(&socket);
    fixture.spawn();
    // The contender takes the database lock before it can touch the socket, so
    // finding it held is a normal outcome: it declines and exits successfully
    // rather than parking forever or replacing a live endpoint.
    wait_until("second daemon declined", || fixture.children[1].try_wait().unwrap().is_some());
    assert!(fixture.children[1].try_wait().unwrap().unwrap().success(),
        "a launch finding the shared service already up is not a failure");
    assert_eq!(socket_identity(&socket), original, "contender replaced the owner's socket");
    assert!(fixture.children[0].try_wait().unwrap().is_none(), "the original owner must still be serving");
    query_root(&socket);
}

#[test]
fn declining_daemon_leaves_a_usable_shared_service_for_a_later_application() {
    let mut fixture = Fixture::new(); let socket = fixture.directory.join("registry.sock");
    fixture.spawn();
    wait_until("first daemon socket", || { assert!(fixture.children[0].try_wait().unwrap().is_none()); socket.exists() });
    let mut first = UnixStream::connect(&socket).unwrap();
    // A create makes only the last element; the Default profile provides Software.
    request_handle(&mut first, registry_wire::CREATE, "Software");
    let key = request_handle(&mut first, registry_wire::CREATE, "Software\\SharedService");
    set_dword(&mut first, key, "written-before-second-launch", 7);
    // A second application's launch attempts the daemon again, as the wrapper does.
    fixture.spawn();
    wait_until("second daemon declined", || fixture.children[1].try_wait().unwrap().is_some());
    // That second application then reaches the same live service and the same state.
    let mut second = UnixStream::connect(&socket).unwrap();
    let same = request_handle(&mut second, registry_wire::OPEN, "Software\\SharedService");
    send_frame(&mut second, &value_request(registry_wire::QUERY, same, "written-before-second-launch"));
    expect_dword(&mut second, 7);
}

/// Each whole-database commit creates a temporary file and renames it over the
/// database, so the database inode counts commits from outside the daemon.
fn database_identity(database: &Path) -> u64 {
    fs::symlink_metadata(database).expect("the owner's database must remain linked").ino()
}

#[test]
fn a_run_of_sets_does_not_commit_the_database_once_per_set() {
    const SETS: u32 = 47;
    let mut fixture = Fixture::new();
    let socket = fixture.directory.join("registry.sock"); let database = fixture.directory.join("registry.db");
    fixture.spawn();
    wait_until("daemon socket", || { assert!(fixture.children[0].try_wait().unwrap().is_none()); socket.exists() });
    let mut client = UnixStream::connect(&socket).unwrap();
    // A create makes only the last element; the Default profile provides Software.
    request_handle(&mut client, registry_wire::CREATE, "Software");
    let key = request_handle(&mut client, registry_wire::CREATE, "Software\\StartupBurst");
    let opened = database_identity(&database);
    for index in 0..SETS { set_dword(&mut client, key, &format!("Value{index}"), index); }
    assert_eq!(database_identity(&database), opened, "a set committed the whole database on its own");
    // The values are live in the owner regardless of what has reached storage.
    send_frame(&mut client, &value_request(registry_wire::QUERY, key, "Value46"));
    expect_dword(&mut client, SETS - 1);
    // Disconnect is the session's last chance to commit, and must take it.
    drop(client);
    wait_until("disconnect commit", || database_identity(&database) != opened);
    let mut later = UnixStream::connect(&socket).unwrap();
    let same = request_handle(&mut later, registry_wire::OPEN, "Software\\StartupBurst");
    send_frame(&mut later, &value_request(registry_wire::QUERY, same, "Value46"));
    expect_dword(&mut later, SETS - 1);
}

/// The service manager's stop (`SIGTERM`) commits what the lazy writer has
/// not, while a client is still connected and before any lazy interval ends,
/// and the service exits successfully.
#[test]
fn a_stop_commits_pending_sets_before_the_service_exits() {
    let mut fixture = Fixture::new();
    let socket = fixture.directory.join("registry.sock"); let database = fixture.directory.join("registry.db");
    let pid = fixture.spawn();
    wait_until("daemon socket", || { assert!(fixture.children[0].try_wait().unwrap().is_none()); socket.exists() });
    let mut client = UnixStream::connect(&socket).unwrap();
    request_handle(&mut client, registry_wire::CREATE, "Software");
    let key = request_handle(&mut client, registry_wire::CREATE, "Software\\StopCommit");
    let opened = database_identity(&database);
    set_dword(&mut client, key, "pending", 29);
    // SAFETY: kill sends SIGTERM to the daemon this fixture spawned and still owns.
    assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGTERM) }, 0);
    wait_until("daemon stopped", || fixture.children[0].try_wait().unwrap().is_some());
    assert!(fixture.children[0].try_wait().unwrap().unwrap().success(), "a committed stop is a clean exit");
    assert_ne!(database_identity(&database), opened, "the stop committed the database");
    drop(client);
    fixture.spawn();
    // The stopped owner's socket file remains; the restart binds a new one.
    let mut later = None;
    wait_until("restarted daemon socket", || { assert!(fixture.children[1].try_wait().unwrap().is_none()); later = UnixStream::connect(&socket).ok(); later.is_some() });
    let mut later = later.unwrap();
    let same = request_handle(&mut later, registry_wire::OPEN, "Software\\StopCommit");
    send_frame(&mut later, &value_request(registry_wire::QUERY, same, "pending"));
    expect_dword(&mut later, 29);
}
