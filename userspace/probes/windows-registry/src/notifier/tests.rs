//! Notification delivery over the paired stream, whoever writes.
use super::*;
use crate::{Client, Hive, RegistryStore, Request, Response, Role, Root, ServerLimits, Value, ValueType, REG_NOTIFY_CHANGE_LAST_SET};
use std::{num::NonZeroUsize, os::unix::net::UnixListener, time::Duration};

const LIMITS: ServerLimits = ServerLimits { max_clients: NonZeroUsize::new(8).unwrap() };

fn service(label: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let base = std::env::temp_dir().join(format!("oxide-registry-notifier-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base); std::fs::create_dir_all(&base).unwrap();
    let socket = base.join("machine.sock");
    let mut store = RegistryStore::open_exclusive(&base.join("machine.db"), Hive::Machine).unwrap();
    store.registry_mut().create_key(Root::LocalMachine, r"Software\Watched").unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    let role = Role::Machine { peers: crate::Peers::As(ntsec::Subject::from_unix(0, 0, &[])) };
    std::thread::spawn(move || crate::serve_listener(listener, store, LIMITS, role));
    (base, socket)
}

fn key(client: &mut Client) -> crate::KeyHandle {
    match client.execute(Request::Open { root: Root::LocalMachine, subkey: r"Software\Watched".into(), access: ntsec::access::MAXIMUM_ALLOWED, options: 0 }).unwrap() {
        Response::Handle { handle, .. } => handle, other => panic!("{other:?}"),
    }
}

/// A set by another connection that is no NT process completes the watch
/// at once on the watcher's notification stream, with no further request
/// from the watcher.
#[test]
fn a_foreign_writer_fires_the_watchers_stream() {
    let (base, socket) = service("foreign");
    let mut watcher = Client::connect(&socket).unwrap();
    let mut stream = open_stream(&mut watcher, &socket).unwrap();
    let watched = key(&mut watcher);
    let Response::Subscription(id) = watcher.execute(Request::Subscribe { key: watched, filter: REG_NOTIFY_CHANGE_LAST_SET, subtree: false }).unwrap() else { panic!("subscribe") };
    let mut writer = Client::connect(&socket).unwrap();
    let written = key(&mut writer);
    assert_eq!(writer.execute(Request::Set { key: written, name: "v".into(), value: Value { kind: ValueType::Dword, data: vec![1, 0, 0, 0] } }).unwrap(), Response::Success);
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut record = [0u8; 8];
    stream.read_exact(&mut record).expect("the fired id arrives");
    assert_eq!(u64::from_le_bytes(record), id);
    // One-shot: the next change sends nothing for that request.
    assert_eq!(writer.execute(Request::Set { key: written, name: "w".into(), value: Value { kind: ValueType::Dword, data: vec![2, 0, 0, 0] } }).unwrap(), Response::Success);
    stream.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    assert!(stream.read_exact(&mut record).is_err());
    let _ = std::fs::remove_dir_all(base);
}

/// A token pairs once, and an unknown one attaches nothing.
#[test]
fn a_token_attaches_once() {
    let (base, socket) = service("token");
    let mut client = Client::connect(&socket).unwrap();
    let Response::Token(token) = client.execute(Request::NotifyToken).unwrap() else { panic!("token") };
    let attach = |token: u64| {
        let mut stream = UnixStream::connect(&socket).unwrap();
        let mut frame = vec![syscall::registry_wire::NOTIFY_ATTACH]; frame.extend_from_slice(&token.to_le_bytes());
        stream.write_all(&(frame.len() as u32).to_le_bytes()).unwrap(); stream.write_all(&frame).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut echo = [0u8; 8];
        stream.read_exact(&mut echo).ok().map(|()| u64::from_le_bytes(echo))
    };
    assert_eq!(attach(token), Some(token));
    assert_eq!(attach(token), None, "a used token names nothing");
    assert_eq!(attach(token ^ 1), None);
    // Connection requests are the service's: the store refuses them.
    let mut store = RegistryStore::open(&base.join("other.db"), Hive::Account).unwrap();
    assert_eq!(store.execute(Request::NotifyToken), Response::Failure(crate::Error::InvalidFile));
    let _ = std::fs::remove_dir_all(base);
}
