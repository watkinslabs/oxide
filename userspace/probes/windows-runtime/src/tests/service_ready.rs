//! Readiness datagram reaches the manager's socket, path or abstract.
use super::*;
use std::os::unix::net::UnixDatagram;
use std::time::Duration;

fn receive(socket: &UnixDatagram) -> Vec<u8> {
    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buffer = [0u8; 64];
    let count = socket.recv(&mut buffer).unwrap();
    buffer[..count].to_vec()
}

#[test]
fn ready_reaches_a_path_socket() {
    let dir = std::env::temp_dir().join(format!("oxide-service-ready-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir); std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("notify");
    let manager = UnixDatagram::bind(&path).unwrap();
    assert!(notify_ready(Some(path.to_str().unwrap())).unwrap());
    assert_eq!(receive(&manager), READY);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ready_reaches_an_abstract_socket() {
    let name = format!("oxide-service-ready-{}", std::process::id());
    let manager = UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(name.as_bytes()).unwrap()).unwrap();
    assert!(notify_ready(Some(&format!("@{name}"))).unwrap());
    assert_eq!(receive(&manager), READY);
}

#[test]
fn no_manager_is_not_an_error_and_a_relative_name_is() {
    assert!(!notify_ready(None).unwrap());
    assert!(!notify_ready(Some("")).unwrap());
    assert_eq!(notify_ready(Some("relative/notify")).unwrap_err().kind(), io::ErrorKind::InvalidInput);
}
