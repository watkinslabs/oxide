//! Observe final-rights publication through the real datagram receive path.
#![cfg(feature = "hosted")]
use std::sync::{Arc, atomic::{AtomicUsize, Ordering::SeqCst}};
use net::{sock::{InetSocket, SockKind}, recv_result::RecvOptions};
use vfs::{Dentry, File, FileOps, FileType, InodeBuilder, InodeHold, OpenFlags,
    default_inode_ops, mk_mode};

static PUTS: AtomicUsize = AtomicUsize::new(0);
static ATOMIC_PUTS: AtomicUsize = AtomicUsize::new(0);
static RELEASES: AtomicUsize = AtomicUsize::new(0);

struct Admission;
impl vfs::cleanup::TaskWork<vfs::FileHandle> for Admission {
    fn queue(self: Box<Self>, file: Arc<vfs::FileHandle>) -> Result<(), Arc<vfs::FileHandle>> {
        PUTS.fetch_add(1, SeqCst);
        if sched::preempt::in_atomic() { ATOMIC_PUTS.fetch_add(1, SeqCst); }
        Err(file)
    }
}
fn reserve() -> Option<Box<dyn vfs::cleanup::TaskWork<vfs::FileHandle>>> { Some(Box::new(Admission)) }
static HOOKS: vfs::cleanup::Hooks<vfs::FileHandle> = vfs::cleanup::Hooks::new(reserve, || {});

struct Backend;
impl FileOps for Backend {
    fn on_release_file(&self, _: &File) { RELEASES.fetch_add(1, SeqCst); }
}

#[test]
fn plain_datagram_receive_discards_rights_outside_socket_bh_guard() {
    vfs::file::set_file_cleanup_hooks(&HOOKS);
    let socket = InetSocket::new_unix_dgram_in(network_namespace::initial());
    let queue = match &*socket.kind.lock() {
        SockKind::UnixDgram(queue) => queue.clone(),
        _ => unreachable!(),
    };
    let inode = InodeHold::adopt(InodeBuilder::new(71,
        mk_mode(FileType::Regular, 0o600), default_inode_ops(), Arc::new(Backend)).build());
    let file = File::new(inode.inode().clone(), Dentry::new_root(inode.inode().clone()), OpenFlags::O_RDONLY);
    let weak = vfs::FileRef::downgrade(&file);
    queue.try_push(net::UnixDgram { payload: b"abc".to_vec(),
        creds: Default::default(), fds: vec![file] }).unwrap();

    let peek = net::sock_io::recvfrom_opts(&socket, 2, RecvOptions { peek: true }).unwrap();
    assert_eq!(peek.payload, b"ab");
    assert_eq!(peek.full_len, 3);
    assert!(weak.upgrade().is_some());
    assert_eq!(PUTS.load(SeqCst), 0);

    let got = net::sock_io::recvfrom_opts(&socket, 2, RecvOptions::default()).unwrap();
    assert_eq!(got.payload, b"ab");
    assert_eq!(got.full_len, 3);
    assert!(weak.upgrade().is_none());
    assert_eq!(PUTS.load(SeqCst), 1);
    assert_eq!(ATOMIC_PUTS.load(SeqCst), 0, "final rights put retained socket/BH context");
    assert_eq!(RELEASES.load(SeqCst), 0);
    vfs::file::drain_delayed_files();
    assert_eq!(RELEASES.load(SeqCst), 1);
    assert!(matches!(net::sock_io::recvfrom_opts(&socket, 2, RecvOptions::default()), Err(net::NetError::Eagain)));
    socket.read_shut.store(true, SeqCst);
    assert!(net::sock_io::recvfrom_opts(&socket, 2, RecvOptions::default()).unwrap().payload.is_empty());
}
