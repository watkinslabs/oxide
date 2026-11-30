//! Creation and hard-link timestamps observed through ext4 getattr and after remount.
extern crate alloc;
mod common;

use core::sync::atomic::{AtomicU64, Ordering};
use ext4::inode::{S_IFBLK, S_IFCHR, S_IFIFO, S_IFSOCK};
use ext4::rootfs::Ext4Mount;
use vfs::fs::FileSystem;
use vfs::{CreateCtx, Timespec64, idmap::Idmap};

const BASE: u64 = 1_700_000_000_000_000_000;
const STEP: u64 = 1_000_000_000;
static CLOCK: AtomicU64 = AtomicU64::new(BASE);
fn clock() -> u64 { CLOCK.load(Ordering::Relaxed) }
fn tick(i: u64) -> Timespec64 {
    let ns = BASE + i * STEP;
    CLOCK.store(ns, Ordering::Relaxed);
    Timespec64::from_clock_ns(ns)
}

#[test]
fn special_creation_and_link_change_times() {
    vfs::inode_times::set_realtime_provider(clock);
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = Ext4Mount::open(disk.clone()).unwrap();
    let sb = common::realize_sb(fs.clone(), fs.root(), 1, "ext4".into());
    let st = fs.state();
    let birth = tick(0);
    let target = st.create_at(b"/target", 0o644).unwrap();
    let id = Idmap::identity();
    let specials = [(b"/fifo".as_slice(), S_IFIFO), (b"/chr", S_IFCHR), (b"/blk", S_IFBLK), (b"/sock", S_IFSOCK)];
    for (i, (path, kind)) in specials.iter().enumerate() {
        let now = tick(i as u64 + 1);
        st.mknod_at(path, kind | 0o600, 0).unwrap();
        let k = st.lookup_inode_any(path).unwrap().getattr(&id);
        assert_eq!((k.btime, k.atime, k.mtime, k.ctime), (Some(now), now, now, now), "{path:?}");
    }
    let linked = tick(5);
    let root = st.lookup_inode_any(b"/").unwrap();
    root.link_child(&target, "alias", &CreateCtx::root()).unwrap();
    for inode in [target.clone(), st.lookup_inode_any(b"/alias").unwrap()] {
        let k = inode.getattr(&id);
        assert_eq!((k.btime, k.mtime, k.ctime, k.nlink), (Some(birth), birth, linked, 2));
    }
    let next = tick(6);
    st.link_at(b"/alias", b"/another").unwrap();
    assert_eq!((target.ctime(), target.nlink()), (Some(next), 3));
    let last = tick(7);
    st.link_inode_at(st.mount.lookup_path(b"/alias").unwrap(), b"/last").unwrap();
    assert_eq!((target.ctime(), target.nlink()), (Some(last), 4));

    let ino = st.mount.lookup_path(b"/alias").unwrap();
    tick(8);
    st.mount.fail_inode_write_for_tests(ino, 0);
    assert!(root.unlink_child_with_victim("another", &target).is_err());
    assert!(st.lookup_path(b"/another").is_some());
    assert_eq!((target.ctime(), target.nlink()), (Some(last), 4));

    let unlinked = tick(9);
    root.unlink_child_with_victim("another", &target).unwrap();
    for live in [target.clone(), root.lookup("alias").unwrap()] {
        let k = live.getattr(&id);
        assert_eq!((k.btime, k.mtime, k.ctime, k.nlink), (Some(birth), birth, unlinked, 3));
    }
    assert_eq!((root.mtime(), root.ctime()), (Some(unlinked), Some(unlinked)));
    let disk_inode = st.mount.read_inode(ino).unwrap();
    assert_eq!((disk_inode.links_count, disk_inode.mtime, disk_inode.ctime), (3, birth, unlinked));

    sb.sync_fs(true).unwrap();
    drop((root, target, sb, fs));
    let reopened = Ext4Mount::open(disk).unwrap();
    let st = reopened.state();
    let k = st.lookup_inode_any(b"/alias").unwrap().getattr(&id);
    assert_eq!((k.btime, k.mtime, k.ctime, k.nlink), (Some(birth), birth, unlinked, 3));
    for (i, (path, _)) in specials.iter().enumerate() {
        let created = Timespec64::from_clock_ns(BASE + (i as u64 + 1) * STEP);
        let k = st.lookup_inode_any(path).unwrap().getattr(&id);
        assert_eq!((k.btime, k.atime, k.mtime, k.ctime), (Some(created), created, created, created));
    }
}
