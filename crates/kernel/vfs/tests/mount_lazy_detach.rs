//! B226: MNT_DETACH lazy umount — a busy mount is unlinked from the namespace
//! tree at once (no EBUSY), but its superblock teardown (`put_super`) is
//! DEFERRED until the last external reference (`mnt_count`, Linux `f_path.mnt`)
//! drops. Mirrors Linux `do_umount(MNT_DETACH)` → `umount_tree` +
//! `mntput_no_expire`: detach immediately, `deactivate_super` only on the final
//! `mntput`. Drives the real global mount engine through the hosted dentry-
//! identity fixture (`common`), no QEMU.
//!
//! Fails-before: `unregister_top` called `put_super_if_last` synchronously per
//! victim, so a still-referenced lazily-detached mount tore its SB down while a
//! pin was held (s_active 1 → 0 at detach). Passes-after: the pin defers the
//! teardown to `mntput`.

use std::sync::{Arc, Mutex, MutexGuard};

use vfs::fs::FileSystem;
use vfs::inode::Inode;
use vfs::{FileType, InodeBuilder, InodeOps, InodeRef, KResult, default_file_ops, mk_mode};

mod common;

static SERIAL: Mutex<()> = Mutex::new(());

fn guard() -> MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    vfs::mount::set_current_ns_provider(common::current_namespace);
    common::install();
    g
}

fn set_namespace(key: u64) -> vfs::mntns::MntNamespaceRef {
    let namespace = common::namespace_for_key(key);
    common::set_current_namespace(namespace.clone());
    namespace
}

struct TFs { root_ino: u64 }
impl FileSystem for TFs {
    fn name(&self) -> &str { "tfs" }
    fn root(&self) -> Option<vfs::InodeHold> { Some(vfs::InodeHold::adopt(make_tdir(self.root_ino))) }
}
struct TDirOps;
impl InodeOps for TDirOps {
    fn lookup(&self, _inode: &Inode, _n: &str) -> KResult<vfs::InodeHold> { Ok(vfs::InodeHold::adopt(make_tdir(0xD60))) }
}
fn make_tdir(ino: u64) -> InodeRef {
    InodeBuilder::new(ino, mk_mode(FileType::Directory, 0o755), Arc::new(TDirOps), default_file_ops()).build()
}
fn fs(ino: u64) -> Arc<dyn FileSystem> { Arc::new(TFs { root_ino: ino }) }

// (1) Lazy detach of a BUSY mount (has a child) succeeds AND defers the SB
// teardown while an external `mnt_count` pin is held; the final `mntput`
// completes it.
#[test]
fn lazy_detach_of_busy_mount_defers_put_super() {
    let _g = guard();
    let namespace = set_namespace(0xD5);
    common::register("/", fs(0x1)).expect("root");
    common::register("/a", fs(0x2)).expect("a");
    common::register("/a/b", fs(0x3)).expect("b");          // makes /a busy
    assert!(vfs::mount::has_child_mounts(&common::dentry("/a"), namespace.id()), "/a busy via /a/b");

    // Hold an external reference on /a (Linux: an open file's `f_path.mnt`).
    let a = common::mount_at_path_exact("/a").expect("/a mounted");
    let b = common::mount_at_path_exact("/a/b").expect("/a/b mounted");
    vfs::mount::mntget(&a);
    assert_eq!(a.sb().s_active(), 1, "pinned /a SB starts with one active ref");
    assert_eq!(b.sb().s_active(), 1, "/a/b SB starts with one active ref");

    // Lazy (MNT_DETACH) umount of the busy subtree {a, b}.
    let removed = vfs::mount::unregister_top(&common::dentry("/a"), true);
    assert_eq!(removed, 2, "lazy detach removed a and b from the tree");
    assert!(common::mount_at_path_exact("/a").is_none(), "/a unlinked from tree at once");
    assert!(common::mount_at_path_exact("/a/b").is_none(), "/a/b unlinked from tree");
    assert!(a.is_detached(), "/a flagged MNT_DETACHED");

    // /a/b had no external pin → torn down immediately on detach.
    vfs::mount::drain_delayed_mounts();
    assert_eq!(b.sb().s_active(), 0, "unpinned child SB torn down at detach");
    // /a is pinned → its SB teardown is DEFERRED (this is the fails-before line).
    assert_eq!(a.sb().s_active(), 1, "pinned /a SB teardown deferred past detach");

    // Drop the last external reference → deferred `put_super` runs now.
    vfs::mount::mntput(&a);
    vfs::mount::drain_delayed_mounts();
    assert_eq!(a.sb().s_active(), 0, "final mntput completes the deferred teardown");
}

// (2) Lazy detach of an UNPINNED busy mount tears the SB down immediately —
// the deferral is keyed on a live `mnt_count`, not on the lazy flag alone.
#[test]
fn lazy_detach_without_pin_tears_down_now() {
    let _g = guard();
    let _namespace = set_namespace(0xD6);
    common::register("/", fs(0x1)).expect("root");
    common::register("/a", fs(0x2)).expect("a");
    common::register("/a/b", fs(0x3)).expect("b");

    let a = common::mount_at_path_exact("/a").expect("/a mounted");
    assert_eq!(a.mnt_count(), 0, "no external pin held");
    assert_eq!(a.sb().s_active(), 1, "/a SB active before umount");

    assert_eq!(vfs::mount::unregister_top(&common::dentry("/a"), true), 2, "subtree detached");
    assert!(a.is_detached(), "/a flagged MNT_DETACHED");
    vfs::mount::drain_delayed_mounts();
    assert_eq!(a.sb().s_active(), 0, "unpinned lazy detach tears the SB down at once");
}

#[test]
fn open_description_keeps_detached_mount_alive_until_final_close() {
    let _g = guard();
    let _namespace = set_namespace(0xD7);
    common::register("/", fs(0x1)).unwrap();
    common::register("/open", fs(0x4)).unwrap();
    let m = common::mount_at_path_exact("/open").unwrap();
    let ino = InodeBuilder::new(0xD70, mk_mode(FileType::Regular, 0o644), Arc::new(TDirOps), default_file_ops())
        .sb(Arc::downgrade(m.sb())).build();
    let d = vfs::Dentry::new(None, "kept".into(), ino.clone());
    let file = vfs::File::new_at(ino, d, vfs::OpenFlags::O_RDONLY, m.mnt_id, vfs::FileCred::root()).unwrap();
    let duplicate = file.clone();
    assert_eq!(m.mnt_count(), 1, "one mount pin per open description");
    assert_eq!(vfs::mount::unregister_top(&common::dentry("/open"), true), 1);
    assert!(vfs::mount::mount_by_id(m.mnt_id).is_none());
    assert_eq!(m.sb().s_active(), 1, "open file defers filesystem teardown");
    assert!(Arc::ptr_eq(&file.vfsmount().unwrap(), &m), "file keeps the original mount after namespace removal");
    {
        let _mutation = file.mount_write_guard().expect("detached file retains mutation admission");
        assert_eq!(m.sb().sb_writers(), 1);
        assert_eq!(m.mnt_count(), 2);
    }
    assert_eq!(m.sb().sb_writers(), 0);
    drop(file);
    assert_eq!(m.mnt_count(), 1, "dup shares the same description pin");
    assert_eq!(m.sb().s_active(), 1);
    drop(duplicate);
    vfs::cleanup::drain_delayed_cleanup();
    assert_eq!(m.mnt_count(), 0);
    assert_eq!(m.sb().s_active(), 0, "last close performs deferred teardown");
}

#[test]
fn writable_open_blocks_readonly_remount_but_not_freeze() {
    let _g = guard();
    let _namespace = set_namespace(0xD8);
    common::register("/", fs(0x1)).unwrap();
    common::register("/writer", fs(0x5)).unwrap();
    let m = common::mount_at_path_exact("/writer").unwrap();
    let ino = InodeBuilder::new(0xD80, mk_mode(FileType::Regular, 0o644), Arc::new(TDirOps), default_file_ops())
        .sb(Arc::downgrade(m.sb())).build();
    let file = vfs::file::open_file_at(ino.clone(), vfs::Dentry::new_root(ino.clone()), vfs::OpenFlags::O_RDWR,
        m.mnt_id, vfs::FileCred::root(), None).unwrap();
    assert_eq!(m.writers(), 1);
    assert_eq!(m.sb().sb_writers(), 0, "an idle descriptor does not block snapshots");
    assert_eq!(m.sb().freeze_super(), Ok(()));
    assert_eq!(m.sb().thaw_super(), Ok(()));
    let duplicate = file.clone();
    assert_eq!(vfs::mount::remount_flags_by_id(m.mnt_id, vfs::mount::MS_RDONLY), Err(vfs::VfsError::Ebusy));
    drop(file);
    assert_eq!(m.writers(), 1);
    drop(duplicate);
    vfs::cleanup::drain_delayed_cleanup();
    assert_eq!(m.writers(), 0);
    assert_eq!(ino.writecount(), 0);
    assert_eq!(vfs::mount::remount_flags_by_id(m.mnt_id, vfs::mount::MS_RDONLY), Ok(()));
}

#[test]
fn backend_release_keeps_mount_write_access_until_it_finishes() {
    let _g = guard();
    let _namespace = set_namespace(0xD9);
    common::register("/", fs(0x1)).unwrap();
    common::register("/release", fs(0x6)).unwrap();
    let m = common::mount_at_path_exact("/release").unwrap();
    struct ReleaseOps { mount: Arc<vfs::mount::Mount> }
    impl vfs::FileOps for ReleaseOps {
        fn on_release_file(&self, file: &vfs::File) {
            assert_eq!(self.mount.writers(), 1, "backend close still owns mount write access");
            assert_eq!(file.inode().writecount(), 1);
            assert_eq!(self.mount.sb().sb_writers(), 0);
        }
    }
    let ops = Arc::new(ReleaseOps { mount: m.clone() });
    let ino = InodeBuilder::new(0xD90, mk_mode(FileType::Regular, 0o644), Arc::new(TDirOps), ops)
        .sb(Arc::downgrade(m.sb())).build();
    let file = vfs::file::open_file_at(ino.clone(), vfs::Dentry::new_root(ino.clone()), vfs::OpenFlags::O_RDWR,
        m.mnt_id, vfs::FileCred::root(), None).unwrap();
    drop(file);
    vfs::cleanup::drain_delayed_cleanup();
    assert_eq!(m.writers(), 0);
    assert_eq!(ino.writecount(), 0);
}
