//! Race an actual remount backend against write admission on an alias.
mod common;

use std::sync::{Arc, Barrier};
use std::sync::atomic::{AtomicBool, Ordering};
use vfs::{FileType, InodeBuilder, InodeRef, KResult, VfsError};
use vfs::fs::FileSystem;
use vfs::mount::*;
use vfs::superblock::{next_anon_dev, SbStatFs, SuperOps, SB_RDONLY};

struct Backend {
    reached: Barrier,
    resume: Barrier,
    fail: AtomicBool,
}

impl SuperOps for Backend {
    fn statfs(&self) -> KResult<SbStatFs> { Ok(SbStatFs::default()) }

    fn remount_fs(&self, flags: u64, _: &str) -> KResult<()> {
        if flags & SB_RDONLY != 0 {
            self.reached.wait();
            self.resume.wait();
            if self.fail.load(Ordering::Acquire) { return Err(VfsError::Eio); }
        }
        Ok(())
    }
}

struct Directory;
impl vfs::InodeOps for Directory {
    fn lookup(&self, _: &vfs::Inode, _: &str) -> KResult<vfs::InodeHold> { Ok(vfs::InodeHold::adopt(directory())) }
}
fn directory() -> InodeRef {
    InodeBuilder::new(1, vfs::mk_mode(FileType::Directory, 0o755),
        Arc::new(Directory), vfs::default_file_ops()).build()
}

struct Fs(Arc<Backend>);
impl FileSystem for Fs {
    fn name(&self) -> &str { "remount-test" }
    fn root(&self) -> Option<vfs::InodeHold> {
        Some(vfs::InodeHold::adopt(directory()))
    }
    fn super_ops(&self) -> Option<Arc<dyn SuperOps>> { Some(self.0.clone()) }
}

#[test]
fn paused_readonly_backend_closes_aliases_and_rollback_restores_admission() {
    set_current_ns_provider(vfs::mntns::initial);
    common::install();
    let ops = Arc::new(Backend { reached: Barrier::new(2), resume: Barrier::new(2), fail: AtomicBool::new(true) });
    let fs: Arc<dyn FileSystem> = Arc::new(Fs(ops.clone()));
    common::register("/", fs.clone()).unwrap();
    let first = common::realize_active_sb(fs.clone(), fs.root(), next_anon_dev(), "remount-test".into());
    let sb = first.sb().clone();
    attach_sb_with_flags(Some(common::dentry("/tree")), first, 0).unwrap();
    let alias = vfs::ActiveSuper::acquire(&sb).unwrap();
    attach_sb_with_flags(Some(common::dentry("/tree/alias")), alias, 0).unwrap();
    let m = common::mount_at_path_exact("/tree").unwrap();
    let alias = common::mount_at_path_exact("/tree/alias").unwrap();

    mnt_get_write_access(&alias).unwrap();
    assert_eq!(remount_super_flags_by_id(m.mnt_id, MS_RDONLY, ""), Err(VfsError::Ebusy));
    assert_eq!(mnt_setattr_tree_by_id(m.mnt_id, MNT_RDONLY, 0), Err(VfsError::Ebusy));
    mnt_get_write_access(&m).expect("failed recursive setattr released the earlier hold");
    mnt_put_write_access(&m);
    assert!(!m.is_readonly());
    mnt_put_write_access(&alias);

    for fail in [true, false] {
        ops.fail.store(fail, Ordering::Release);
        std::thread::scope(|scope| {
            let thread = scope.spawn(|| remount_super_flags_by_id(m.mnt_id, MS_RDONLY, ""));
            ops.reached.wait();
            let during = mnt_get_write_access(&alias);
            let background = sb.sb_start_write_trylock();
            if background { sb.sb_end_write(); }
            if during.is_ok() { mnt_put_write_access(&alias); }
            ops.resume.wait();
            assert_eq!(thread.join().unwrap(), if fail { Err(VfsError::Eio) } else { Ok(()) });
            assert_eq!(during, Err(VfsError::Erofs));
            assert!(!background);
        });
        assert_eq!(sb.is_readonly(), !fail);
        assert_eq!(m.is_readonly(), !fail);
        if fail {
            mnt_get_write_access(&alias).expect("rollback reopened the alias");
            mnt_put_write_access(&alias);
        }
    }
    assert_eq!(mnt_get_write_access(&alias), Err(VfsError::Erofs));
    sb.reconfigure_super(0, SB_RDONLY, "").unwrap();
    let pin = MountPin::by_id(alias.mnt_id).unwrap();
    mnt_get_write_access(pin.mount()).unwrap();
    assert_eq!(common::unregister("/tree/alias"), 1);
    assert_eq!(sb.reconfigure_super(SB_RDONLY, 0, ""), Err(VfsError::Ebusy),
        "detaching the path must preserve an open alias's writer");
    mnt_put_write_access(pin.mount());
}
