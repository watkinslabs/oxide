//! fspick → reconfigure (superblock D15). `sys_fspick` now builds a
//! FOR_RECONFIGURE context bound to the picked mount's LIVE superblock + root
//! dentry (Linux `fs_context_for_reconfigure(dentry, sb->s_flags,
//! SB_FLAGS_USER_MASK)`), so a later `fsconfig(CMD_RECONFIGURE)` threads through
//! `reconfigure_super` and reconfigures THAT sb in place — not the prior LEGACY
//! no-op context that shared no state with the live SB.
//!
//! The syscall shim itself is `cfg(oxide-kernel)`; these tests exercise the exact
//! VFS construction it performs — `FsContext::for_reconfigure(sb, sb.s_root(),
//! sb.s_flags(), SB_FLAGS_USER_MASK)` then `reconfigure_super` — over a live SB,
//! proving the picked mount's superblock is what gets reconfigured.

use std::sync::Arc;

mod common;

use vfs::fs::fs_context::{vfs_get_tree, FsContext};
use vfs::fs::{reconfigure_super, FileSystem, SB_FLAGS_USER_MASK};
use vfs::superblock::{next_anon_dev, FileSystemType, SuperBlock, SB_RDONLY};
use vfs::{FileType, InodeBuilder, InodeRef, KResult,
          default_file_ops, default_inode_ops, mk_mode};

fn tdir() -> InodeRef {
    InodeBuilder::new(1, mk_mode(FileType::Directory, 0), default_inode_ops(), default_file_ops()).build()
}

struct TFs;
impl FileSystem for TFs {
    fn name(&self) -> &str { "pickfs" }
    fn root(&self) -> Option<vfs::InodeHold> { Some(vfs::InodeHold::adopt(tdir())) }
}

struct Ty;
impl FileSystemType for Ty {
    fn name(&self) -> &str { "pickfs" }
    fn mount(&self, _src: Option<&str>, _opts: &str) -> KResult<Arc<SuperBlock>> {
        Ok(common::realize_sb(Arc::new(TFs), TFs.root(), next_anon_dev(), "pickfs".to_string()))
    }
}

/// Build a live SB through the normal mount lane so it has a real `s_root`,
/// exactly as the mount the picked path resolves to would have.
fn live_sb() -> vfs::ActiveSuper {
    let mut fc = FsContext::for_mount(Arc::new(Ty), 0);
    vfs_get_tree(&mut fc).unwrap();
    vfs::ActiveSuper::acquire(fc.sb().unwrap()).unwrap()
}

/// Reproduce `sys_fspick` verbatim: bind a FOR_RECONFIGURE context to the live
/// `(sb, sb.s_root())`, seeded with the SB's current user flags `OR extra`.
fn fspick_like(sb: &Arc<SuperBlock>, extra: u64) -> FsContext {
    let root = sb.s_root().expect("live sb has an s_root");
    let sb_flags = sb.s_flags() | extra;
    FsContext::for_reconfigure(sb.clone(), root, sb_flags, SB_FLAGS_USER_MASK).unwrap()
}

#[test]
fn fspick_reconfigure_binds_live_sb_and_flips_ro() {
    let active = live_sb();
    let sb = active.sb();
    assert!(!sb.is_readonly(), "freshly mounted SB is RW");

    // fspick the mount, then fsconfig(SET_FLAG "ro") + CMD_RECONFIGURE — modelled
    // as the seeded SB_RDONLY the working parse path would deposit.
    let mut fc = fspick_like(&sb, SB_RDONLY);
    reconfigure_super(&mut fc).unwrap();
    assert!(sb.is_readonly(), "fspick→reconfigure flips the LIVE picked SB read-only");
}

#[test]
fn fspick_reconfigure_no_flag_delta_preserves_state() {
    let active = live_sb();
    let sb = active.sb();
    assert!(!sb.is_readonly());
    // A reconfigure that re-seeds the SB's current flags (no delta) is a no-op.
    let mut fc = fspick_like(&sb, 0);
    reconfigure_super(&mut fc).unwrap();
    assert!(!sb.is_readonly(), "no-delta reconfigure leaves the SB unchanged");
}

#[test]
fn fspick_reconfigure_clears_ro_back_to_rw() {
    let active = live_sb();
    let sb = active.sb();
    // Drive it RO first via an fspick'd reconfigure...
    let mut fc = fspick_like(&sb, SB_RDONLY);
    reconfigure_super(&mut fc).unwrap();
    assert!(sb.is_readonly());
    // ...then a second fspick (re-reads the now-RO s_flags) + an "rw" clear of the
    // masked SB_RDONLY bit re-admits writers.
    let root = sb.s_root().unwrap();
    let cleared = sb.s_flags() & !SB_RDONLY;
    let mut fc2 = FsContext::for_reconfigure(sb.clone(), root, cleared, SB_FLAGS_USER_MASK).unwrap();
    reconfigure_super(&mut fc2).unwrap();
    assert!(!sb.is_readonly(), "clearing SB_RDONLY via reconfigure re-admits writers");
}

#[test]
fn active_owner_abandoned_realized_context_preserves_only_metadata() {
    let mut fc = FsContext::for_mount(Arc::new(Ty), 0);
    vfs_get_tree(&mut fc).unwrap();
    let observer = fc.sb().unwrap().clone();
    drop(fc);
    assert_eq!(observer.s_active(), 0, "abandoned context leaked its active reference");
    assert!(observer.s_root().is_none());
}

#[test]
fn active_owner_security_rejection_unwinds_before_context_close() {
    struct Reject(std::sync::Mutex<Option<Arc<SuperBlock>>>);
    impl vfs::fs::FsContextSecurity for Reject {
        fn set_mnt_opts(&self, _: &mut FsContext, sb: &Arc<SuperBlock>) -> KResult<()> {
            *self.0.lock().unwrap() = Some(sb.clone());
            Err(vfs::VfsError::Eperm)
        }
    }
    let security = Arc::new(Reject(std::sync::Mutex::new(None)));
    let mut fc = FsContext::for_mount(Arc::new(Ty), 0);
    fc.set_security(security.clone());
    assert_eq!(vfs_get_tree(&mut fc), Err(vfs::VfsError::Eperm));
    let observer = security.0.lock().unwrap().take().unwrap();
    assert_eq!(observer.s_active(), 0, "rejected tree remained active until descriptor close");
    assert!(fc.root().is_none() && fc.sb().is_none());
}

#[derive(Default)]
struct Lifecycle {
    initialized: std::sync::atomic::AtomicUsize,
    reconfigured: std::sync::atomic::AtomicUsize,
    freed: std::sync::atomic::AtomicUsize,
}

struct Native(Arc<Lifecycle>);
impl FileSystemType for Native {
    fn name(&self) -> &str { "active-native" }
    fn mount(&self, _: Option<&str>, _: &str) -> KResult<Arc<SuperBlock>> {
        Err(vfs::VfsError::Einval)
    }
    fn init_fs_context(&self) -> Option<Arc<dyn vfs::fs::FsContextOps>> {
        self.0.initialized.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(self.0.clone())
    }
}

impl vfs::fs::FsContextOps for Lifecycle {
    fn get_tree(&self, fc: &mut FsContext) -> KResult<vfs::ActiveSuper> {
        vfs::fs::active_superblock_from_filesystem(fc.fs_type().clone(), Arc::new(TFs), TFs.root(),
            "active-native".into(), fc.sb_flags())
    }

    fn reconfigure(&self, _: &mut FsContext) -> KResult<()> {
        self.reconfigured.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    fn free(&self, _: &mut FsContext) {
        self.freed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[test]
fn active_owner_fsmount_close_preserves_context_and_fspick_reconfigure() {
    use std::sync::atomic::Ordering::Relaxed;
    use vfs::fs::{finish_clean_context, vfs_clean_context, vfs_cmd_reconfigure};
    let calls = Arc::new(Lifecycle::default());
    let mut fc = FsContext::for_mount(Arc::new(Native(calls.clone())), 0);
    vfs_get_tree(&mut fc).unwrap();
    let sb = fc.sb().unwrap().clone();
    let mount = vfs::mount::create_anon_mount(vfs::ActiveSuper::acquire(&sb).unwrap(), 0, 0, None).unwrap();
    vfs_clean_context(&mut fc);
    assert_eq!(sb.s_active(), 2, "mount and fs_context must own independent references");
    let mut picked = fspick_like(&sb, 0);
    assert_eq!(sb.s_active(), 3);
    vfs::mount::dissolve_anon(&mount);
    drop(mount);
    vfs::mount::drain_delayed_mounts();
    assert_eq!(sb.s_active(), 2);
    finish_clean_context(&mut fc).unwrap();
    vfs_cmd_reconfigure(&mut fc, true).unwrap();
    finish_clean_context(&mut picked).unwrap();
    vfs_cmd_reconfigure(&mut picked, true).unwrap();
    assert_eq!(calls.reconfigured.load(Relaxed), 2);
    drop(fc);
    assert_eq!(sb.s_active(), 1);
    drop(picked);
    assert_eq!(sb.s_active(), 0);
    assert!(sb.s_root().is_none());
    assert_eq!(calls.initialized.load(Relaxed), calls.freed.load(Relaxed));
}

#[test]
fn active_owner_original_description_releases_despite_reopen_and_path_observers() {
    use vfs::fs::{is_fs_context_file, new_fs_context_file, with_fs_context};
    use vfs::{Dentry, FdTable, File, FileCred, OpenFlags};
    let mut fc = FsContext::for_mount(Arc::new(Ty), 0);
    vfs_get_tree(&mut fc).unwrap();
    let sb = fc.sb().unwrap().clone();
    let file = new_fs_context_file(fc, FileCred::root(), Dentry::new_root);
    let reopened = File::new(file.inode().clone(), file.dentry().clone(), OpenFlags::O_RDWR);
    let path = File::new(file.inode().clone(), file.dentry().clone(), OpenFlags::O_PATH);
    assert!(!is_fs_context_file(&reopened));
    assert!(matches!(with_fs_context(&path, |_| ()), Err(vfs::VfsError::Einval)));
    let table = FdTable::new();
    let fd = table.alloc(file).unwrap();
    let dup = table.dup(fd).unwrap();
    table.close(fd).unwrap();
    assert_eq!(sb.s_active(), 1);
    let survivor = table.get(dup).unwrap();
    with_fs_context(&survivor, |fc| fc.infof("survived dup")).unwrap();
    let mut buf = [0; 64];
    let n = survivor.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"i survived dup\n");
    drop(survivor);
    table.close(dup).unwrap();
    assert_eq!(sb.s_active(), 1, "the queued file still owns its context");
    vfs::file::drain_delayed_files();
    assert_eq!(sb.s_active(), 0);
    assert!(Arc::ptr_eq(path.inode(), reopened.inode()));
    drop((path, reopened));
    vfs::file::drain_delayed_files();
}
