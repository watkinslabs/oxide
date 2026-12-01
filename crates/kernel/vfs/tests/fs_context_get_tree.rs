//! `get_tree_*` superblock-sharing helpers. A backend's
//! `get_tree` op calls `get_tree_nodev` (fresh SB per mount), `get_tree_single`
//! (one SB for the whole fs_type), or `get_tree_keyed` (SB shared by a key)
//! instead of hand-allocating. Fails-before: only the classic `->mount` path
//! existed; there was no `sget`-style sharing, so two mounts of a
//! single-instance pseudo-fs each built a divergent SB. These prove nodev never
//! shares, single collapses to one SB (fill_super runs once), keyed shares by
//! key, and the user `sb_flags` slice is stamped on the freshly built SB.
//!
//! The canonical VFS superblock registry owns both sharing and iteration. Each
//! test uses unique fs-type names so its selection key is independent.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

mod common;

use vfs::fs::{get_tree_keyed, get_tree_nodev, get_tree_single, FileSystem};
use vfs::fs::fs_context::FsContext;
use vfs::superblock::{next_anon_dev, FileSystemType, SuperBlock, SB_RDONLY};
use vfs::{FileType, InodeBuilder, InodeRef, KResult, VfsError,
          default_file_ops, default_inode_ops, mk_mode};

fn tdir() -> InodeRef {
    InodeBuilder::new(1, mk_mode(FileType::Directory, 0), default_inode_ops(), default_file_ops()).build()
}

struct TFs { nm: &'static str }
impl FileSystem for TFs {
    fn name(&self) -> &str { self.nm }
    fn root(&self) -> Option<vfs::InodeHold> { Some(vfs::InodeHold::adopt(tdir())) }
}

struct Ty { nm: &'static str }
impl FileSystemType for Ty {
    fn name(&self) -> &str { self.nm }
    fn mount(&self, _src: Option<&str>, _opts: &str) -> KResult<Arc<SuperBlock>> { Err(VfsError::Einval) }
}

/// A fill_super closure factory: builds a real SB over a fresh root and counts
/// how many times fill actually ran (Linux only runs fill_super on a cache miss).
fn filler(nm: &'static str, calls: Arc<AtomicU32>)
    -> impl FnOnce(&mut FsContext) -> KResult<Arc<SuperBlock>> {
    move |_fc| {
        calls.fetch_add(1, Ordering::SeqCst);
        let fs: Arc<dyn FileSystem> = Arc::new(TFs { nm });
        Ok(common::realize_sb(fs.clone(), TFs { nm }.root(), next_anon_dev(), nm.to_string()))
    }
}

#[test]
fn nodev_builds_a_fresh_sb_every_call() {
    let ty: Arc<dyn FileSystemType> = Arc::new(Ty { nm: "gt_nodev" });
    let calls = Arc::new(AtomicU32::new(0));

    let mut fc1 = FsContext::for_mount(ty.clone(), 0);
    let a = get_tree_nodev(&mut fc1, filler("gt_nodev", calls.clone())).unwrap();
    let mut fc2 = FsContext::for_mount(ty, 0);
    let b = get_tree_nodev(&mut fc2, filler("gt_nodev", calls.clone())).unwrap();

    assert!(!Arc::ptr_eq(a.sb(), b.sb()), "nodev never shares — two distinct superblocks");
    assert_ne!(a.s_dev, b.s_dev, "each nodev mount gets its own anon dev");
    assert_eq!(calls.load(Ordering::SeqCst), 2, "fill_super ran for both");
}

#[test]
fn single_collapses_to_one_sb_and_fills_once() {
    let ty: Arc<dyn FileSystemType> = Arc::new(Ty { nm: "gt_single" });
    let calls = Arc::new(AtomicU32::new(0));

    let mut fc1 = FsContext::for_mount(ty.clone(), 0);
    let a = get_tree_single(&mut fc1, filler("gt_single", calls.clone())).unwrap();
    let mut fc2 = FsContext::for_mount(ty, 0);
    let b = get_tree_single(&mut fc2, filler("gt_single", calls.clone())).unwrap();

    assert!(Arc::ptr_eq(a.sb(), b.sb()), "single shares ONE sb across mounts of the fs_type");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "fill_super ran once (cache hit on 2nd)");
    assert!(a.s_active() >= 2, "shared reuse bumped s_active");
    assert!(vfs::superblock::fs_supers().iter().any(|sb| Arc::ptr_eq(sb, a.sb())),
        "the canonical superblock registry owns the shared instance");
}

#[test]
fn keyed_shares_within_a_key_and_separates_across_keys() {
    let ty: Arc<dyn FileSystemType> = Arc::new(Ty { nm: "gt_keyed" });
    let calls = Arc::new(AtomicU32::new(0));

    let mut fc1 = FsContext::for_mount(ty.clone(), 0);
    let k1a = get_tree_keyed(&mut fc1, "netns-7", filler("gt_keyed", calls.clone())).unwrap();
    let mut fc2 = FsContext::for_mount(ty.clone(), 0);
    let k1b = get_tree_keyed(&mut fc2, "netns-7", filler("gt_keyed", calls.clone())).unwrap();
    let mut fc3 = FsContext::for_mount(ty, 0);
    let k2 = get_tree_keyed(&mut fc3, "netns-9", filler("gt_keyed", calls.clone())).unwrap();

    assert!(Arc::ptr_eq(k1a.sb(), k1b.sb()), "same key shares the superblock");
    assert!(!Arc::ptr_eq(k1a.sb(), k2.sb()), "different key → distinct superblock");
    assert_eq!(calls.load(Ordering::SeqCst), 2, "fill ran once per distinct key");
}

#[test]
fn sb_flags_stamped_on_freshly_built_sb() {
    let ty: Arc<dyn FileSystemType> = Arc::new(Ty { nm: "gt_flags" });
    let calls = Arc::new(AtomicU32::new(0));

    let mut ro = FsContext::for_mount(ty.clone(), SB_RDONLY);
    let sb = get_tree_nodev(&mut ro, filler("gt_flags", calls.clone())).unwrap();
    assert!(sb.is_readonly(), "SB_RDONLY in fc->sb_flags stamped onto the sb");

    let mut rw = FsContext::for_mount(ty, 0);
    let sb2 = get_tree_nodev(&mut rw, filler("gt_flags", calls)).unwrap();
    assert!(!sb2.is_readonly(), "no SB_RDONLY → writable sb");
}

#[test]
fn keyed_failed_fill_retries_and_exclusive_probe_balances_active_uses() {
    let name = "failed-fill";
    let ty = Arc::new(Ty { nm: name });
    let mut first = FsContext::for_mount(ty.clone(), 0);
    let mut retry = FsContext::for_mount(ty, 0);
    let calls = Arc::new(AtomicU32::new(0));
    assert!(matches!(get_tree_keyed(&mut first, "same", |_| Err(VfsError::Eio)), Err(VfsError::Eio)));
    let result = get_tree_keyed(&mut retry, "same", filler(name, calls.clone())).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1, "failed fill did not publish a second owner");
    let observer = result.sb().clone();
    assert_eq!(observer.s_active(), 1);
    retry.set_create_exclusive(true);
    assert!(matches!(get_tree_keyed(&mut retry, "same", |_| unreachable!()), Err(VfsError::Ebusy)));
    assert_eq!(observer.s_active(), 1, "rejected exclusive probe took no active use");
    drop(result);
    assert_eq!(observer.s_active(), 0);
}
