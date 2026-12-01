//! dcache-D29: `d_obtain_alias` + `DCACHE_DISCONNECTED`.
//! A dentry referring to an inode WITHOUT a path/parent — reusing an existing
//! alias (mandatory for directories) or allocating a new anonymous dentry on
//! `s_anon`. Driven against a real ramfs SuperBlock so `i_sb()` resolves and
//! the `i_dentry` alias list works.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::sync::Barrier;

use vfs::dcache::d_obtain_alias;
use vfs::dentry::D_DISCONNECTED;
use vfs::inode::Inode;
use vfs::{InodeBuilder, InodeOps, default_file_ops, default_inode_ops, mk_mode};
use vfs::superblock::{FileSystemType, SbStatFs, SuperBlock, SuperOps};
use vfs::{Dentry, FileType, InodeRef, KResult, VfsError};

struct RamFsType;
impl FileSystemType for RamFsType {
    fn name(&self) -> &str { "ramfs" }
    fn mount(&self, _s: Option<&str>, _o: &str) -> KResult<Arc<SuperBlock>> { Ok(mount_ramfs(0x51)) }
}
struct RamFsOps;
impl SuperOps for RamFsOps {
    fn statfs(&self) -> KResult<SbStatFs> { Ok(SbStatFs { f_bsize: 4096, ..Default::default() }) }
}

/// Directory backend: child map lives in `i_private`; the namespace `lookup`
/// reads it off the concrete inode.
struct RamDirData { kids: Mutex<BTreeMap<String, InodeRef>> }
struct RamDirOps;
impl InodeOps for RamDirOps {
    fn lookup(&self, inode: &Inode, n: &str) -> KResult<vfs::InodeHold> {
        inode.private::<RamDirData>().unwrap().kids.lock().unwrap().get(n).map(vfs::InodeHold::acquire).ok_or(VfsError::Enoent)
    }
}

fn ramdir(sb: &Arc<SuperBlock>, ino: u64) -> InodeRef {
    InodeBuilder::new(ino, mk_mode(FileType::Directory, 0o755), Arc::new(RamDirOps), default_file_ops())
        .sb(Arc::downgrade(sb))
        .private(Arc::new(RamDirData { kids: Mutex::new(BTreeMap::new()) }))
        .build()
}
fn ramfile(sb: &Arc<SuperBlock>, ino: u64) -> InodeRef {
    InodeBuilder::new(ino, mk_mode(FileType::Regular, 0o644), default_inode_ops(), default_file_ops())
        .sb(Arc::downgrade(sb))
        .build()
}

fn mount_ramfs(s_dev: u64) -> Arc<SuperBlock> {
    let sb = SuperBlock::new(Arc::new(RamFsType), Arc::new(RamFsOps), 0x858458f6, s_dev, 4096, "ramfs".into(), Arc::new(()));
    vfs::d_make_root(vfs::InodeHold::adopt(ramdir(&sb, 2)), &sb);
    sb
}

// Fresh inode with NO alias → a new anonymous disconnected dentry, now on the
// inode's i_dentry alias list.
#[test]
fn obtain_alias_fresh_inode_is_disconnected_parentless() {
    let sb = mount_ramfs(1);
    let inode = sb.iget(11, || vfs::InodeHold::adopt(ramfile(&sb, 11)));
    assert_eq!(sb.i_aliases(11).len(), 0, "no alias before d_obtain_alias");

    let anon = d_obtain_alias(vfs::InodeHold::acquire(&inode));
    assert!(Arc::ptr_eq(&anon.inode().unwrap(), &inode), "anon dentry refers to the inode");
    assert!(anon.is_disconnected(), "D_DISCONNECTED set");
    assert_ne!(anon.flags() & D_DISCONNECTED, 0);
    assert!(anon.parent().is_none(), "anon dentry is parentless");
    assert!(!anon.is_root(), "anon dentry is NOT a superblock root");

    // Recorded on the inode's alias list via the shared i_add_alias path.
    let aliases = sb.i_aliases(11);
    assert_eq!(aliases.len(), 1, "anon dentry recorded as the inode's alias");
    assert!(Arc::ptr_eq(&aliases[0], &anon));
}

// Directory inode that ALREADY has an alias → REUSE that exact dentry
// (Arc::ptr_eq), never a second dir dentry.
#[test]
fn obtain_alias_reuses_existing_directory_alias() {
    let sb = mount_ramfs(2);
    let dino: InodeRef = ramdir(&sb, 30);
    // Give it an existing alias under a parent (the d_add path records it).
    let root = sb.s_root().unwrap();
    let existing = vfs::d_add(&root, "d", vfs::InodeHold::acquire(&dino));
    assert_eq!(sb.i_aliases(30).len(), 1);

    let got = d_obtain_alias(vfs::InodeHold::acquire(&dino));
    assert!(Arc::ptr_eq(&got, &existing), "directory: reuse the one existing alias");
    assert_eq!(sb.i_aliases(30).len(), 1, "no second dentry created for the dir");
}

// Reuse also holds when the existing alias is itself an anon dentry: a second
// d_obtain_alias returns the SAME anon dentry.
#[test]
fn obtain_alias_idempotent_on_anon() {
    let sb = mount_ramfs(3);
    let inode = sb.iget(40, || vfs::InodeHold::adopt(ramfile(&sb, 40)));
    let a1 = d_obtain_alias(vfs::InodeHold::acquire(&inode));
    let a2 = d_obtain_alias(vfs::InodeHold::acquire(&inode));
    assert!(Arc::ptr_eq(&a1, &a2), "second call reuses the anon alias");
    assert_eq!(sb.i_aliases(40).len(), 1, "still a single alias");
}

#[test]
fn concurrent_obtain_alias_publishes_one_winner() {
    const THREADS: usize = 32;
    let sb = mount_ramfs(4);
    let inode = sb.iget(41, || vfs::InodeHold::adopt(ramdir(&sb, 41)));
    let start = Arc::new(Barrier::new(THREADS + 1));
    let mut workers = Vec::new();
    for _ in 0..THREADS {
        let inode = inode.clone();
        let start = start.clone();
        workers.push(std::thread::spawn(move || {
            start.wait();
            d_obtain_alias(vfs::InodeHold::acquire(&inode))
        }));
    }
    start.wait();
    let aliases: Vec<_> = workers.into_iter().map(|worker| worker.join().unwrap()).collect();

    assert!(aliases.iter().all(|alias| Arc::ptr_eq(alias, &aliases[0])));
    let published = sb.i_aliases(41);
    assert_eq!(published.len(), 1);
    assert!(Arc::ptr_eq(&published[0], &aliases[0]));
}

// An sb-less inode still yields a valid anon dentry (alias just unrecorded).
#[test]
fn obtain_alias_sbless_inode_graceful() {
    let inode: InodeRef = InodeBuilder::new(99, mk_mode(FileType::Regular, 0o644), default_inode_ops(), default_file_ops()).build();
    let anon: Arc<Dentry> = d_obtain_alias(vfs::InodeHold::acquire(&inode));
    assert!(anon.is_disconnected());
    assert!(anon.parent().is_none());
    assert!(Arc::ptr_eq(&anon.inode().unwrap(), &inode));
}
