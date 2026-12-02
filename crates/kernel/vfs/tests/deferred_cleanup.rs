//! Explicit VFS quiescence uses the production deferred owners to a fixed point.

use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicUsize, Ordering};

use vfs::{Dentry, File, FileOps, FileRef, FileType, InodeBuilder, OpenFlags,
          default_inode_ops, mk_mode};

struct CountRelease { releases: AtomicUsize }

impl FileOps for CountRelease {
    fn on_release_file(&self, _file: &File) { self.releases.fetch_add(1, Ordering::AcqRel); }
}

struct CascadeRelease {
    nested: Mutex<Option<FileRef>>,
    releases: AtomicUsize,
}

impl FileOps for CascadeRelease {
    fn on_release_file(&self, _file: &File) {
        self.releases.fetch_add(1, Ordering::AcqRel);
        drop(self.nested.lock().unwrap().take());
    }
}

fn file(ino: u64, ops: Arc<dyn FileOps>) -> FileRef {
    let inode = InodeBuilder::new(ino, mk_mode(FileType::Regular, 0o644), default_inode_ops(), ops).build();
    File::new(inode.clone(), Dentry::new(None, "f".into(), inode), OpenFlags::O_RDONLY)
}

#[test]
fn cleanup_reaches_work_enqueued_by_a_final_release_callback() {
    let nested_ops = Arc::new(CountRelease { releases: AtomicUsize::new(0) });
    let nested = file(2, nested_ops.clone());
    let first_ops = Arc::new(CascadeRelease {
        nested: Mutex::new(Some(nested)),
        releases: AtomicUsize::new(0),
    });
    let first = file(1, first_ops.clone());

    drop(first);
    assert_eq!(first_ops.releases.load(Ordering::Acquire), 0);
    assert_eq!(nested_ops.releases.load(Ordering::Acquire), 0);

    vfs::cleanup::drain_delayed_cleanup();
    assert_eq!(first_ops.releases.load(Ordering::Acquire), 1);
    assert_eq!(nested_ops.releases.load(Ordering::Acquire), 1,
        "the quiescence boundary drains callbacks queued by the first batch");
}
