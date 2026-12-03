//! `syncobj_file`: the anonymous file a syncobj handle exports as; importing
//! it in any DRM file yields a handle to the same object.

use alloc::sync::Arc;

use vfs::{default_inode_ops, mk_mode, File, FileOps, FileRef, FileType, InodeBuilder, OpenFlags};

use super::object::Syncobj;

struct SyncobjFile(Arc<Syncobj>);
struct SyncobjFileOps;
impl FileOps for SyncobjFileOps {}

/// Anonymous file holding a reference to `obj`. # C: O(1)
pub(crate) fn create(obj: Arc<Syncobj>) -> FileRef {
    let inode = InodeBuilder::new(vfs::get_next_ino() as u64, mk_mode(FileType::Regular, 0o600),
        default_inode_ops(), Arc::new(SyncobjFileOps))
        .private(Arc::new(SyncobjFile(obj)))
        .build();
    let dentry = vfs::dcache::d_alloc_pseudo("syncobj_file", inode.clone(), &vfs::dcache::ANON_INODE_OPS);
    File::new(inode, dentry, OpenFlags::O_RDWR)
}

/// The syncobj behind `file`, if it is a syncobj file. # C: O(1)
pub(crate) fn syncobj_of(file: &File) -> Option<Arc<Syncobj>> {
    file.inode().private::<SyncobjFile>().map(|s| Arc::clone(&s.0))
}
