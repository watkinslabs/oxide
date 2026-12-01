//! The original fsopen/fspick file description owns its mount context.

use alloc::{boxed::Box, sync::Arc};
use core::{cell::UnsafeCell, sync::atomic::{AtomicPtr, Ordering}};
use crate::{Dentry, File, FileCred, FileOps, FileType, InodeBuilder, InodeHold, InodeRef,
    KResult, OpenFlags, VfsError, default_file_ops, default_inode_ops, mk_mode};
use crate::rwsem::VfsRwsem;
use super::FsContext;

struct ContextSlot {
    lock: VfsRwsem<sync::Inode>,
    context: UnsafeCell<FsContext>,
}

struct ContextOps;
static OPS: AtomicPtr<ContextOps> = AtomicPtr::new(core::ptr::null_mut());

fn file_ops() -> Arc<ContextOps> {
    let mut ptr = OPS.load(Ordering::Acquire);
    if ptr.is_null() {
        let new = Arc::into_raw(Arc::new(ContextOps)).cast_mut();
        ptr = match OPS.compare_exchange(ptr, new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => new,
            Err(winner) => {
                // SAFETY: this unpublished allocation still owns its original reference.
                drop(unsafe { Arc::from_raw(new) });
                winner
            }
        };
    }
    // SAFETY: OPS retains the initial reference for the lifetime of the kernel.
    unsafe { Arc::increment_strong_count(ptr); Arc::from_raw(ptr) }
}

/// Create the original read/write file. The dentry constructor transfers a
/// newly allocated pseudo dentry's birth reference. # C: O(1)
pub fn new_fs_context_file(fc: FsContext, cred: FileCred, make_dentry: impl FnOnce(InodeRef) -> Arc<Dentry>) -> crate::FileRef {
    let inode = InodeHold::adopt(InodeBuilder::new(crate::get_next_ino().into(),
        mk_mode(FileType::Regular, 0o600), default_inode_ops(), default_file_ops()).build());
    let dentry = make_dentry(inode.inode().clone());
    let path = crate::VfsPath::anonymous(dentry.clone(), inode.inode().clone());
    let file = File::new_path_fop(&path, OpenFlags::O_RDWR, cred, file_ops());
    crate::dcache::dput(dentry);
    let slot = Box::new(ContextSlot { lock: VfsRwsem::new(), context: UnsafeCell::new(fc) });
    file.set_private_data(Box::into_raw(slot) as u64);
    file
}

/// Validate the actual description before fetching user pointers. # C: O(1)
pub fn is_fs_context_file(file: &File) -> bool {
    Arc::as_ptr(file.f_op()).cast::<()>() == OPS.load(Ordering::Acquire).cast::<()>()
        && file.private_data() != 0
}

/// Serialize sleepable context operations under its description lock. # C: O(operation)
pub fn with_fs_context<T>(file: &File, op: impl FnOnce(&mut FsContext) -> T) -> KResult<T> {
    if !is_fs_context_file(file) { return Err(VfsError::Einval); }
    // SAFETY: ContextOps owns this private_data slot; the borrowed file pins it.
    let slot = unsafe { &*(file.private_data() as *const ContextSlot) };
    let _guard = slot.lock.write();
    // SAFETY: every use of this context acquires the same exclusive lock.
    Ok(op(unsafe { &mut *slot.context.get() }))
}

impl FileOps for ContextOps {
    fn read_file(&self, file: &File, _: u64, buf: &mut [u8]) -> KResult<usize> {
        with_fs_context(file, |fc| fc.read_message(buf))?
    }

    fn on_release_file(&self, file: &File) {
        let ptr = file.private_data() as *mut ContextSlot;
        if !ptr.is_null() {
            file.set_private_data(0);
            // SAFETY: only this file received the box; final fput excludes users.
            drop(unsafe { Box::from_raw(ptr) });
        }
    }
}
