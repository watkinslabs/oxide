// `/proc/<pid>/mem`: the open description holds the target address space
// (structural `Arc`, never a user count) from an ATTACH-checked open; each
// read/write takes a user count for the transfer and moves bytes through
// the faulting remote accessor with the debugger (forced) right. Decisions
// live in `crate::pid_mem_rw`.

use alloc::boxed::Box;
use alloc::sync::Arc;

use vfs::{File, FileOps, FileType, InodeBuilder, InodeRef, KResult, SeekFrom, VfsError, default_inode_ops, mk_mode};
use vmm::AddressSpace;

use crate::pid_mem_rw::{mem_lseek, mem_open_verdict, mem_rw, MemOpenFacts};

struct MemData { tid: u32 }

struct MemFileOps;

/// Address space stored by `on_open_file`. # C: O(1)
fn open_mm(file: &File) -> KResult<&Arc<AddressSpace>> {
    let ptr = file.private_data() as *const Arc<AddressSpace>;
    if ptr.is_null() { return Err(VfsError::Einval); }
    // SAFETY: `on_open_file` installed this Box for this File; it is freed only by `on_release_file`, after the last I/O on the description.
    Ok(unsafe { &*ptr })
}

/// Run `f` holding one user count, as the transfer's `mmget_not_zero`/`mmput`.
/// A target without users moves nothing. # C: O(f)
fn with_users(mm: &Arc<AddressSpace>, f: impl FnOnce(bool) -> KResult<usize>) -> KResult<usize> {
    let live = mm.mmget_not_zero();
    let r = f(live);
    if live { AddressSpace::mmput(mm.clone()); }
    r
}

impl FileOps for MemFileOps {
    /// `mem_open`: `mm_access(task, PTRACE_MODE_ATTACH_FSCREDS)`. # C: O(1)
    fn on_open_file(&self, file: &File) -> KResult<()> {
        let d = file.inode().private::<MemData>().ok_or(VfsError::Einval)?;
        let task = sched::live::registry::lookup(d.tid);
        let mm = task.as_ref().and_then(|t| t.clone_mm());
        let (owns_mm, may_attach) = match (sched::live::current(), task.as_ref(), mm.as_ref()) {
            (Some(cur), Some(t), Some(m)) => {
                // SAFETY: mm slot single-mutator per `13§5`; this is the caller's own syscall path reading its own slot.
                let own = unsafe { cur.mm_ref() }.is_some_and(|c| Arc::ptr_eq(c, m));
                let attach = sched::ptrace_access::may_access_full(cur, t,
                    sched::ptrace_access::Mode::FsCreds, sched::ptrace_access::Access::Attach).is_ok();
                (own, attach)
            }
            (None, _, _) => (true, true),
            _ => (false, false),
        };
        mem_open_verdict(&MemOpenFacts { task_found: task.is_some(), has_mm: mm.is_some(), owns_mm, may_attach })?;
        let mm = mm.ok_or(VfsError::Esrch)?;
        file.set_private_data(Box::into_raw(Box::new(mm)) as u64);
        Ok(())
    }

    /// # C: O(len / page + faults)
    fn read_file(&self, file: &File, off: u64, buf: &mut [u8]) -> KResult<usize> {
        let mm = open_mm(file)?;
        let len = buf.len();
        with_users(mm, |live| mem_rw(live, off, len, |addr, at, n|
            pmm::user_as::access_remote_read(mm, addr, &mut buf[at..at + n], true)))
    }

    /// # C: O(len / page + faults)
    fn write_file(&self, file: &File, off: u64, buf: &[u8]) -> KResult<usize> {
        let mm = open_mm(file)?;
        with_users(mm, |live| mem_rw(live, off, buf.len(), |addr, at, n|
            pmm::user_as::access_remote_write(mm, addr, &buf[at..at + n], true)))
    }

    /// `mem_lseek`. # C: O(1)
    fn seek_file(&self, file: &File, whence: SeekFrom, off: i64) -> Option<KResult<u64>> {
        Some(mem_lseek(file.pos(), whence, off))
    }

    /// `mem_release`: drop the structural address-space reference. # C: O(1)
    fn on_release_file(&self, file: &File) {
        let ptr = file.private_data() as *mut Arc<AddressSpace>;
        if ptr.is_null() { return; }
        file.set_private_data(0);
        // SAFETY: pointer was installed by on_open_file for this File and is cleared before dropping.
        drop(unsafe { Box::from_raw(ptr) });
    }
}

/// `/proc/<pid>/mem` inode for `tid`. # C: O(1)
pub fn make_pid_mem(tid: u32) -> InodeRef {
    InodeBuilder::new(super::pid_ino(crate::ino::PID_INO_TAG_MEM, tid),
        mk_mode(FileType::Regular, crate::pid_file_policy::MODE_RWUSR),
        default_inode_ops(), Arc::new(MemFileOps))
        .private(Arc::new(MemData { tid }))
        .build()
}
