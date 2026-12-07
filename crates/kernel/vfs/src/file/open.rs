extern crate alloc;
use alloc::sync::Arc;

use crate::inode::InodeRef;
use crate::types::{OpenFlags, VfsError};

use super::{File, FileCred};

/// Create a `File` from an inode + resolved dentry, install into the supplied
/// `FdTable`. Per `docs/53§3` work fn. Handles the common
/// post-lookup sequence: O_DIRECTORY check, O_TRUNC, Dentry wrap,
/// File construction, fd allocation.
///
/// `fop_override` installs a per-open `f_op` OTHER than the inode's `i_fop`
/// (Linux `f_op->open` swapping the vtable) — the named-FIFO path passes the
/// `pipefifo_fops` returned by `fifo_open`; `None` snapshots `inode->i_fop`.
/// # C: O(1) + fd_table alloc
pub fn install_open_at(
    fdt: &crate::fdtable::FdTable,
    inode: InodeRef,
    dentry: alloc::sync::Arc<crate::dentry::Dentry>,
    flags: OpenFlags,
    mnt_id: u64,
    cred: FileCred,
    limit: usize,
    fop_override: Option<alloc::sync::Arc<dyn crate::file_ops::FileOps>>,
) -> Result<i32, VfsError> {
    let path = crate::VfsPath::new(mnt_id, dentry, inode, None)?;
    install_open_path(fdt, &path, flags, cred, limit, fop_override, |_| {})
}

/// Install an opened description using its retained path. `configure` runs on
/// the private description before fd publication. # C: O(fd allocation + backend open)
pub fn install_open_path<F>(fdt: &crate::FdTable, path: &crate::VfsPath, flags: OpenFlags,
    cred: FileCred, limit: usize, fop_override: Option<Arc<dyn crate::FileOps>>,
    configure: F) -> crate::KResult<i32>
where F: FnOnce(&File) {
    let fd = fdt.get_unused_fd_flags(flags, limit).map_err(|_| VfsError::Emfile)?;
    let result = (|| {
        let file = open_file_path(path, flags, cred, fop_override)?;
        configure(&file);
        fdt.fd_install(fd, file);
        Ok(fd)
    })();
    if result.is_err() { fdt.put_unused_fd(fd); }
    result
}

/// Everything an open does to reach a live `struct file`, with no descriptor
/// involved: the `O_DIRECTORY` check, the read-only-mount gate, the `f_op`
/// binding, `f_op->open`, the `O_DIRECT` capability gate and `O_TRUNC`.
///
/// Split out so an in-kernel open ([`crate::file::kernel_open_at_root`]) and a
/// descriptor-installing open run the SAME sequence — an internal opener that
/// skipped any of it would hold a file the syscall path would have refused.
/// # C: O(1)
pub fn open_file_at(
    inode: InodeRef,
    dentry: alloc::sync::Arc<crate::dentry::Dentry>,
    flags: OpenFlags,
    mnt_id: u64,
    cred: FileCred,
    fop_override: Option<alloc::sync::Arc<dyn crate::file_ops::FileOps>>,
) -> Result<super::FileRef, VfsError> {
    let path = crate::VfsPath::new(mnt_id, dentry, inode, None)?;
    open_file_path(&path, flags, cred, fop_override)
}

/// Apply canonical open policy to an already-owned path, including detached mounts. # C: O(backend open)
pub fn open_file_path(path: &crate::VfsPath, flags: OpenFlags, cred: FileCred,
    fop_override: Option<Arc<dyn crate::FileOps>>) -> crate::KResult<super::FileRef> {
    let inode = path.inode();
    let mnt_id = path.mnt_id();
    {
        if flags.contains(OpenFlags::O_DIRECTORY)
            && !flags.contains(OpenFlags::O_TMPFILE)
            && !matches!(inode.file_type(), crate::types::FileType::Directory)
        {
            return Err(VfsError::Enotdir);
        }
        // Linux ignores O_TRUNC for special files: device/FIFO/socket open is
        // an operation on the driver, not filesystem data. In particular,
        // shell redirection opens `/dev/null` with O_TRUNC even when /dev is
        // mounted read-only.
        let needs_trunc = flags.contains(OpenFlags::O_TRUNC);
        let truncate = needs_trunc && matches!(inode.file_type(), crate::types::FileType::Regular);
        if truncate && path.readonly() { return Err(VfsError::Erofs); }
        let _write = if truncate { Some(path.write_guard()?) } else { None };
        let file_flags = flags - OpenFlags::O_CLOEXEC;
        // Write admission for the DESCRIPTION, in the fixed order: the inode
        // writer counter first (`ETXTBSY` against a running executable), then
        // the mount/superblock read-only test (`EROFS`). Both stand AFTER the
        // permission ladder the caller already ran, which is why a caller who
        // lacks permission on a file that also sits on a read-only mount is
        // told `EACCES` and not `EROFS`.
        //
        // The write reference is held for the LIFE of the description and
        // released by `File::drop`, not by this call frame: it is what makes a
        // write-open of a running binary fail, and a running binary is one that
        // some OTHER description still holds. Acquired BEFORE the description
        // exists so that every failure below simply drops the `File` and lets
        // `Drop` do the single matching release.
        let write_ref = wants_write_ref(file_flags, mnt_id, inode.file_type());
        if write_ref {
            inode.get_write_access()?;
            if path.readonly() {
                inode.put_write_access();
                return Err(VfsError::Erofs);
            }
        }
        let f_op = fop_override
            .map(crate::OperationRef::owned)
            .unwrap_or_else(|| path.inode().i_fop_ref());
        let mut file = File::new_unopened_path_fop(path, file_flags, cred, f_op);
        if write_ref {
            // The description has not been published or passed to its open hook.
            let desc = Arc::get_mut(&mut file).and_then(super::FileHandle::unpublished_mut).ok_or(VfsError::Ebusy)?;
            if let Some(m) = desc.vfsmount() {
                crate::mount::mnt_get_write_access(&m)?;
                desc.f_mode |= super::Fmode::WRITER;
            }
        }
        if !file_flags.contains(OpenFlags::O_PATH) { file.open_hook()?; }
        // This is the one `do_dentry_open` transition.  A failed backend open
        // leaves the bit clear, so final put balances structural references
        // but skips close/release.  O_PATH crosses the transition without a
        // backend callback and carries empty fops, exactly as Linux does.
        {
            let desc = Arc::get_mut(&mut file)
                .and_then(super::FileHandle::unpublished_mut)
                .ok_or(VfsError::Ebusy)?;
            desc.f_mode |= super::Fmode::OPENED;
        }
        // Direct opens require the backend's real cache-bypass capability.
        // Pipe packet mode and non-regular device I/O keep their own policy.
        if file_flags.contains(OpenFlags::O_DIRECT)
            && matches!(file.inode().file_type(), crate::types::FileType::Regular)
            && !file.f_op().can_odirect(file.inode())
        {
            return Err(VfsError::Einval);
        }
        super::fire_open_hook(file.inode(), file.dentry());
        if truncate { file.inode().truncate(0)?; }
        Ok(file)
    }
}

/// A device / FIFO / socket open addresses a driver, not filesystem data.
/// Write admission for those file types is the driver's business, so they are
/// exempt from the mount write admission and from the inode writer counter.
/// # C: O(1)
fn special_file(ftype: crate::types::FileType) -> bool {
    use crate::types::FileType;
    matches!(ftype, FileType::CharDev | FileType::BlockDev | FileType::Fifo | FileType::Socket)
}

/// The single rule deciding whether an open file description carries an inode
/// write reference: a write-capable access mode, on a real mount, on a
/// non-special file type. Both the acquire (open) and the release (final
/// close) read THIS function, so they cannot drift apart.
///
/// The mount test is what separates a real open from an anonymous/pseudo file
/// (pipe, socket, memfd, eventfd, …). Those are constructed directly rather
/// than through this path, take no write reference, and must not release one at
/// close — doing so would drive the counter negative and make an unrelated file
/// look like a running executable. `O_PATH` is excluded for free: it yields an
/// `f_mode` with neither read nor write. # C: O(1)
fn write_ref_for(f_mode: super::Fmode, mnt_id: u64, ftype: crate::types::FileType) -> bool {
    mnt_id != 0 && f_mode.contains(super::Fmode::WRITE) && !special_file(ftype)
}

/// [`write_ref_for`] evaluated from the flags an open is about to use, before
/// the description exists — the acquire side of the pair. # C: O(1)
fn wants_write_ref(flags: OpenFlags, mnt_id: u64, ftype: crate::types::FileType) -> bool {
    write_ref_for(super::fmode_from_flags(flags), mnt_id, ftype)
}

/// The single rule deciding whether an open file description counts as a
/// READER of its inode: read access without write access. A read-write open is
/// a writer and is counted by `i_writecount` instead, so no description is ever
/// counted twice; an `O_PATH` fd has neither bit and is neither.
///
/// Unlike the write reference this asks nothing about the mount or the file
/// type: the reader count exists to answer "does anyone else have this open",
/// which is as true of a pipe read end or an anonymous inode as of a file on
/// disk. Every description takes it at construction, so acquire and release
/// balance for anonymous files too. # C: O(1)
pub fn read_ref_for(f_mode: super::Fmode) -> bool {
    f_mode.contains(super::Fmode::READ) && !f_mode.contains(super::Fmode::WRITE)
}

impl File {
    /// True iff THIS open file description holds one reference on its inode's
    /// reader count — the state that makes an exclusive lease `EAGAIN` while
    /// somebody ELSE still has the file open for reading.
    ///
    /// Recomputed rather than stored, for the reason [`Self::holds_write_ref`]
    /// gives: the `f_mode` access bits are fixed at open and `F_SETFL` cannot
    /// change them, so the acquire site and the release site read one function
    /// and cannot drift apart. # C: O(1)
    pub fn holds_read_ref(&self) -> bool { read_ref_for(self.f_mode()) }

    /// True iff THIS open file description holds one write reference on its
    /// inode's writer/exec counter for its whole lifetime — the state that makes
    /// a write-open of a running executable `ETXTBSY`, and an execute of a
    /// currently write-open file `ETXTBSY` in the other direction.
    ///
    /// Recomputed rather than stored: every input is immutable for the life of
    /// the description (the `f_mode` access bits are fixed at open and `F_SETFL`
    /// cannot change them, the mount identity is captured at open, an inode
    /// never changes file type), so the acquire site and the release site cannot
    /// disagree and no extra field is needed to keep them in step. # C: O(1)
    pub fn holds_write_ref(&self) -> bool {
        write_ref_for(self.f_mode(), self.mnt_id(), self.inode().file_type())
    }
}

/// Build the opened leaf from an already-resolved parent dentry. This is the
/// non-string entry used by `openat` create paths whose authority is a
/// `VfsPath`, not a rendered pathname. # C: O(1)
pub fn open_dentry_at(parent: &alloc::sync::Arc<crate::dentry::Dentry>, name: &str, inode: &InodeRef) -> alloc::sync::Arc<crate::dentry::Dentry> {
    publish_open_dentry(parent, name, crate::InodeHold::acquire(inode))
}

pub(crate) fn publish_open_dentry(parent: &Arc<crate::Dentry>, name: &str, inode: crate::InodeHold) -> Arc<crate::Dentry> {
    match crate::dcache::d_lookup(parent, name) {
        Some(d) if d.is_negative() => crate::dcache::d_splice_alias(inode, &d),
        Some(d) => d,
        None => crate::dcache::d_add(parent, name, inode),
    }
}
