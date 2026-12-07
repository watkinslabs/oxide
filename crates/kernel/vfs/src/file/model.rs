extern crate alloc;
use alloc::sync::Arc;

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use sync::Spinlock;

use crate::dentry::Dentry;
use crate::file_ops::FileOps;
use crate::inode::InodeRef;
use crate::namei::Cred;
use crate::types::{FileType, OpenFlags};
use crate::OperationRef;

use super::{FileHandle, FileRef, fire_open_hook, fasync_register, fasync_unregister, fmode_from_flags, File, FileCred, FileRaState, Fmode, DEFAULT_RA_PAGES, O_ASYNC, SETFL_MASK};

impl File {
    /// Stable address for open-description identity consumers. # C: O(1)
    pub fn identity(&self) -> usize { self as *const File as usize }

    /// Kernel-internal / early-boot constructor: no vfsmount (`mnt_id=0`)
    /// and initial-user-namespace root credentials. User-created anonymous
    /// files must use [`File::new_anonymous`] with an opener snapshot so later
    /// operations retain the credentials that created the description.
    /// # C: O(1)
    pub fn new(inode: InodeRef, dentry: Arc<Dentry>, flags: OpenFlags) -> FileRef {
        Self::new_anonymous(inode, dentry, flags, FileCred::root())
    }

    /// Construct an anonymous description with explicit opener credentials. # C: O(1)
    pub fn new_anonymous(inode: InodeRef, dentry: Arc<Dentry>, flags: OpenFlags, cred: FileCred) -> FileRef {
        let f_op = inode.i_fop_ref();
        Self::new_owned(inode, dentry, flags, None, cred, f_op, true, true)
    }

    /// Clone a second anonymous pseudo-file description from an existing one.
    /// Linux `alloc_file_clone()` reuses the first endpoint's resolved path,
    /// operations table, mapping, and credential identity rather than resolving
    /// those owners again. The returned description is distinct (its own flags,
    /// cursor, refcount, and release), exactly as the two ends of a pipe require.
    /// # C: O(1)
    pub fn clone_anonymous(base: &File, flags: OpenFlags) -> FileRef {
        Self::new_owned(base.inode.clone(), base.dentry.clone(), flags, None,
            base.f_cred.clone(), base.f_op.clone(), true, true)
    }

    /// Open through the already-owned path, including after namespace detach. # C: O(1)
    pub fn new_path(path: &crate::VfsPath, flags: OpenFlags, cred: FileCred) -> FileRef {
        Self::new_owned(path.inode().clone(), path.dentry().clone(), flags,
            path.mount_pin().cloned(), cred, path.inode().i_fop_ref(), true, false)
    }

    /// Bind an overriding operation table while retaining the original path. # C: O(1)
    pub fn new_path_fop(path: &crate::VfsPath, flags: OpenFlags, cred: FileCred, f_op: Arc<dyn FileOps>) -> FileRef {
        Self::new_owned(path.inode().clone(), path.dentry().clone(), flags, path.mount_pin().cloned(), cred,
            OperationRef::owned(f_op), true, false)
    }

    /// Allocate the pathname-open description before `f_op->open` has
    /// succeeded.  Only the canonical open path may construct this state.
    /// Linux's `alloc_empty_file` has the same boundary: `FMODE_OPENED` stays
    /// clear until `do_dentry_open` crosses the backend-open transition.
    pub(super) fn new_unopened_path_fop(path: &crate::VfsPath, flags: OpenFlags,
        cred: FileCred, f_op: OperationRef<dyn FileOps>) -> FileRef {
        Self::new_owned(path.inode().clone(), path.dentry().clone(), flags,
            path.mount_pin().cloned(), cred, f_op, false, false)
    }

    /// Full `f_path`-carrying constructor (Linux `struct file` with
    /// `f_path = {mnt, dentry}`): records the `mnt_id` the file was
    /// opened through plus the opener's credentials. The real-FS open
    /// paths (`openat`/`open`/`install_open_at`) call this with the
    /// resolved `VfsPath.mnt_id`.
    /// # C: O(1)
    pub fn new_at(
        inode: InodeRef,
        dentry: Arc<Dentry>,
        flags: OpenFlags,
        mnt_id: u64,
        cred: FileCred,
    ) -> crate::KResult<FileRef> {
        // D2: default binding snapshots `inode->i_fop` into `file->f_op`.
        let pin = if mnt_id == 0 { None } else {
            Some(crate::mount::MountPin::by_id(mnt_id).ok_or(crate::VfsError::Estale)?)
        };
        let f_op = inode.i_fop_ref();
        Ok(Self::new_owned(inode, dentry, flags, pin, cred, f_op, true, false))
    }

    /// Mark this fd as the sole holder of anonymous mount `mnt_id` (Linux
    /// `f_mode |= FMODE_NEED_UNMOUNT` on the `fsmount(2)` fd). # C: O(1)
    pub fn set_need_unmount(&self, mnt_id: u64) {
        self.need_unmount.store(mnt_id, Ordering::Release);
    }

    /// # C: O(1)
    pub fn need_unmount(&self) -> u64 { self.need_unmount.load(Ordering::Acquire) }

    /// `f_op`-OVERRIDE constructor — Linux `fifo_open` (and any `f_op->open`
    /// that swaps the vtable) sets `filp->f_op` to something OTHER than the
    /// inode's `i_fop` for the life of this open description. The FIFO open path
    /// resolves a named-pipe inode (whose on-disk `i_fop` is a metadata-only /
    /// EIO stub) and installs the pipe read/write/poll vtable ON THIS FILE ONLY
    /// via `pipefifo_fops`, so the returned fd's data path goes through the pipe
    /// ring while the inode's other opens/aliases are untouched. `f_op` is the
    /// already-resolved vtable to snapshot into `file->f_op` (Linux `f->f_op =
    /// fops`); everything else matches [`Self::new_at`]. # C: O(1)
    pub fn new_at_fop(
        inode: InodeRef,
        dentry: Arc<Dentry>,
        flags: OpenFlags,
        mnt_id: u64,
        cred: FileCred,
        f_op: Arc<dyn FileOps>,
    ) -> crate::KResult<FileRef> {
        let pin = if mnt_id == 0 { None } else {
            Some(crate::mount::MountPin::by_id(mnt_id).ok_or(crate::VfsError::Estale)?)
        };
        Ok(Self::new_owned(inode, dentry, flags, pin, cred, OperationRef::owned(f_op), true, false))
    }

    fn new_owned(inode: InodeRef, dentry: Arc<Dentry>, flags: OpenFlags,
        mnt: Option<crate::mount::MountPin>, cred: FileCred, f_op: OperationRef<dyn FileOps>,
        opened: bool, pseudo: bool) -> FileRef {
        let mut f_mode = fmode_from_flags(flags);
        if opened { f_mode |= Fmode::OPENED; }
        // Linux's O_PATH branch installs `empty_fops`: the description is
        // opened for fsnotify/close purposes, but no inode backend was opened
        // and therefore no inode backend release may run.
        let f_op = if f_mode.contains(Fmode::PATH) {
            crate::default_file_ops_ref()
        } else {
            f_op
        };
        // FMODE_LSEEK/PREAD/PWRITE (Linux `do_dentry_open`): a seekable backing
        // (anything but a streaming pipe/socket/fifo) carries a real cursor +
        // positional I/O → all three bits; an O_PATH (`empty_fops`) / streaming
        // file gets none. Computed once so `seek`/`pread`/`pwrite` read `f_mode`.
        if !f_mode.contains(Fmode::PATH)
            && !matches!(inode.file_type(), FileType::Fifo | FileType::Socket)
        {
            f_mode |= Fmode::LSEEK | Fmode::PREAD | Fmode::PWRITE;
        }
        // FMODE_NOWAIT (Linux `do_dentry_open`: set by filesystems whose
        // read/write paths honour `IOCB_NOWAIT`). Claimed only for a regular
        // file with a page-cache address space, because that is exactly the
        // case where `AddressSpaceOps::mincore_page` can answer "is this byte
        // available without I/O" — the question `RWF_NOWAIT` asks. Anything
        // else leaves the bit clear and gets `EOPNOTSUPP`, which is what Linux
        // does for a filesystem that has not opted in.
        if matches!(inode.file_type(), FileType::Regular) && inode.i_mapping().is_some() {
            f_mode |= Fmode::NOWAIT;
        }
        if f_op.can_atomic_write(&inode) { f_mode |= Fmode::CAN_ATOMIC_WRITE; }
        // D11 (`16§97` lockref): the open file description pins its dentry with a
        // `d_count` ref (Linux `struct file` holds a `dget`'d `f_path.dentry`);
        // the matching `dput` is in `File::drop`.
        let dentry = crate::dcache::dget(&dentry);
        // D3: the open file description takes an `i_count` reference on its inode
        // (Linux `struct file` pins the inode; iget/igrab supplies the ref). The
        // matching `iput`/dec is in `File::drop`.
        inode.igrab();
        // The reader reference this description holds for its whole life
        // (Linux `do_dentry_open` / `alloc_file` → `i_readcount_inc`),
        // released by `File::drop`. Taken here, in the ONE constructor every
        // open file description passes through, so an anonymous file balances
        // it exactly as a file on disk does.
        if super::open::read_ref_for(f_mode) { inode.i_readcount_inc(); }
        let inode_wb_err = inode.wb_err().sample();
        let sb_wb_err = inode.i_sb().map_or(0, |sb| sb.s_wb_err.sample());
        let file = FileHandle::new(Self {
            inode,
            f_op,
            dentry,
            mnt,
            f_mode,
            f_cred: cred,
            private_data: AtomicU64::new(0),
            f_revoke_gen: AtomicU64::new(0),
            opened_device: Spinlock::new(None),
            pos:   AtomicU64::new(0),
            f_pos_lock: super::pos_lock::FilePosLock::new(),
            f_ra: Spinlock::new(FileRaState { ra_pages: DEFAULT_RA_PAGES, ..FileRaState::default() }),
            flags: AtomicU32::new(flags.bits()),
            // `filemap_sample_wb_err` / `file_sample_sb_err` at open
            // An error nobody has collected yet is
            // still owed to this brand-new description, which is why
            // `Errseq::sample` returns the epoch while the value is UNSEEN.
            f_wb_err: AtomicU32::new(inode_wb_err),
            f_sb_err: AtomicU32::new(sb_wb_err),
            flock_op: AtomicU32::new(0),
            owner: ::core::sync::atomic::AtomicI32::new(0),
            owner_creds: AtomicU64::new(0),
            f_sig: ::core::sync::atomic::AtomicI32::new(0),
            f_created: ::core::sync::atomic::AtomicBool::new(false),
            f_random: ::core::sync::atomic::AtomicBool::new(false),
            f_noreuse: ::core::sync::atomic::AtomicBool::new(false),
            owner_type: ::core::sync::atomic::AtomicI32::new(super::async_notify::owner_type::F_OWNER_PID),
            fa_fd: ::core::sync::atomic::AtomicI32::new(-1),
            // F_UNLCK (2) = no lease held (Linux `F_GETLEASE` default).
            lease: core::sync::atomic::AtomicI32::new(2),
            dnotify_mask: AtomicU32::new(0),
            need_unmount: AtomicU64::new(0),
            f_version: AtomicU64::new(0),
            // RWH_WRITE_LIFE_NOT_SET (Linux `F_GET_RW_HINT` default).
            rw_hint: AtomicU64::new(0),
            epoll_links: Spinlock::new(alloc::vec::Vec::new()),
            landlock_access: AtomicU64::new(u64::MAX),
        });
        if opened && !pseudo { fire_open_hook(file.inode(), file.dentry()); }
        file
    }

    /// `f_inode` cache (Linux `file->f_inode`). # C: O(1)
    pub fn inode(&self) -> &InodeRef { &self.inode }

    /// Alias for `inode()` matching Linux `file_inode()` naming. # C: O(1)
    pub fn f_inode(&self) -> &InodeRef { &self.inode }

    /// # C: O(1)
    pub fn dentry(&self) -> &Arc<Dentry> { &self.dentry }

    /// `f_path` = (vfsmount id, dentry) per Linux `struct path`. # C: O(1)
    pub fn f_path(&self) -> (u64, &Arc<Dentry>) { (self.mnt_id(), &self.dentry) }

    /// The id of the vfsmount this file was opened through; 0 = anon. # C: O(1)
    pub fn mnt_id(&self) -> u64 { self.mnt.as_ref().map_or(0, |pin| pin.mount().mnt_id) }

    /// Sandbox rights recorded at open. # C: O(1)
    pub fn landlock_access(&self) -> u64 { self.landlock_access.load(Ordering::Acquire) }

    /// Record the sandbox rights this description was opened with. Called once,
    /// on the open path, before the fd is installed. # C: O(1)
    pub fn set_landlock_access(&self, a: u64) { self.landlock_access.store(a, Ordering::Release); }

    /// Original mount, retained across namespace detachment. # C: O(1)
    pub fn vfsmount(&self) -> Option<Arc<crate::mount::Mount>> {
        self.mnt.as_ref().map(|pin| pin.mount().clone())
    }

    /// Borrow the original mount reference for an owning path snapshot. # C: O(1)
    pub fn mount_pin(&self) -> Option<&crate::mount::MountPin> { self.mnt.as_ref() }

    /// Admit mutation through the original mount, including after detach. # C: O(1) or sleeps
    pub fn mount_write_guard(&self) -> crate::KResult<crate::mount::MountWriteGuard> {
        crate::mount::mount_write_guard_pin(self.mnt.clone())
    }

    /// Refuse writes when the retained mount or its superblock is read-only.
    /// The original attachment remains authoritative after namespace detach.
    /// Anonymous and special files leave admission to their backend. # C: O(1)
    pub(super) fn mnt_readonly(&self) -> bool {
        // Linux `mnt_want_write` protects filesystem data. Character and block
        // device writes are driver operations and remain valid on a read-only
        // filesystem mount; their f_op owns device-specific admission.
        if !matches!(self.inode.file_type(), crate::FileType::Regular) { return false; }
        match self.mnt.as_ref().map(crate::mount::MountPin::mount) {
            Some(m) => (m.flags() & crate::mount::MNT_RDONLY) != 0 || m.sb().is_readonly(),
            None    => false,
        }
    }

    /// `f_mode` (FMODE_* capability bits), including `FMODE_CREATED` /
    /// `FMODE_RANDOM` / `FMODE_NOREUSE` when set. # C: O(1)
    pub fn f_mode(&self) -> Fmode {
        let mut m = self.f_mode;
        if self.f_created.load(Ordering::Acquire) { m |= Fmode::CREATED; }
        if self.f_random.load(Ordering::Acquire)  { m |= Fmode::RANDOM; }
        if self.f_noreuse.load(Ordering::Acquire) { m |= Fmode::NOREUSE; }
        m
    }

    /// Publish `FMODE_CREATED` (Linux `do_dentry_open`'s `FMODE_CREATED` for an
    /// `O_CREAT` that hit the negative-dentry path). Called by the open syscall
    /// once the description exists; `fcntl(F_CREATED_QUERY)` reads it back.
    /// # C: O(1)
    pub fn set_created(&self) { self.f_created.store(true, Ordering::Release); }

    /// `POSIX_FADV_RANDOM`'s `f_mode` half (`generic_fadvise`:
    /// `spin_lock(&f_lock); file->f_mode |= FMODE_RANDOM;`). The readahead
    /// ceiling itself is set separately by [`File::ra_set_random`]. # C: O(1)
    pub fn set_random(&self) { self.f_random.store(true, Ordering::Release); }

    /// `POSIX_FADV_NOREUSE`'s `f_mode` half (`generic_fadvise`:
    /// `spin_lock(&f_lock); file->f_mode |= FMODE_NOREUSE;`). Read back by the
    /// `vma_has_recency`-equivalent predicate. # C: O(1)
    pub fn set_noreuse(&self) { self.f_noreuse.store(true, Ordering::Release); }

    /// `POSIX_FADV_NORMAL`'s `f_mode` half (`generic_fadvise`:
    /// `file->f_mode &= ~(FMODE_RANDOM | FMODE_NOREUSE);`), under the same
    /// lock as the two setters above. The reference clears both bits in one
    /// store; this clears both fold-back cells so `f_mode()` cannot observe
    /// one cleared and the other still set. # C: O(1)
    pub fn clear_random_and_noreuse(&self) {
        self.f_random.store(false, Ordering::Release);
        self.f_noreuse.store(false, Ordering::Release);
    }

    /// `f_op` — the vtable this open file description was bound to at open
    /// (Linux `file->f_op`, which a `f_op->open` may have swapped away from
    /// `inode->i_fop`). # C: O(1)
    pub fn f_op(&self) -> &dyn FileOps { &*self.f_op }

    /// Stable operation-table data pointer for identity checks. # C: O(1)
    pub fn f_op_ptr(&self) -> *const dyn FileOps { self.f_op.as_ptr() }

    /// `f_cred` — opener's credential snapshot. # C: O(1)
    pub fn f_cred(&self) -> &crate::namei::Cred { self.f_cred.dac() }

    /// Full retained opener credential snapshot. # C: O(1)
    pub fn file_cred(&self) -> &FileCred { &self.f_cred }

    /// `file->private_data` slot read. # C: O(1)
    pub fn private_data(&self) -> u64 { self.private_data.load(Ordering::Acquire) }

    /// `file->private_data` slot write. # C: O(1)
    pub fn set_private_data(&self, v: u64) { self.private_data.store(v, Ordering::Release); }

    /// Install a lazily allocated private owner exactly once. The returned
    /// value is the observed slot on failure. # C: O(1)
    pub fn compare_exchange_private_data(&self, current: u64, new: u64) -> Result<u64, u64> {
        self.private_data.compare_exchange(current, new, Ordering::AcqRel, Ordering::Acquire)
    }

    /// Revocation epoch this description was opened at (`0` = not bound to a
    /// revocable device). The device compares its current epoch against this
    /// to decide whether the description is dead. # C: O(1)
    pub fn revoke_gen(&self) -> u64 { self.f_revoke_gen.load(Ordering::Acquire) }

    /// Record the device's revocation epoch on this description. Called once,
    /// from the device's open hook, with the epoch that open observed.
    /// # C: O(1)
    pub fn set_revoke_gen(&self, v: u64) { self.f_revoke_gen.store(v, Ordering::Release); }

    /// `f_op->poll` for this open file description. This is the Linux
    /// `struct file *` poll shape; inode-only polling remains the default for
    /// backends that do not need per-open state.
    /// # C: O(1)
    pub fn poll(&self) -> u32 {
        self.f_op.poll_open_file(self)
    }

    /// Wait source selected by `f_op->poll` registration for this caller.
    /// # C: O(1)
    pub fn poll_subscribers(&self) -> Option<Arc<crate::PollSubscribers>> {
        self.f_op.poll_subscribers(self)
    }

    /// Earliest monotonic deadline for an unnotified readiness transition.
    /// # C: O(1)
    pub fn poll_deadline_ns(&self) -> Option<u64> {
        self.f_op.poll_deadline_ns(self)
    }

    /// `file_can_poll(file)` — does this description have a readiness
    /// operation at all? `epoll_ctl(2)` rejects a target without one.
    /// # C: O(1)
    pub fn can_poll(&self) -> bool {
        self.f_op.can_poll(self)
    }

    /// Int-valued `file_operations->unlocked_ioctl` dispatch for queue queries.
    /// # C: backend-dependent
    pub fn ioctl_int(&self, cmd: crate::IoctlIntCmd) -> crate::KResult<u32> {
        self.f_op.ioctl_int(self, cmd)
    }

    /// `file_operations->unlocked_ioctl` dispatch for file-specific ioctls.
    /// # C: backend-dependent
    pub fn unlocked_ioctl(
        &self,
        idmap: &crate::idmap::Idmap,
        cred: &Cred,
        cmd: crate::FileIoctlCmd,
    ) -> crate::KResult<crate::FileIoctlReply> {
        self.f_op.unlocked_ioctl(self, idmap, cred, cmd)
    }

    /// Run `file_operations->open` after this open file description exists.
    /// # C: backend-dependent
    pub fn open_hook(&self) -> crate::KResult<()> { self.f_op.on_open_file(self) }

    /// Run `file_operations->iopoll` on this description: reap what its backend
    /// has already finished, without waiting. `None` = no poll operation here
    /// (Linux `f_op->iopoll == NULL`); `Some(n)` = polled, `n` reaped, and
    /// `Some(0)` is "none ready", not "cannot". # C: backend-dependent
    pub fn iopoll(&self) -> Option<usize> { self.f_op.iopoll(self) }

    /// Whether that poll operation exists, asked without reaping — the
    /// admission question, kept apart from the count for the reason spelled out
    /// on [`crate::file_ops::FileOps::can_iopoll`]. # C: O(1)
    pub fn can_iopoll(&self) -> bool { self.f_op.can_iopoll(self) }

    /// Queue one direct transfer at this description's backend and return
    /// without completing it — Linux's `-EIOCBQUEUED` arm of
    /// `f_op->read_iter`/`write_iter` under `IOCB_DIRECT`. The completion is
    /// found later through [`Self::iopoll`]. # C: backend-dependent
    pub fn submit_direct(&self, io: crate::file_ops::DirectIo) -> crate::file_ops::DirectSubmit {
        self.f_op.submit_direct(self, io)
    }

    /// Retain the exact driver whose open callback succeeded. # C: O(1)
    pub(crate) fn retain_opened_device(&self, opened: crate::devnode::OpenedDevice) {
        *self.opened_device.lock() = Some(opened);
    }

    /// Clone the retained open-device identity for one operation. # C: O(1)
    pub(crate) fn opened_device(&self) -> Option<crate::devnode::OpenedDevice> {
        self.opened_device.lock().clone()
    }

    /// Consume the retained driver at final file release. # C: O(1)
    pub(crate) fn take_opened_device(&self) -> Option<crate::devnode::OpenedDevice> {
        self.opened_device.lock().take()
    }

    /// `F_SET_RW_HINT` (Linux `fcntl_rw_hint`): store the `RWH_WRITE_LIFE_*`
    /// write-life hint. Advisory; forwarded to a hinting block backend. # C: O(1)
    pub fn set_rw_hint(&self, hint: u64) { self.rw_hint.store(hint, Ordering::Release); }

    /// `F_GET_RW_HINT`: the stored write-life hint (`0` = `NOT_SET`). # C: O(1)
    pub fn rw_hint(&self) -> u64 { self.rw_hint.load(Ordering::Acquire) }

    /// `file->f_version` read — the change-version a `readdir` cursor was built against. # C: O(1)
    pub fn f_version(&self) -> u64 { self.f_version.load(Ordering::Acquire) }
    /// `file->f_version` stamp (Linux: from `inode_query_iversion` at cursor setup). # C: O(1)
    pub fn set_f_version(&self, v: u64) { self.f_version.store(v, Ordering::Release); }
    /// True when the inode's change-version advanced past the last `f_version`
    /// stamp — the cached `readdir` position is stale (Linux `file->f_version !=
    /// inode->i_version`). # C: O(1)
    pub fn dir_version_changed(&self) -> bool {
        crate::inode::inode_query_iversion(&*self.inode) != self.f_version.load(Ordering::Acquire)
    }

    /// Per-close flush (Linux `file_operations->flush`, fired by
    /// `filp_close` on every `close(2)`/`dup2`-replace/cloexec drop —
    /// NOT only the last). Dispatches through this open file description's
    /// snapshotted `f_op`, not the inode's current `i_fop`. # C: depends on f_op
    pub fn flush(&self, owner: crate::inode::RecordOwner) -> crate::KResult<()> { self.f_op.on_flush_file(self, owner) }

    /// FMODE_ATOMIC_POS predicate (Linux `do_dentry_open`: set only for
    /// `S_ISREG`/`S_ISDIR`). Seekable files carry a real cursor whose
    /// pos-read -> I/O -> pos-update must be serialized against a shared
    /// fd; non-seekable files (pipe/socket/fifo) ignore `pos` and their
    /// I/O may park, so they skip the (non-sleeping) pos lock entirely.
    /// # C: O(1)
    pub(super) fn atomic_pos(&self) -> bool {
        matches!(self.inode.file_type(), FileType::Regular | FileType::Directory)
    }

    /// Snapshot of the file position.
    /// # C: O(1)
    pub fn pos(&self) -> u64 { self.pos.load(Ordering::Acquire) }

    /// # C: O(1)
    pub fn set_pos(&self, p: u64) { self.pos.store(p, Ordering::Release); }

    /// Snapshot of open flags.
    /// # C: O(1)
    pub fn flags(&self) -> OpenFlags {
        OpenFlags::from_bits_retain(self.flags.load(Ordering::Acquire))
    }

    /// # C: O(1)
    pub fn set_flags(&self, f: OpenFlags) {
        self.flags.store(f.bits(), Ordering::Release);
    }

    /// `fcntl(F_SETFL, arg)` (Linux `setfl`): update ONLY the `SETFL_MASK`
    /// bits (`O_APPEND`/`O_NONBLOCK`/`O_DIRECT`/`O_NOATIME`) of `f_flags`
    /// from `arg`, preserving the access mode and the creation-time flags
    /// which are fixed for the life of the open file description. The caller
    /// passes the full requested flag word (as glibc/musl forward the user's
    /// `arg` verbatim); the masking is done here so the syscall shim carries
    /// no flag logic (`53§3`). Returns the resulting `f_flags`. Concurrent
    /// `F_SETFL` on a shared description is last-writer-wins on the atomic,
    /// matching Linux's `f_lock`-guarded single store.
    /// # C: O(1)
    pub fn set_fl(&self, arg: OpenFlags) -> crate::types::KResult<OpenFlags> {
        // `if (!S_ISFIFO(inode->i_mode) && (arg & O_DIRECT) &&
        //     !(filp->f_mode & FMODE_CAN_ODIRECT)) return -EINVAL;`
        // The FIFO exemption follows the packet-mode contract:
        // "Pipe packetized mode is controlled by O_DIRECT flag" — on a pipe the
        // bit means something else entirely and must keep working. Same reason
        // the open-time gate exists: turning on O_DIRECT for a backend with no
        // direct-I/O path would leave the caller buffered and unaware.
        if arg.contains(OpenFlags::O_DIRECT)
            && matches!(self.inode.file_type(), crate::types::FileType::Regular)
            && !self.f_op.can_odirect(&self.inode)
        {
            return Err(crate::types::VfsError::Einval);
        }
        let old = self.flags.load(Ordering::Acquire);
        let new = (arg.bits() & SETFL_MASK) | (old & !SETFL_MASK);
        self.flags.store(new, Ordering::Release);
        Ok(OpenFlags::from_bits_retain(new))
    }
}
mod readahead_methods;

impl FileRef {
    /// `f_count` snapshot (Linux `atomic_long_read(&file->f_count)`): the
    /// number of open-file-description references currently alive — fd-table
    /// slots, dups, and in-flight `get_file` takers all count. The reference
    /// count IS the logical `FileRef` strong count; the LAST one to drop
    /// (its `fput`) runs the backend release hook chain exactly once. `1`
    /// means this is the sole owner. Advisory under concurrent get_file/fput.
    /// # C: O(1)
    pub fn f_count(&self) -> usize { Self::strong_count(self) }

    /// `file_operations->fasync` dispatch for this open file description.
    /// Backends that support async notification adjust `FASYNC` themselves,
    /// matching Linux's `f_op->fasync` ownership of the flag transition.
    /// # C: backend-dependent
    pub fn fasync(&self, fd: i32, on: bool) -> crate::KResult<()> {
        self.f_op.fasync_file(fd, self, on)
    }

    /// Generic `fasync_helper` state transition for async-capable backends.
    /// Unsupported files never reach this; their `f_op->fasync` default returns
    /// `ENOTTY`, so no registry entry is published by accident. # C: O(1)
    pub fn set_fasync_state(&self, fd: i32, on: bool) {
        let mut fl = self.flags();
        let async_flag = OpenFlags::from_bits_retain(O_ASYNC);
        if on {
            // `fasync_insert_entry` records the descriptor BEFORE the list link,
            // so the first readiness signal already reports the right `si_fd`.
            self.set_fasync_fd(fd);
            fl |= async_flag;
            self.set_flags(fl);
            fasync_register(self);
        } else {
            fl &= !async_flag;
            self.set_flags(fl);
            fasync_unregister(self);
        }
    }
}
