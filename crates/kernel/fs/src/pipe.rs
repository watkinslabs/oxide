// Anonymous pipe per docs/16 + docs/24. A `Spinlock` ring behind one
// `vfs::Inode` backs both read and write ends created by `sys_pipe2`.
//
// Blocking semantics (Linux pipe(7)):
//  - read() on empty pipe + writers>0  → park on read_waiters
//  - read() on empty pipe + writers==0 → Ok(0) (EOF)
//  - read_nonblock() on empty          → Eagain
//  - write() on full + readers>0       → park on write_waiters
//  - write() on full + readers==0      → Epipe
//  - write_nonblock() on full          → Eagain
//
// Close tracking: PipeInode registers a vfs close-hook
// (`vfs::set_close_hook`) once at boot; on every `File::Drop`
// targeting a pipe inode, the writable/readable count decrements
// and the opposite wait list is woken so peers see EOF / EPIPE.
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

#[cfg(target_os = "oxide-kernel")]
use sched::live::wait_list::WaitList;
#[cfg(target_os = "oxide-kernel")]
use sched::WaitOutcome;
use sync::Spinlock;
use vfs::{File, FileType, Fmode, Inode, InodeRef, KResult, VfsError};
use vfs::FileOps;
pub mod eventfd;
mod acct;
pub mod limits;
mod pollmask;
mod ring;
mod smoke;
mod splice_ops;
#[cfg(test)]
mod fifo_tests;
pub use eventfd::{EventfdData, is_eventfd, make_eventfd_inode};
pub use ring::{charge_pipe_pages, make_pipe_inode, pipe_data, pipe_size, set_pipe_size, write_dump, PipeData};
/// `splice`/`tee`/`vmsplice` pipe-side primitives.
pub use splice_ops::{advance, fill, ipipe_prep, link_pipe, opipe_prep, peek, pipe_info,
    queued, space, wake_readers, wake_writers, PipeRef};
/// Hosted-test stand-in: WaitList only exists under the live
/// scheduler. On hosted unit-test builds the pipe inode still
/// needs `park`/`wake_all` symbols to compile, but those code
/// paths are unreachable since the smoke test only exercises
/// the non-blocking variants.
#[cfg(not(target_os = "oxide-kernel"))]
struct WaitList;

#[cfg(not(target_os = "oxide-kernel"))]
impl WaitList {
    const fn new() -> Self { Self }
    fn wake_all(&self) {}
    /// # SAFETY: never invoked under hosted; see type-level doc.
    unsafe fn park(&self) { unreachable!("park under hosted"); }
}

/// Boot-time smoke for PipeInode + EventfdInode. Round-trips a
/// short message through a freshly-constructed pipe; round-trips
/// a u64 counter through a freshly-constructed eventfd; kasserts
/// the byte / counter contracts.
/// # SAFETY: caller is the boot path; PMM up; single-CPU pre-init.
/// # C: O(N_bytes)
pub fn smoke_test() {
    smoke::smoke_test();
}
/// Wake anything blocked reading this pipe — what a watch queue calls when it
/// has queued a record. # C: O(N_waiters)
pub fn wake_pipe_readers(inode: &Inode) {
    if let Some(p) = pipe_data(inode) { splice_ops::wake_readers(p, inode); }
}

/// Blocking record read on a notification pipe. Parks on the pipe's own read
/// wait list, armed inside the queue's critical section so a record posted
/// between the emptiness check and the park cannot be missed. # C: O(records)
fn read_notifications(inode: &Inode, q: &crate::watch_queue::WatchQueue, buf: &mut [u8])
    -> KResult<usize>
{
    if buf.is_empty() { return Ok(0); }
    let pd = pipe_data(inode).ok_or(VfsError::Einval)?;
    loop {
        let armed = q.read_or_arm(buf.len(), || {
            #[cfg(target_os = "oxide-kernel")]
            // SAFETY: running task; preempt-off; park marks Sleeping and enqueues while the queue lock is held, so a poster's wake cannot land before the enqueue.
            unsafe { pd.arm_read_wait(); }
        });
        match armed {
            Err(e) => return Err(match e {
                syscall::errno::Errno::Enobufs => VfsError::Enobufs,
                _ => VfsError::Einval,
            }),
            Ok(Some(records)) => {
                buf[..records.len()].copy_from_slice(&records);
                if let Some(s) = inode.poll_subscribers() { s.notify(); }
                return Ok(records.len());
            }
            Ok(None) => {
                #[cfg(target_os = "oxide-kernel")]
                {
                    if sched::live::interruptible_work_pending_self() { return Err(VfsError::Erestartsys); }
                    // SAFETY: process ctx; runqueue installed; current is Sleeping until a poster's wake fires; no lock is held here.
                    unsafe { sched::live::schedule::schedule(); }
                }
                #[cfg(not(target_os = "oxide-kernel"))]
                { let _ = pd; return Err(VfsError::Eagain); }
            }
        }
    }
}

/// `i_fop` for an anonymous-pipe inode. Reads `PipeData` off `i_private` and
/// delegates to the shared ring core (also used by `FifoFileOps`).
struct PipeFileOps;
impl FileOps for PipeFileOps {
    fn read(&self, inode: &Inode, _off: u64, buf: &mut [u8]) -> KResult<usize> {
        // A notification pipe carries records, not bytes: they come out of its
        // watch queue, and the byte ring behind the same inode stays unused.
        if let Some(q) = crate::watch_queue::queue_of(inode) {
            return read_notifications(inode, &q, buf);
        }
        pipe_data(inode).ok_or(VfsError::Einval)?.read_blocking(inode.poll_subscribers(), buf)
    }
    fn write(&self, inode: &Inode, _off: u64, buf: &[u8]) -> KResult<usize> {
        if crate::watch_queue::is_notification_pipe(inode) { return Err(crate::watch_queue::write_refused()); }
        pipe_data(inode).ok_or(VfsError::Einval)?.write_blocking(inode.poll_subscribers(), buf, false)
    }
    fn write_file(&self, file: &File, _off: u64, buf: &[u8]) -> KResult<usize> {
        if crate::watch_queue::is_notification_pipe(file.inode()) { return Err(crate::watch_queue::write_refused()); }
        let packetized = file.flags().contains(vfs::OpenFlags::O_DIRECT);
        pipe_data(file.inode()).ok_or(VfsError::Einval)?.write_blocking(file.inode().poll_subscribers(), buf, packetized)
    }
    fn read_nonblock(&self, inode: &Inode, _off: u64, buf: &mut [u8]) -> KResult<usize> {
        if let Some(q) = crate::watch_queue::queue_of(inode) { return crate::watch_queue::read_nb(&q, buf); }
        pipe_data(inode).ok_or(VfsError::Einval)?.read_nb(inode.poll_subscribers(), buf)
    }
    fn write_nonblock(&self, inode: &Inode, _off: u64, buf: &[u8]) -> KResult<usize> {
        if crate::watch_queue::is_notification_pipe(inode) { return Err(crate::watch_queue::write_refused()); }
        pipe_data(inode).ok_or(VfsError::Einval)?.write_nb(inode.poll_subscribers(), buf, false)
    }
    fn write_nonblock_file(&self, file: &File, _off: u64, buf: &[u8]) -> KResult<usize> {
        if crate::watch_queue::is_notification_pipe(file.inode()) { return Err(crate::watch_queue::write_refused()); }
        let packetized = file.flags().contains(vfs::OpenFlags::O_DIRECT);
        pipe_data(file.inode()).ok_or(VfsError::Einval)?.write_nb(file.inode().poll_subscribers(), buf, packetized)
    }
    fn write_iter_file(&self, file: &File, _off: u64, bufs: &[&[u8]], nonblock: bool) -> KResult<usize> {
        if crate::watch_queue::is_notification_pipe(file.inode()) { return Err(crate::watch_queue::write_refused()); }
        let p = pipe_data(file.inode()).ok_or(VfsError::Einval)?;
        if nonblock { p.write_iter_nb(file.inode().poll_subscribers(), bufs, file.flags().contains(vfs::OpenFlags::O_DIRECT)) }
        else { p.write_iter_blocking(file.inode().poll_subscribers(), bufs, file.flags().contains(vfs::OpenFlags::O_DIRECT)) }
    }
    /// Linux `file_can_poll` — this description has a `->poll`. # C: O(1)
    fn can_poll(&self, _file: &vfs::File) -> bool { true }
    fn poll(&self, inode: &Inode) -> u32 {
        if let Some(q) = crate::watch_queue::queue_of(inode) { return crate::watch_queue::poll_mask(&q); }
        pipe_data(inode).map(|p| p.poll_mask()).unwrap_or(0)
    }
    /// A pipe's readiness is per-END: the read end hangs up when its last
    /// writer goes, the write end errors when its last reader goes, and only
    /// the description says which end this is. # C: O(1)
    fn poll_open_file(&self, file: &File) -> u32 {
        let inode = file.inode();
        if let Some(q) = crate::watch_queue::queue_of(inode) { return crate::watch_queue::poll_mask(&q); }
        let fm = file.f_mode();
        pipe_data(inode).map(|p| p.poll_mask_end(fm.contains(Fmode::READ), fm.contains(Fmode::WRITE))).unwrap_or(0)
    }
    fn ioctl_int(&self, file: &File, cmd: vfs::IoctlIntCmd) -> KResult<u32> { match cmd { vfs::IoctlIntCmd::Fionread => Ok(pipe_data(file.inode()).ok_or(VfsError::Einval)?.queued_bytes() as u32), vfs::IoctlIntCmd::Siocoutq | vfs::IoctlIntCmd::Siocoutqnsd | vfs::IoctlIntCmd::Siocatmark => Err(VfsError::Enotty) } }
    fn fasync_file(&self, fd: i32, file: &vfs::FileRef, on: bool) -> KResult<()> { file.set_fasync_state(fd, on); Ok(()) }
}

static PIPE_FILE_OPS: PipeFileOps = PipeFileOps;

// Named FIFO (S_IFIFO) — open-time reader/writer rendezvous + fops.
//
// A named pipe is a filesystem inode (tmpfs/ext4/devnode `mknod`) whose on-disk
// `i_fop` is a metadata-only / EIO stub — a bare read/write of a FIFO inode is
// meaningless. On `open(2)`, `fifo_open` attaches ONE shared `PipeData` ring to
// the inode (created on first open, reused by every later open of the SAME
// path/inode so a reader process and a writer process rendezvous on one ring),
// does the access-mode reader/writer rendezvous, and swaps THIS open's
// `file->f_op` to `FifoFileOps` so its data path goes through the ring.
//
// Linux stores the ring on `inode->i_pipe`. The oxide `Inode` is immutable
// post-build and its `i_private` slot is already owned by the backend (tmpfs
// stores nothing, devnode stores `DeviceNodeData`), so the shared ring lives in
// a per-inode side table keyed by inode identity, created on first open and
// dropped when the last end closes (Linux `free_pipe_info`).
/// Lock class for the FIFO side table. Taken standalone — every access copies an
/// `Arc<PipeData>` out (or inserts/removes one) and releases the lock BEFORE any
/// ring/wait-list work, so it never nests under `buf`/wait-list locks. # C: O(1)
struct FifoReg;
impl sync::LockClass for FifoReg { fn rank() -> u16 { 34 } fn name() -> &'static str { "FifoReg" } }

/// `inode->i_pipe` side table: FIFO inode identity → its shared pipe ring. An
/// entry exists only while the FIFO has at least one open end.
static FIFO_PIPES: Spinlock<BTreeMap<usize, Arc<PipeData>>, FifoReg>
    = Spinlock::new(BTreeMap::new());

/// Inode identity key for the FIFO side table — the `Inode` allocation address.
/// Every `open`/read/write/release of the same named FIFO derives it from the
/// SAME `Arc<Inode>` (the dcache caches one inode per path), so the key is
/// stable while the FIFO is open. # C: O(1)
fn fifo_key(inode: &Inode) -> usize { inode as *const Inode as usize }

/// `true` iff `inode` is a NAMED FIFO (a filesystem S_IFIFO node), as opposed to
/// an anonymous pipe (`PipeData` in `i_private`) or an eventfd (`EventfdData`) —
/// both of which are also `FileType::Fifo` but are born via `pipe2`/`eventfd`
/// with their ring/counter already bound and are never opened by path. # C: O(1)
pub fn is_named_fifo(inode: &Inode) -> bool {
    inode.file_type() == FileType::Fifo
        && inode.private::<PipeData>().is_none()
        && inode.private::<eventfd::EventfdData>().is_none()
}

/// Get (or create on first open) the shared ring for a FIFO inode. # C: O(log N)
fn fifo_pipe_get_or_create(inode: &Inode) -> KResult<Arc<PipeData>> {
    let key = fifo_key(inode);
    let mut g = FIFO_PIPES.lock();
    if let Some(p) = g.get(&key) { return Ok(p.clone()); }
    let p = Arc::new(PipeData::try_new(inode.ino())?);
    g.insert(key, p.clone());
    Ok(p)
}

/// Look up the shared ring for an already-open FIFO inode. # C: O(log N)
fn fifo_pipe_lookup(inode: &Inode) -> Option<Arc<PipeData>> {
    FIFO_PIPES.lock().get(&fifo_key(inode)).cloned()
}

/// Drop the shared ring once BOTH ends are closed (Linux `free_pipe_info`); the
/// next open re-creates it (buffered bytes are lost, as on Linux). # C: O(log N)
fn fifo_gc(inode: &Inode, p: &PipeData) {
    if p.readers.load(Ordering::Acquire) == 0 && p.writers.load(Ordering::Acquire) == 0 {
        FIFO_PIPES.lock().remove(&fifo_key(inode));
    }
}

/// `i_fop` OVERRIDE installed on a FIFO's open `File` by [`fifo_open`]. Recovers
/// the shared ring from the side table and delegates to the same core as
/// `PipeFileOps`. `Einval` if the ring is gone (should not happen while open).
struct FifoFileOps;
impl FileOps for FifoFileOps {
    fn read(&self, inode: &Inode, _off: u64, buf: &mut [u8]) -> KResult<usize> {
        fifo_pipe_lookup(inode).ok_or(VfsError::Einval)?.read_blocking(inode.poll_subscribers(), buf)
    }
    fn write(&self, inode: &Inode, _off: u64, buf: &[u8]) -> KResult<usize> {
        fifo_pipe_lookup(inode).ok_or(VfsError::Einval)?.write_blocking(inode.poll_subscribers(), buf, false)
    }
    fn write_file(&self, file: &File, _off: u64, buf: &[u8]) -> KResult<usize> {
        let packetized = file.flags().contains(vfs::OpenFlags::O_DIRECT);
        fifo_pipe_lookup(file.inode()).ok_or(VfsError::Einval)?.write_blocking(file.inode().poll_subscribers(), buf, packetized)
    }
    fn read_nonblock(&self, inode: &Inode, _off: u64, buf: &mut [u8]) -> KResult<usize> {
        fifo_pipe_lookup(inode).ok_or(VfsError::Einval)?.read_nb(inode.poll_subscribers(), buf)
    }
    fn write_nonblock(&self, inode: &Inode, _off: u64, buf: &[u8]) -> KResult<usize> {
        fifo_pipe_lookup(inode).ok_or(VfsError::Einval)?.write_nb(inode.poll_subscribers(), buf, false)
    }
    fn write_nonblock_file(&self, file: &File, _off: u64, buf: &[u8]) -> KResult<usize> {
        let packetized = file.flags().contains(vfs::OpenFlags::O_DIRECT);
        fifo_pipe_lookup(file.inode()).ok_or(VfsError::Einval)?.write_nb(file.inode().poll_subscribers(), buf, packetized)
    }
    fn write_iter_file(&self, file: &File, _off: u64, bufs: &[&[u8]], nonblock: bool) -> KResult<usize> {
        let p = fifo_pipe_lookup(file.inode()).ok_or(VfsError::Einval)?;
        if nonblock { p.write_iter_nb(file.inode().poll_subscribers(), bufs, file.flags().contains(vfs::OpenFlags::O_DIRECT)) }
        else { p.write_iter_blocking(file.inode().poll_subscribers(), bufs, file.flags().contains(vfs::OpenFlags::O_DIRECT)) }
    }
    /// Linux `file_can_poll` — this description has a `->poll`. # C: O(1)
    fn can_poll(&self, _file: &vfs::File) -> bool { true }
    fn poll(&self, inode: &Inode) -> u32 { fifo_pipe_lookup(inode).map(|p| p.poll_mask()).unwrap_or(0) }
    /// Per-end readiness, as for an anonymous pipe. A FIFO opened `O_RDWR`
    /// carries both modes and reports both halves. # C: O(1)
    fn poll_open_file(&self, file: &File) -> u32 {
        let fm = file.f_mode();
        fifo_pipe_lookup(file.inode()).map(|p| p.poll_mask_end(fm.contains(Fmode::READ), fm.contains(Fmode::WRITE))).unwrap_or(0)
    }
    fn ioctl_int(&self, file: &File, cmd: vfs::IoctlIntCmd) -> KResult<u32> { match cmd { vfs::IoctlIntCmd::Fionread => Ok(fifo_pipe_lookup(file.inode()).ok_or(VfsError::Einval)?.queued_bytes() as u32), vfs::IoctlIntCmd::Siocoutq | vfs::IoctlIntCmd::Siocoutqnsd | vfs::IoctlIntCmd::Siocatmark => Err(VfsError::Enotty) } }
    fn fasync_file(&self, fd: i32, file: &vfs::FileRef, on: bool) -> KResult<()> { file.set_fasync_state(fd, on); Ok(()) }
    /// Last-close of THIS FIFO open description (Linux `pipe_release`): drop the
    /// reader and/or writer count this open took in `fifo_open` (per its
    /// `f_mode`), wake the opposite side so a peer sees EOF / EPIPE, and GC the
    /// ring when both ends are gone. Runs from `File::Drop`. # C: O(log N)
    fn on_release_file(&self, file: &File) {
        let fm = file.f_mode();
        fifo_release(file.inode(), fm.contains(Fmode::READ), fm.contains(Fmode::WRITE));
    }
}

/// Release the reader (`dec_read`) and/or writer (`dec_write`) count a FIFO open
/// took in [`fifo_open`], waking the opposite side when a count reaches 0 so a
/// peer sees EOF / EPIPE, and GC-ing the shared ring once both ends are gone
/// (Linux `pipe_release` + `free_pipe_info`). # C: O(log N)
fn fifo_release(inode: &Inode, dec_read: bool, dec_write: bool) {
    let Some(p) = fifo_pipe_lookup(inode) else { return; };
    let subs = inode.poll_subscribers();
    if dec_read {
        let prev = p.readers.fetch_sub(1, Ordering::AcqRel);
        if prev <= 1 {
            p.readers.store(0, Ordering::Release);
            p.write_waiters.wake_all();
            if let Some(s) = subs { s.notify(); }
        }
    }
    if dec_write {
        let prev = p.writers.fetch_sub(1, Ordering::AcqRel);
        if prev <= 1 {
            p.writers.store(0, Ordering::Release);
            p.read_waiters.wake_all();
            if let Some(s) = subs { s.notify(); }
        }
    }
    fifo_gc(inode, &p);
}

/// FIFO `open(2)`. Attaches/looks up the shared
/// ring, runs the access-mode reader/writer rendezvous, and returns the `f_op`
/// the caller installs on this open's `File`. Reader/writer counts taken here
/// are released by `FifoFileOps::on_release_file` at last close.
///
/// Rendezvous:
/// - `O_RDONLY`: `readers++`, wake writers. No writer yet and NOT `O_NONBLOCK` →
///   BLOCK until a writer opens; `O_NONBLOCK` → succeed immediately.
/// - `O_WRONLY`: no reader yet and `O_NONBLOCK` → `ENXIO` (no count taken).
///   Else `writers++`, wake readers; no reader yet and NOT `O_NONBLOCK` → BLOCK
///   until a reader opens.
/// - `O_RDWR`: `readers++` and `writers++`, wake both; NEVER blocks (a
///   long-standing quirk of the standard semantics).
/// A blocking wait is interruptible by a deliverable signal → `Eintr`
/// (`-ERESTARTSYS`), which undoes the count it took.
///
/// Hosted builds have no scheduler: the block loops are `oxide-kernel`-gated, so
/// a would-block open returns immediately (only the never-blocking / `O_NONBLOCK`
/// matrix is exercised in hosted tests). # C: O(log N) + rendezvous wait
pub fn fifo_open(inode: &InodeRef, flags: u32) -> KResult<Arc<dyn FileOps>> {
    const O_ACCMODE: u32 = 0o3;
    const O_WRONLY:  u32 = 0o1;
    const O_RDWR:    u32 = 0o2;
    const O_NONBLOCK: u32 = 0o4000;
    let accmode  = flags & O_ACCMODE;
    let nonblock = (flags & O_NONBLOCK) != 0;
    let subs = inode.poll_subscribers();
    let p = fifo_pipe_get_or_create(inode)?;
    match accmode {
        O_WRONLY => {
            // ENXIO BEFORE taking a writer count (Linux: `!pipe->readers` +
            // O_NONBLOCK → -ENXIO at `err`, having incremented nothing).
            if nonblock && p.readers.load(Ordering::Acquire) == 0 {
                fifo_gc(inode, &p);
                return Err(VfsError::Enxio);
            }
            p.writers.fetch_add(1, Ordering::AcqRel);
            p.read_waiters.wake_all();
            if let Some(s) = subs { s.notify(); }
            if !nonblock && p.readers.load(Ordering::Acquire) == 0 {
                #[cfg(target_os = "oxide-kernel")]
                {
                    // SAFETY: FIFO partner admission is a pure atomic predicate;
                    // no resource lock is held and open/close wakes this list.
                    let outcome = unsafe {
                        sched::live::wait_event_interruptible(&p.write_waiters,
                            || p.readers.load(Ordering::Acquire) != 0)
                    };
                    if outcome == WaitOutcome::Interrupted {
                        let prev = p.writers.fetch_sub(1, Ordering::AcqRel);
                        if prev <= 1 { p.read_waiters.wake_all(); }
                        fifo_gc(inode, &p);
                        return Err(VfsError::Erestartsys);
                    }
                }
            }
        }
        O_RDWR => {
            // O_RDWR on a FIFO takes BOTH ends and never blocks (standard quirk).
            p.readers.fetch_add(1, Ordering::AcqRel);
            p.writers.fetch_add(1, Ordering::AcqRel);
            p.read_waiters.wake_all();
            p.write_waiters.wake_all();
            if let Some(s) = subs { s.notify(); }
        }
        _ => {
            // O_RDONLY (access mode 0).
            p.readers.fetch_add(1, Ordering::AcqRel);
            p.write_waiters.wake_all();
            if let Some(s) = subs { s.notify(); }
            if !nonblock && p.writers.load(Ordering::Acquire) == 0 {
                #[cfg(target_os = "oxide-kernel")]
                {
                    // SAFETY: FIFO partner admission is a pure atomic predicate;
                    // no resource lock is held and open/close wakes this list.
                    let outcome = unsafe {
                        sched::live::wait_event_interruptible(&p.read_waiters,
                            || p.writers.load(Ordering::Acquire) != 0)
                    };
                    if outcome == WaitOutcome::Interrupted {
                        let prev = p.readers.fetch_sub(1, Ordering::AcqRel);
                        if prev <= 1 { p.write_waiters.wake_all(); }
                        fifo_gc(inode, &p);
                        return Err(VfsError::Erestartsys);
                    }
                }
            }
        }
    }
    Ok(Arc::new(FifoFileOps))
}

/// Close hook installed at boot via `vfs::set_close_hook`. Tracks
/// pipe writer/reader counts: every writable File::Drop on a pipe
/// inode decrements `writers` and wakes the read side so peers see
/// EOF; symmetric for readable closes and the write side seeing
/// EPIPE.
/// # C: O(1) per call
fn pipe_close_hook(inode: &InodeRef, was_writable: bool, _d: &alloc::sync::Arc<vfs::Dentry>) {
    let Some(pipe) = pipe_data(inode) else {
        #[cfg(feature = "debug-ssh")]
        {
            klog::write_raw(b"[INFO]  ssh-trace: pipe_close non-pipe-inode ino=");
            klog::write_dec_u64(inode.ino());
            klog::write_raw(b" was_writable=");
            klog::write_dec_u64(if was_writable { 1 } else { 0 });
            klog::write_raw(b"\n");
        }
        return;
    };
    let subs = inode.poll_subscribers();
    if was_writable {
        #[cfg(feature = "debug-ssh")]
        let pre = pipe.writers.load(Ordering::Acquire);
        let prev = pipe.writers.fetch_sub(1, Ordering::AcqRel);
        if prev == 0 {
            pipe.writers.store(0, Ordering::Release);
        }
        #[cfg(feature = "debug-ssh")]
        {
            klog::write_raw(b"[INFO]  ssh-trace: pipe_close ino=");
            klog::write_dec_u64(pipe.ino);
            klog::write_raw(b" writer pre_load=");
            klog::write_dec_u64(pre as u64);
            klog::write_raw(b" fs_prev=");
            klog::write_dec_u64(prev as u64);
            klog::write_raw(b"\n");
        }
        if prev <= 1 { pipe.read_waiters.wake_all(); if let Some(s) = subs { s.notify(); } }
    } else {
        let prev = pipe.readers.fetch_sub(1, Ordering::AcqRel);
        if prev == 0 {
            pipe.readers.store(0, Ordering::Release);
        }
        #[cfg(feature = "debug-ssh")]
        {
            klog::write_raw(b"[INFO]  ssh-trace: pipe_close ino=");
            klog::write_dec_u64(pipe.ino);
            klog::write_raw(b" reader prev=");
            klog::write_dec_u64(prev as u64);
            klog::write_raw(b" writers=");
            klog::write_dec_u64(pipe.writers.load(Ordering::Acquire) as u64);
            klog::write_raw(b"\n");
        }
        if prev <= 1 { pipe.write_waiters.wake_all(); if let Some(s) = subs { s.notify(); } }
    }
    // Both ends gone: a notification pipe's queue goes with it. Watches still
    // pointing at that queue hold their own reference to it, so one that
    // outlives the pipe posts into a queue nobody reads rather than into a
    // freed one.
    if pipe.readers.load(Ordering::Acquire) == 0 && pipe.writers.load(Ordering::Acquire) == 0 {
        crate::watch_queue::detach(inode);
    }
}

/// Install the pipe close-tracking hook. Call once at boot.
/// # C: O(1)
pub fn install_close_hook() {
    vfs::set_close_hook(pipe_close_hook);
}
