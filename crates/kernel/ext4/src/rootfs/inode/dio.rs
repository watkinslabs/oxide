//! Extent-mapped direct-I/O submission for regular ext4 files.
//!
//! The block device owns each submitted request. This module owns only the
//! filesystem transfer: its extent snapshot, aggregate buffer, first error,
//! completion count, and inode-DIO lifetime token. There is no page-cache
//! transfer hidden behind the polled interface.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use block::{BlockOp, BlockRequest};
use sync::{Spinlock, Inode as InodeLockClass};
use vfs::file_ops::{DirectIo, DirectSubmit};
use vfs::{File, VfsError};

use super::data::{DioToken, Ext4FileData};
use crate::extent_rw::PhysRun;

/// One extent-backed request aggregate. The block layer invokes the request
/// callbacks; the io_uring completion is invoked only after every request has
/// returned, exactly once. # C: O(1) state plus submitted blocks
pub(crate) struct DioState {
    data: Arc<Ext4FileData>,
    buf: Spinlock<Vec<u8>, InodeLockClass>,
    failed: AtomicBool,
    reads: Vec<ReadPart>,
    #[cfg(target_os = "oxide-kernel")]
    work: Spinlock<Option<sched::live::workqueue::OneShotWork>, InodeLockClass>,
    done: Spinlock<Option<vfs::file_ops::DirectDone>, InodeLockClass>,
    token: Spinlock<Option<DioToken>, InodeLockClass>,
    conversion: Spinlock<Option<ConversionReserve>, InodeLockClass>,
    remaining: AtomicU32,
    result_len: usize,
    write: bool,
    sync_mode: vfs::SyncMode,
    unwritten: Vec<(u32, u32)>,
    invalidate_start: u64,
    invalidate_end: u64,
}

// Each block callback owns exactly one slot. The process worker takes its
// buffer only after the last callback publishes the completed aggregate.
struct ReadPart {
    at: usize,
    buffer: Spinlock<Option<Vec<u8>>, InodeLockClass>,
}

struct ConversionReserve {
    handle: crate::mount::JournalReservation,
    aliases: usize,
}

/// Map an in-place DIO write and record unwritten runs needing conversion. This is deliberately ungated so the Linux
/// admission boundary is tested without a device or a boot. # C: O(extents)
struct WritePlan {
    requests: Vec<(usize, u64, usize)>,
    unwritten: Vec<(u32, u32)>,
}

fn dio_write_plan(extents: &[PhysRun], off: u64, end: u64, bs: u64)
    -> Option<WritePlan>
{
    let mut covered = off;
    let mut plans = Vec::new();
    let mut unwritten = Vec::new();
    for run in extents {
        let run_start = u64::from(run.logical) * bs;
        let run_end = run_start.saturating_add(u64::from(run.len) * bs);
        let start = core::cmp::max(off, run_start);
        let finish = core::cmp::min(end, run_end);
        if start >= finish { continue; }
        if start != covered { return None; }
        covered = finish;
        let logical_blocks = (start - run_start) / bs;
        plans.push(((start - off) as usize,
                    run.phys.saturating_add(logical_blocks),
                    (finish - start) as usize));
        if run.unwritten {
            unwritten.push(((start / bs) as u32, ((finish - start) / bs) as u32));
        }
    }
    (covered == end).then_some(WritePlan { requests: plans, unwritten })
}

/// Translate an extent-relative byte range to device blocks. Linux iomap keeps
/// DIO offsets at the block-device alignment, not the filesystem block
/// alignment; a 512-byte request in a 4 KiB ext4 block therefore starts at
/// the corresponding device sector rather than at the filesystem block head.
/// # C: O(1)
fn dio_device_range(phys_fs_block: u64, within_fs_block: u64, bytes: u64,
                    fs_bs: u64, dev_bs: u64) -> Option<(u64, u64)> {
    if fs_bs == 0 || dev_bs == 0 || fs_bs % dev_bs != 0
        || within_fs_block % dev_bs != 0 || bytes % dev_bs != 0 {
        return None;
    }
    let start = phys_fs_block.checked_mul(fs_bs / dev_bs)?
        .checked_add(within_fs_block / dev_bs)?;
    Some((start, bytes / dev_bs))
}

/// Split mapped requests before a narrow fscrypt DUN can wrap. # C: O(requests + splits)
fn limit_crypto_plans(plans: Vec<(usize, u64, usize)>, off: u64, bs: u64,
    crypt: Option<&fscrypt::Info>) -> Vec<(usize, u64, usize)> {
    let Some(info) = crypt else { return plans };
    let mut limited = Vec::new();
    for (at, phys, bytes) in plans {
        let mut done = 0u64;
        let total = bytes as u64 / bs;
        while done < total {
            let logical = (off + at as u64) / bs + done;
            let count = info.limit_io_blocks(logical, total - done).max(1);
            limited.push((at + (done * bs) as usize, phys + done, (count * bs) as usize));
            done += count;
        }
    }
    limited
}

impl DioState {
    /// # C: O(1)
    fn new(data: Arc<Ext4FileData>, io: DirectIo, token: DioToken, plans: &[(usize, u64, usize)],
           result_len: usize, write: bool, invalidate_start: u64,
           invalidate_end: u64, unwritten: Vec<(u32, u32)>, conversion: Option<ConversionReserve>) -> Arc<Self>
    {
        let sync_mode = io.sync_mode;
        Arc::new(Self {
            data,
            buf: Spinlock::new(io.buf),
            failed: AtomicBool::new(false),
            reads: if write { Vec::new() } else {
                plans.iter().map(|&(at, _, _)| ReadPart { at, buffer: Spinlock::new(None) }).collect()
            },
            #[cfg(target_os = "oxide-kernel")]
            work: Spinlock::new(Some(sched::live::workqueue::OneShotWork::new(run_finish))),
            done: Spinlock::new(Some(io.done)),
            token: Spinlock::new(Some(token)),
            conversion: Spinlock::new(conversion),
            remaining: AtomicU32::new(plans.len() as u32),
            result_len,
            write,
            sync_mode,
            unwritten,
            invalidate_start,
            invalidate_end,
        })
    }

    /// Store one block request's result, then retire the aggregate on the last
    /// completion. The first device error is the transfer's error. # C: O(1)
    fn complete(self: &Arc<Self>, index: usize, req: BlockRequest, result: block::KResult<()>) {
        if result.is_err() {
            self.failed.store(true, Ordering::Relaxed);
        } else if !self.write {
            *self.reads[index].buffer.lock() = Some(req.buffer);
        }
        if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1 { self.finish(); }
    }

    /// Finish filesystem work in process context, after the device has
    /// completed. Linux's iomap DIO completion cannot invalidate mapped cache
    /// pages or do other sleepable work from a block completion callback.
    /// # C: O(pages in range) plus the completion callback
    fn finish_process(&self) {
        let failed = self.failed.load(Ordering::Acquire);
        if failed && self.write {
            self.data.st.mount.data_write_error(crate::MountError::BlockIo);
        }
        let mut result = if failed { Err(VfsError::Eio) } else { Ok(self.result_len) };
        // Linux converts unwritten extents in the DIO end_io owner, after the
        // device has written the blocks and before post-DIO cache invalidation.
        // The invalidate write lock keeps readers from observing the old
        // unwritten interpretation while this journal transaction publishes.
        if self.write {
            let mut reservation = self.conversion.lock().take();
            // Detached capacity does not block a transaction seal. Activate it
            // only while mapping exclusion is held; activation never seeks space.
            // SAFETY: end-I/O holds no page or journal handle while taking mapping exclusion.
            let mapping = unsafe { self.data.frames.invalidate_lock.write() };
            // SAFETY: metadata conversion pins active quota classes while
            // pricing and applying the extent edit under mapping exclusion.
            let activation = reservation.as_ref().filter(|_| result.is_ok())
                // SAFETY: the mapping owner pins quota activation before activating reserved capacity.
                .map(|_| unsafe { self.data.st.mount.quota_activation.read() });
            let mut active = None;
            if result.is_ok() && !self.unwritten.is_empty() {
                let start = reservation.as_mut().ok_or(crate::MountError::BadBlock)
                    .and_then(|r| {
                        let aliases = r.aliases;
                        r.handle.activate().map(|h| (h, aliases))
                    });
                match start {
                    Ok((handle, aliases)) => {
                        let conversion = self.data.st.mount.complete_dio_conversion(self.data.ino, &self.unwritten, aliases);
                        active = Some((handle, conversion));
                    }
                    Err(error) => result = Err(super::regular::fs_err(&self.data.st, error)),
                }
            }
            let first = self.invalidate_start / hal::PAGE_SIZE_BYTES;
            let last = self.invalidate_end.saturating_add(hal::PAGE_SIZE_BYTES - 1)
                / hal::PAGE_SIZE_BYTES;
            if first < last { self.data.frames.try_invalidate_pages(first, last - 1); }
            drop(activation);
            drop(mapping);
            if let Some((handle, conversion)) = active {
                if let Err(error) = handle.finish_deferred(conversion) {
                    result = Err(super::regular::fs_err(&self.data.st, error));
                }
            }
        }
        let token = self.token.lock().take();
        drop(token);
        let mut buf = core::mem::take(&mut *self.buf.lock());
        for part in &self.reads {
            if let Some(bytes) = part.buffer.lock().take() {
                let n = bytes.len().min(self.result_len.saturating_sub(part.at));
                if n != 0 { buf[part.at..part.at+n].copy_from_slice(&bytes[..n]); }
            }
        }
        let done = self.done.lock().take();
        if let Some(done) = done {
            done(buf, result, self.sync_mode);
        }
    }

    /// Device callbacks may run in interrupt/softirq context. Defer the
    /// filesystem completion half to the kernel workqueue; hosted tests run it
    /// inline because they have no worker. # C: O(1)
    fn finish(self: &Arc<Self>) {
        #[cfg(target_os = "oxide-kernel")]
        {
            let work = self.work.lock().take().expect("one last DIO completion");
            work.schedule(Arc::into_raw(self.clone()) as usize);
        }
        #[cfg(not(target_os = "oxide-kernel"))]
        self.finish_process();
    }
}

#[cfg(target_os = "oxide-kernel")]
fn run_finish(addr: usize) {
    // SAFETY: the final block callback transferred one strong reference to its
    // reserved worker. Only the worker consumes it, after FIFO removal.
    let state = unsafe { Arc::from_raw(addr as *const DioState) };
    state.finish_process();
}

/// Poll the filesystem's underlying block completion queue. The aggregate
/// itself is reaped by io_uring after this call, so this method only drives the
/// device owner. # C: O(completions)
pub(crate) fn poll(file: &File) -> Option<usize> {
    let d = file.inode().private::<Ext4FileData>()?;
    if !d.st.mount.dev.can_poll() { return None; }
    Some(d.st.mount.dev.poll_completions())
}

/// The ext4 description has a poll owner only when the mounted device does.
/// # C: O(1)
pub(crate) fn can_poll(file: &File) -> bool {
    file.inode().private::<Ext4FileData>()
        .is_some_and(|d| d.st.mount.dev.can_poll())
}

/// Submit one extent-mapped direct transfer as owned block requests. Aligned in-file writes may prepare
/// unwritten extents and reserve their conversion before device submission.
/// # C: O(extents) planning plus O(requests) submission
pub(crate) fn submit(file: &File, mut io: DirectIo) -> DirectSubmit {
    let Some(data) = file.inode().private_arc::<Ext4FileData>() else {
        return DirectSubmit::Unsupported(io);
    };
    // SAFETY: preparation runs in process context. Only admission takes this lock;
    // the asynchronous completion can still retire its token during a mode change.
    let _admit = unsafe { data.dio_admission.read() };
    if !can_poll(file) || !file.f_op().can_odirect(file.inode()) {
        return DirectSubmit::Unsupported(io);
    }
    let crypt = match crate::rootfs::inode::crypt::require_key(file.inode()) {
        Ok(info) => info,
        Err(error) => return DirectSubmit::Failed(error),
    };
    let bs = data.st.mount.sb.block_size as u64;
    let dev_bs = data.st.mount.dev.block_size() as u64;
    if bs == 0 || dev_bs == 0 || bs % dev_bs != 0
        || io.off % dev_bs != 0 || (io.len() as u64) % dev_bs != 0 {
        return DirectSubmit::Failed(VfsError::Einval);
    }
    if crypt.is_some() && (io.off % bs != 0 || io.len() as u64 % bs != 0) {
        return DirectSubmit::Failed(VfsError::Einval);
    }
    let end = match io.off.checked_add(io.len() as u64) {
        Some(v) => v,
        None => return DirectSubmit::Failed(VfsError::Einval),
    };
    let mut inode_lock = if io.write || data.st.mount.behaviour().dio_read_nolock_enabled() {
        None
    } else {
        Some(file.inode().inode_lock_shared())
    };
    // SAFETY: direct preparation may flush dirty pages and replace the extent
    // root. Lookup must use the inode published after this writeback.
    let mut invalidate = match data.frames.lock_clean_range(io.off, end) {
        Ok(mapping) => mapping,
        Err(()) => return DirectSubmit::Failed(VfsError::Eio),
    };
    if io.write && !data.frames.invalidate_clean_pages(io.off, end) {
        return DirectSubmit::Unsupported(io);
    }
    let size = file.inode().size();
    // Extending and partial-tail writes need ext4 allocation/size publication
    // and therefore stay on the synchronous owner, just as Linux's iomap
    // write path does when it cannot finish metadata in the poll context.
    if io.write && end > size { return DirectSubmit::Unsupported(io); }
    let result_len = if io.off >= size {
        0
    } else {
        core::cmp::min(io.len() as u64, size - io.off) as usize
    };
    let request_end = if result_len == 0 {
        io.off
    } else {
        core::cmp::min(end, io.off.saturating_add(
            ((result_len as u64 + bs - 1) / bs) * bs))
    };
    let inode = match data.st.mount.read_inode(data.ino) {
        Ok(inode) => inode,
        Err(_) => return DirectSubmit::Failed(VfsError::Eio),
    };
    let legacy = inode.i_flags & crate::inode::EXT4_EXTENTS_FL == 0;
    let extents = match data.st.mount.collect_inode_phys_extents(&inode) {
        Ok(v) => v,
        Err(_) => return DirectSubmit::Failed(VfsError::Eio),
    };
    let mut conversion = None;
    let mut preparation = None;
    let (plans, unwritten) = if io.write {
        // A partial write into an unwritten filesystem block needs the
        // synchronous read/zero/modify path: converting the whole unwritten
        // block after writing only one device sector would expose stale
        // sectors. Linux's iomap preparation owns that RMW boundary.
        if extents.iter().any(|run| {
            if !run.unwritten { return false; }
            let start = core::cmp::max(io.off, u64::from(run.logical) * bs);
            let finish = core::cmp::min(request_end,
                u64::from(run.logical.saturating_add(run.len)) * bs);
            start < finish && (start % bs != 0 || finish % bs != 0)
        }) {
            return DirectSubmit::Unsupported(io);
        }
        let initial = dio_write_plan(&extents, io.off, request_end, bs);
        let plan = if initial.as_ref().is_some_and(|p| p.unwritten.is_empty()) {
            initial.unwrap()
        } else {
            drop(invalidate);
            drop(inode_lock.take());
            if io.off % bs != 0 || request_end % bs != 0 { return DirectSubmit::Unsupported(io); }
            let _mutation = match data.begin_swap_mutation(file.inode()) {
                Ok(m) => m, Err(e) => return DirectSubmit::Failed(e),
            };
            data.wait_dio();
            let _inode = file.inode().inode_lock();
            if request_end > file.inode().size() { return DirectSubmit::Unsupported(io); }
            let blocks = ((request_end - io.off) / bs) as usize;
            let m = &data.st.mount;
            loop {
                invalidate = match data.frames.lock_clean_range(io.off, end) {
                    Ok(mapping) => mapping, Err(()) => return DirectSubmit::Failed(VfsError::Eio),
                };
                let Some(activation) = m.quota_activation.try_read() else {
                    drop(invalidate);
                    // SAFETY: wait without mapping, reservation, or active handle.
                    drop(unsafe { m.quota_activation.read() });
                    continue;
                };
                let prep = match m.write_credits(data.ino, io.off, result_len) {
                    Ok(v) => v, Err(e) => return DirectSubmit::Failed(super::regular::fs_err(&data.st, e)),
                };
                let aliases = if legacy { 0 } else {
                    match m.conversion_aliases(data.ino, &[((io.off / bs) as u32, blocks as u32)]) {
                        Ok(count) => count, Err(error) => return DirectSubmit::Failed(super::regular::fs_err(&data.st, error)),
                    }
                };
                let end_io = if legacy { crate::JournalCredits::ZERO } else {
                    match m.dio_completion_credits(data.ino, blocks, true, aliases) {
                        Ok(v) => v, Err(e) => return DirectSubmit::Failed(super::regular::fs_err(&data.st, e)),
                    }
                };
                drop(invalidate);
                match m.journal_request_pair_fits(prep, end_io) {
                    Ok(true) => {},
                    Ok(false) => return DirectSubmit::Unsupported(io),
                    Err(error) => return DirectSubmit::Failed(super::regular::fs_err(&data.st, error)),
                }
                let (handle, reservation) = match m.begin_journal_reserved(prep, end_io) {
                    Ok(pair) => pair, Err(e) => return DirectSubmit::Failed(super::regular::fs_err(&data.st, e)),
                };
                let Some(mapping) = data.frames.invalidate_lock.try_write() else { continue; };
                invalidate = mapping;
                if !data.frames.range_is_clean(io.off, end) { drop(invalidate); continue; }
                let current = match m.write_credits(data.ino, io.off, result_len) {
                    Ok(v) => v, Err(e) => return DirectSubmit::Failed(super::regular::fs_err(&data.st, e)),
                };
                if current.metadata > prep.metadata || current.revokes > prep.revokes { drop(invalidate); continue; }
                let mapped = (|| {
                    let transfer = crate::extent_rw::delalloc::Conversion::new(m, &data.frames, &activation);
                    m.prepare_nodelalloc(data.ino, io.off, result_len, &transfer)?;
                    transfer.finish_quota()?;
                    data.refresh_inode_usage(file.inode());
                    let extents = m.collect_inode_phys_extents(&m.read_inode(data.ino)?)?;
                    dio_write_plan(&extents, io.off, request_end, bs).ok_or(crate::MountError::BadBlock)
                })();
                let mapped = match mapped {
                    Ok(mapped) => mapped,
                    Err(error) => {
                        drop(invalidate);
                        drop(activation);
                        drop(reservation);
                        let error = handle.finish_deferred::<()>(Err(error)).unwrap_err();
                        return DirectSubmit::Failed(super::regular::fs_err(&data.st, error));
                    }
                };
                if !mapped.unwritten.is_empty() { conversion = Some(ConversionReserve { handle: reservation, aliases }); }
                preparation = Some(handle);
                break mapped;
            }
        };
        (plan.requests, plan.unwritten)
    } else {
        let mut plans: Vec<(usize, u64, usize)> = Vec::new();
        let mut covered = 0;
        for run in extents {
            let run_start = u64::from(run.logical) * bs;
            let run_end = run_start.saturating_add(u64::from(run.len) * bs);
            let start = core::cmp::max(io.off, run_start);
            let finish = core::cmp::min(request_end, run_end);
            if start >= finish { continue; }
            if run.unwritten { continue; }
            let logical_blocks = (start - run_start) / bs;
            let bytes = (finish - start) as usize;
            let phys = run.phys.saturating_add(logical_blocks);
            let at = (start - io.off) as usize;
            io.buf[covered..at.min(result_len)].fill(0);
            covered = at.saturating_add(bytes).min(result_len);
            plans.push((at, phys, bytes));
        }
        io.buf[covered..result_len].fill(0);
        (plans, Vec::new())
    };
    // Publish the token before exposing the snapshot to a range mutation.
    // A device may complete inline and immediately reacquire the mapping lock.
    let token = data.begin_dio();
    drop(invalidate);
    drop(inode_lock);
    if let Some(handle) = preparation {
        if let Err(error) = handle.finish_deferred(Ok(())) {
            return DirectSubmit::Failed(super::regular::fs_err(&data.st, error));
        }
    }
    drop(_admit);
    let plans = limit_crypto_plans(plans, io.off, bs, crypt.as_deref());
    let write = io.write;
    let off = io.off;
    if write { file.file_update_time(); }
    let state = DioState::new(data.clone(), io, token, &plans,
                              result_len, write, off, request_end, unwritten, conversion);
    if plans.is_empty() {
        state.finish();
        return DirectSubmit::Queued;
    }
    for (index, (at, phys, bytes)) in plans.into_iter().enumerate() {
        let within = (off + at as u64) % bs;
        let request_bytes = bytes as u64;
        let Some((start, n)) = dio_device_range(phys, within, request_bytes, bs, dev_bs)
            else {
            state.complete(index, BlockRequest::default(), Err(block::BlockError::Einval));
            continue;
        };
        if n == 0 || n > u32::MAX as u64 {
            state.complete(index, BlockRequest::default(), Err(block::BlockError::Einval));
            continue;
        }
        let write = state.write;
        let mut request = BlockRequest {
            op: if write { BlockOp::Write } else { BlockOp::Read },
            start_block: start,
            len_blocks: n as u32,
            buffer: if write {
                state.buf.lock()[at..at + bytes].to_vec()
            } else { alloc::vec![0u8; bytes] },
            polled: true,
            ..BlockRequest::default()
        };
        if let Some(info) = crypt.as_deref() {
            let first_unit = (off + at as u64) / info.data_unit_size() as u64;
            request = request.with_crypt(info.crypt_ctx(first_unit).expect("inline DIO has context"));
        }
        let q = state.clone();
        block::crypto::submit(&*data.st.mount.dev, request, alloc::boxed::Box::new(move |req, result| {
            q.complete(index, req, result);
        }));
    }
    DirectSubmit::Queued
}

#[cfg(test)]
mod tests;
