//! Owned NVMe request posting, CQE retirement, and synchronous adaptation.

use super::*;
use sched::live::wait_list::WaitList;

pub(super) struct Requests {
    pending: Vec<PendingRequest>,
    deferred: Vec<DeferredRequest>,
    dispatching: bool,
    /// Command DMA retired by completed commands, reused by the next command
    /// instead of being released from the completion softirq.
    dma_pool: block::RequestPool<crate::queue::IoDma>,
}

impl Requests {
    pub(super) const fn new() -> Self {
        Self { pending: Vec::new(), deferred: Vec::new(), dispatching: false, dma_pool: block::RequestPool::new() }
    }

    fn has_expired_pending(&self, now_ns: u64) -> bool {
        self.pending.iter().any(|request| crate::lifecycle::async_deadline_expired(now_ns, request.deadline_ns))
    }

    fn timeout_action(&mut self, now_ns: u64) -> Option<TimeoutAction> {
        let request = self.pending.iter_mut().find(|request|
            crate::lifecycle::async_timeout_action(now_ns, request.deadline_ns, request.abort_started).is_some())?;
        match crate::lifecycle::async_timeout_action(now_ns, request.deadline_ns, request.abort_started)? {
            crate::lifecycle::AsyncTimeoutAction::Abort => {
                request.abort_started = true;
                request.deadline_ns = now_ns.saturating_add(wait::IO_TIMEOUT_NS);
                Some(TimeoutAction::Abort(request.cid))
            }
            crate::lifecycle::AsyncTimeoutAction::Reset => Some(TimeoutAction::Reset),
        }
    }

    fn abort_owner_still_live(&self, cid: u16) -> bool {
        self.pending.iter().any(|request| request.cid == cid && request.abort_started)
    }
}

pub(super) enum TimeoutAction { Abort(u16), Reset }

struct PendingRequest {
    cid: u16,
    dma: Option<crate::queue::IoDma>,
    request: BlockRequest,
    completion: BlockCompletion,
    write: bool,
    len: usize,
    deadline_ns: u64,
    abort_started: bool,
}

struct DeferredRequest {
    request: BlockRequest,
    completion: BlockCompletion,
    write: bool,
    lba: u64,
    count: u16,
    len: usize,
    queued_ns: u64,
}

struct Plan {
    write: bool,
    lba: u64,
    count: u16,
    len: usize,
}

struct Aggregate {
    state: Spinlock<AggregateState, DriverLockClass>,
}

struct AggregateState {
    request: BlockRequest,
    completion: Option<BlockCompletion>,
    remaining: usize,
    error: Option<BlockError>,
}

struct SyncResult {
    done: AtomicBool,
    result: Spinlock<Option<(BlockRequest, KResult<()>)>, DriverLockClass>,
    waiters: WaitList,
}

impl SyncResult {
    fn new() -> Self {
        Self { done: AtomicBool::new(false), result: Spinlock::new(None), waiters: WaitList::new() }
    }
}

impl Aggregate {
    fn new(request: BlockRequest, completion: BlockCompletion, remaining: usize) -> Self {
        Self { state: Spinlock::new(AggregateState { request, completion: Some(completion), remaining, error: None }) }
    }

    fn finish_child(&self, child: BlockRequest, result: KResult<()>, offset: usize) {
        let completion = {
            let mut state = self.state.lock_bh::<crate::imp::NvmeBh>();
            if let Err(error) = result {
                if state.error.is_none() { state.error = Some(error); }
            } else if state.request.op == BlockOp::Read {
                let end = offset.saturating_add(child.buffer.len());
                if end > state.request.buffer.len() {
                    state.error = Some(BlockError::Eio);
                } else {
                    state.request.buffer[offset..end].copy_from_slice(&child.buffer);
                }
            }
            state.remaining = state.remaining.saturating_sub(1);
            if state.remaining != 0 { None } else {
                let request = core::mem::take(&mut state.request);
                let completion = state.completion.take();
                Some((request, completion, state.error))
            }
        };
        if let Some((request, Some(completion), error)) = completion {
            completion(request, error.map_or(Ok(()), Err));
        }
    }
}

impl NvmeBlk {
    fn enqueue_or_post(
        &self, request: BlockRequest, completion: BlockCompletion, plan: Plan, deferred_head: bool,
    ) -> Result<(), (BlockRequest, BlockCompletion, BlockError)> {
        if self.unavailable() { return Err((request, completion, BlockError::Eio)); }
        let (bdf, dma_mask) = { let ctrl = self.ctrl.lock_bh::<crate::imp::NvmeBh>(); (ctrl.bdf(), ctrl.dma_mask()) };
        let mut dma = if plan.count == 0 { None } else {
            let reused = self.requests.lock_bh::<crate::imp::NvmeBh>().dma_pool.take();
            match reused.or_else(|| crate::queue::IoDma::allocate(bdf, dma_mask)) {
                Some(dma) => Some(dma),
                None => return Err((request, completion, BlockError::Enomem)),
            }
        };
        if plan.write {
            let bounce = dma.as_ref().map(|dma| dma.data_va() as *mut u8).unwrap_or(core::ptr::null_mut());
            if bounce.is_null() { return Err((request, completion, BlockError::Eio)); }
            // SAFETY: this command-private data run is not in an SQ entry yet; plan bounded len to its allocation.
            unsafe { for (offset, byte) in request.buffer[..plan.len].iter().enumerate() { core::ptr::write_volatile(bounce.add(offset), *byte); } }
            pmm::dma::clean_to_device(bounce as u64, plan.len);
        }
        let mut ctrl = self.ctrl.lock_bh::<crate::imp::NvmeBh>();
        let mut requests = self.requests.lock_bh::<crate::imp::NvmeBh>();
        if self.unavailable() { return Err((request, completion, BlockError::Eio)); }
        if deferred_head { requests.dispatching = false; }
        if requests.pending.len() >= ctrl.io_capacity() || (!deferred_head && (!requests.deferred.is_empty() || requests.dispatching)) {
            requests.deferred.push(DeferredRequest {
                request, completion, write: plan.write, lba: plan.lba, count: plan.count, len: plan.len,
                queued_ns: wait::now_ns(),
            });
            // Not posted: the queue keeps it. Anything over depth is
            // released after both locks are dropped.
            let over = dma.take().and_then(|unposted| requests.dma_pool.put(unposted, ctrl.io_capacity()));
            drop(requests);
            drop(ctrl);
            drop(over);
            return Ok(());
        }
        let Some(cid) = (0..ctrl.io_capacity() as u16)
            .find(|cid| !requests.pending.iter().any(|request| request.cid == *cid)) else {
            return Err((request, completion, BlockError::Eio));
        };
        let posted = if let Some(dma) = dma.as_ref() {
            ctrl.rw_submit(cid, dma, plan.write, plan.lba, plan.count - 1)
        } else {
            ctrl.flush_submit(cid)
        };
        if !posted { return Err((request, completion, BlockError::Eio)); }
        // The controller lock stays held from doorbell publication through this
        // insertion. CQ draining takes this same lock first, so a fast CQE can
        // never be retired before its CID owns this canonical record.
        let deadline_ns = wait::now_ns().saturating_add(wait::IO_TIMEOUT_NS);
        requests.pending.push(PendingRequest {
            cid, dma: dma.take(), request, completion, write: plan.write, len: plan.len,
            deadline_ns, abort_started: false,
        });
        Ok(())
    }

    fn submit_rw(&self, mut request: BlockRequest, completion: BlockCompletion) {
        let len = match (request.len_blocks as usize).checked_mul(self.blk_size as usize) {
            Some(len) if request.len_blocks != 0 => len,
            _ => { completion(request, Err(BlockError::Einval)); return; }
        };
        if request.op == BlockOp::Read {
            if request.buffer.len() < len { request.buffer.resize(len, 0); }
        } else if request.buffer.len() < len {
            completion(request, Err(BlockError::Einval));
            return;
        }
        let per_command = self.chunk_bytes() / self.blk_size as usize;
        if per_command == 0 { completion(request, Err(BlockError::Eio)); return; }
        let total = request.len_blocks as usize;
        let chunks = total.div_ceil(per_command);
        let aggregate = Arc::new(Aggregate::new(request, completion, chunks));
        let (write, base, ioprio, polled) = {
            let state = aggregate.state.lock_bh::<crate::imp::NvmeBh>();
            (state.request.op == BlockOp::Write, state.request.start_block, state.request.ioprio, state.request.polled)
        };
        for index in 0..chunks {
            let block_offset = index * per_command;
            let count = core::cmp::min(per_command, total - block_offset);
            let byte_offset = block_offset * self.blk_size as usize;
            let bytes = count * self.blk_size as usize;
            let mut child = if write {
                let data = aggregate.state.lock_bh::<crate::imp::NvmeBh>().request.buffer[byte_offset..byte_offset + bytes].to_vec();
                BlockRequest::new_write(base + block_offset as u64, count as u32, data)
            } else {
                BlockRequest::new_read(base + block_offset as u64, count as u32, self.blk_size)
            };
            child.ioprio = ioprio;
            child.polled = polled;
            let plan = Plan { write, lba: child.start_block, count: count as u16, len: bytes };
            let owner = aggregate.clone();
            let child_completion: BlockCompletion = alloc::boxed::Box::new(move |child, result| owner.finish_child(child, result, byte_offset));
            if let Err((child, child_completion, error)) = self.enqueue_or_post(child, child_completion, plan, false) {
                child_completion(child, Err(error));
            }
        }
    }

    fn start_deferred_requests(&self) {
        loop {
            let deferred = {
                let ctrl = self.ctrl.lock_bh::<crate::imp::NvmeBh>();
                let mut requests = self.requests.lock_bh::<crate::imp::NvmeBh>();
                if requests.deferred.is_empty() { return; }
                if requests.pending.len() >= ctrl.io_capacity() { return; }
                let now = wait::now_ns();
                let waiting: Vec<block::elevator::Waiting> = requests.deferred.iter()
                    .map(|request| block::elevator::Waiting { ioprio: request.request.ioprio, queued_ns: request.queued_ns,
                                              hiprio: request.request.flags.is_hiprio() })
                    .collect();
                let Some(index) = block::elevator::select(&waiting, now, block::elevator::PRIO_AGING_EXPIRE_NS) else { return; };
                requests.dispatching = true;
                requests.deferred.remove(index)
            };
            let plan = Plan { write: deferred.write, lba: deferred.lba, count: deferred.count, len: deferred.len };
            if let Err((request, completion, error)) = self.enqueue_or_post(deferred.request, deferred.completion, plan, true) {
                self.requests.lock_bh::<crate::imp::NvmeBh>().dispatching = false;
                completion(request, Err(error));
            }
        }
    }

    /// The retired command, its status, and the queue depth its DMA is
    /// retained against.
    fn take_completed(&self) -> Result<Option<(PendingRequest, u16, usize)>, ()> {
        let mut ctrl = self.ctrl.lock_bh::<crate::imp::NvmeBh>();
        if self.unavailable() { return Ok(None); }
        let Some(cqe) = ctrl.reap_io() else { return Ok(None); };
        let (cq_pa, cq_head, cq_phase) = ctrl.io_cq_cursor();
        self.irq.configure_cq(cq_pa, cq_head, cq_phase);
        let mut requests = self.requests.lock_bh::<crate::imp::NvmeBh>();
        let Some(index) = requests.pending.iter().position(|request| request.cid == cqe.cid) else { return Err(()); };
        Ok(Some((requests.pending.remove(index), cqe.status, ctrl.io_capacity())))
    }

    fn deliver_completed(&self, mut pending: PendingRequest, status: u16, depth: usize) {
        let result = if status != 0 || self.unavailable() {
            Err(BlockError::Eio)
        } else if !pending.write && pending.len != 0 {
            let Some(dma) = pending.dma.as_ref() else { return (pending.completion)(pending.request, Err(BlockError::Eio)); };
            if pending.request.buffer.len() < pending.len { Err(BlockError::Eio) } else {
                let bounce = dma.data_va() as *const u8;
                pmm::dma::invalidate_from_device(bounce as u64, pending.len);
                // SAFETY: the CID-matched CQE retired this command; request buffer and private run are length-checked.
                unsafe { for (offset, byte) in pending.request.buffer[..pending.len].iter_mut().enumerate() { *byte = core::ptr::read_volatile(bounce.add(offset)); } }
                Ok(())
            }
        } else {
            Ok(())
        };
        // The CQE retired the command, so the controller is done with its
        // DMA: retire it to the queue. Only a full pool releases, after the
        // queue lock is dropped.
        if let Some(dma) = pending.dma.take() {
            let over = self.requests.lock_bh::<crate::imp::NvmeBh>().dma_pool.put(dma, depth);
            drop(over);
        }
        (pending.completion)(pending.request, result);
    }

    pub(super) fn fail_owned_requests(&self) {
        let (pending, deferred, retained) = {
            let mut requests = self.requests.lock_bh::<crate::imp::NvmeBh>();
            (core::mem::take(&mut requests.pending), core::mem::take(&mut requests.deferred),
             requests.dma_pool.take_all())
        };
        // Retained command DMA belongs to no command; release it with the queue.
        drop(retained);
        for pending in pending { (pending.completion)(pending.request, Err(BlockError::Eio)); }
        for deferred in deferred { (deferred.completion)(deferred.request, Err(BlockError::Eio)); }
    }

    /// Whether the canonical CID owner has crossed its asynchronous deadline.
    /// # C: O(in-flight commands)
    pub(super) fn has_expired_async_request(&self, now_ns: u64) -> bool {
        self.requests.lock_bh::<crate::imp::NvmeBh>().has_expired_pending(now_ns)
    }

    /// Timeout-worker decision after a completion poll. It marks a first
    /// expiry before the Admin Abort is posted, so duplicate workers cannot
    /// publish two aborts for one CID.
    /// # C: O(in-flight commands)
    pub(super) fn timeout_action(&self, now_ns: u64) -> Option<TimeoutAction> {
        self.requests.lock_bh::<crate::imp::NvmeBh>().timeout_action(now_ns)
    }

    /// Submit an Admin Abort only while the CID remains canonically owned.
    /// The controller lock excludes CQ retirement between that recheck and
    /// doorbell publication; completion holds the same lock before dropping
    /// the owner.
    /// # C: O(one bounded admin command)
    pub(super) fn abort_owned_request(&self, cid: u16) -> bool {
        let mut ctrl = self.ctrl.lock_bh::<crate::imp::NvmeBh>();
        if self.unavailable() { return true; }
        if !self.requests.lock_bh::<crate::imp::NvmeBh>().abort_owner_still_live(cid) { return true; }
        ctrl.abort_io(cid)
    }

    /// Drain every CQE that the hard IRQ made visible. # C: O(completions)
    pub(crate) fn completion_bottom_half(&self) {
        if !self.irq.take_wake() { return; }
        self.drain_completions();
    }

    /// Timeout recovery first polls the CQ before treating a request as lost.
    /// # C: O(completions)
    pub(super) fn poll_completions(&self) { self.drain_completions(); }

    fn drain_completions(&self) {
        loop {
            match self.take_completed() {
                Ok(Some((pending, status, depth))) => {
                    self.deliver_completed(pending, status, depth);
                    self.start_deferred_requests();
                }
                Ok(None) => return,
                Err(()) => {
                    self.recover_terminal_failure();
                    return;
                }
            }
        }
    }

    fn submit_one_sync(&self, request: BlockRequest) -> KResult<BlockRequest> {
        let state = Arc::new(SyncResult::new());
        let completion_state = state.clone();
        self.submit(request, alloc::boxed::Box::new(move |request, result| {
            *completion_state.result.lock_bh::<crate::imp::NvmeBh>() = Some((request, result));
            completion_state.done.store(true, Ordering::Release);
            completion_state.waiters.wake_all();
        }));
        let deadline = wait::now_ns().saturating_add(wait::IO_TIMEOUT_NS);
        while !state.done.load(Ordering::Acquire) {
            if self.unavailable() {
                return Err(BlockError::Eio);
            }
            if crate::lifecycle::deadline_expired(state.done.load(Ordering::Acquire), wait::now_ns(), deadline) {
                self.mark_recovery_required();
                return Err(BlockError::Eio);
            }
            if !wait::poll_enabled(|| state.done.load(Ordering::Acquire), deadline) {
                wait::park_checked(&state.waiters, deadline, || state.done.load(Ordering::Acquire));
            }
        }
        let Some((request, result)) = state.result.lock_bh::<crate::imp::NvmeBh>().take() else { return Err(BlockError::Eio); };
        result.map(|()| request)
    }
}

impl BlockDevice for NvmeBlk {
    fn block_size(&self) -> u32 { self.blk_size }


    /// The topology, carrying a VOLATILE WRITE CACHE as a queue fact.
    ///
    /// Publishing it is what lets a filesystem above fence its commit record:
    /// the layer that sequences durability promises reads this, and a device
    /// that stayed silent would have every barrier above it optimised away — an
    /// `fsync` returning with the data still in the drive's cache. Said
    /// derived from Identify Controller's VWC bit. Forced unit access is not
    /// claimed, because no request here
    /// carries it — that promise is kept by a flush after the write.
    /// # C: O(1)
    fn queue_limits(&self) -> KResult<block::QueueLimits> {
        let mut limits = block::QueueLimits::for_logical_block_size(self.blk_size)?;
        if self.write_cache { limits = limits.with_features(block::QueueFeatures::WRITE_CACHE); }
        Ok(limits)
    }
    fn capacity_blocks(&self) -> u64 { self.capacity }

    fn submit(&self, request: BlockRequest, completion: BlockCompletion) {
        match request.op {
            BlockOp::Read | BlockOp::Write => self.submit_rw(request, completion),
            BlockOp::Flush => {
                let plan = Plan { write: false, lba: 0, count: 0, len: 0 };
                if let Err((request, completion, error)) = self.enqueue_or_post(request, completion, plan, false) {
                    completion(request, Err(error));
                }
            }
            BlockOp::Discard | BlockOp::WriteZeroes { .. } => completion(request, Err(BlockError::Eopnotsupp)),
        }
    }

    fn submit_sync(&self, req: &mut BlockRequest) -> KResult<()> {
        let request = core::mem::take(req);
        let request = self.submit_one_sync(request)?;
        *req = request;
        Ok(())
    }

    fn flush(&self) -> KResult<()> {
        let mut request = BlockRequest::new_flush();
        self.submit_sync(&mut request)
    }
}
