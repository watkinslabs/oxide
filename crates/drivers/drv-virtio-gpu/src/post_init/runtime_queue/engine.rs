//! In-flight commands of one virtqueue (the reference driver's vbufs): each
//! submitted command holds a DMA slot until the device answers it, and its
//! answer runs that command's completion. Several commands are in flight at
//! once; a fenced one completes when the device answers it, without holding
//! up the commands behind it. A release barrier completes once every command
//! submitted before it was answered.

use alloc::{collections::VecDeque, vec::Vec};

use super::cmd::RuntimeCmd;
use super::ring::Pending;
use super::slots::Slots;
use crate::post_init::runtime_submit::{self as wire, PayloadRun, SlotSubmitError};

/// Which virtqueue an engine drives.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum QueueKind { Ctrl, Cursor }

struct InFlight { head: u16, slot: usize, seq: u64, cmd: RuntimeCmd, run: Option<PayloadRun> }

/// DMA a stopped engine could not prove unreachable; freed after a
/// confirmed device reset, leaked otherwise.
#[derive(Default)]
pub(super) struct Orphans {
    pub(super) pages: Vec<drm::dumb::GuestPages>,
    pub(super) runs: Vec<PayloadRun>,
    pub(super) slots: Vec<Slots>,
}

impl Orphans {
    /// Return everything once the device can no longer reach it. # C: O(n)
    pub(super) fn release(self, reset_confirmed: bool) {
        if !reset_confirmed {
            #[cfg(feature = "debug-boot")]
            if !(self.pages.is_empty() && self.runs.is_empty() && self.slots.is_empty()) {
                klog::write_raw(b"[virtio-gpu] reset unconfirmed; in-flight DMA memory retained\n");
            }
            core::mem::forget(self);
            return;
        }
        drop(self.pages);
        for run in self.runs { run.release(); }
        for slots in self.slots { slots.release(); }
    }
}

/// The ring broke: the device is quiesced.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct Transport;

pub(super) struct Engine {
    kind: QueueKind,
    pub(super) slots: Option<Slots>,
    /// Bit `i` set: slot `i` is free.
    free: u32,
    inflight: Vec<InFlight>,
    /// Barriers waiting for every command with a smaller sequence number.
    barriers: VecDeque<(u64, Pending)>,
    next_seq: u64,
}

impl Engine {
    pub(super) const fn new(kind: QueueKind) -> Self {
        Self { kind, slots: None, free: 0, inflight: Vec::new(), barriers: VecDeque::new(), next_seq: 0 }
    }

    /// Adopt the queue's slot pool (at most 32 slots). # C: O(1)
    pub(super) fn set_slots(&mut self, slots: Slots) {
        let n = slots.count.min(u32::BITS as usize);
        self.free = if n == u32::BITS as usize { u32::MAX } else { (1u32 << n) - 1 };
        self.slots = Some(slots);
    }

    /// Nothing submitted is unanswered and no barrier waits. # C: O(1)
    pub(super) fn idle(&self) -> bool { self.inflight.is_empty() && self.barriers.is_empty() }

    /// The next admitted command can be taken: a slot is free, or there is
    /// no pool and it fails at once. # C: O(1)
    pub(super) fn has_free_slot(&self) -> bool { self.slots.is_none() || self.free != 0 }

    /// Commands the device holds. # C: O(1)
    #[cfg(test)]
    pub(super) fn in_flight(&self) -> usize { self.inflight.len() }

    /// One non-sleeping step: retire answered commands, submit admitted ones
    /// while slots and descriptors last, complete barriers, kick once.
    /// `pop`/`unpop` reach the admission FIFO; `cursor` admits the cursor
    /// command a completed ctrl barrier stands for. # C: O(answered + submitted)
    pub(super) fn pass(&mut self, vq: &mut virtio::VirtioSplitQueue, dma_env: (u64, pci::Bdf),
        mut pop: impl FnMut() -> Option<Pending>, mut unpop: impl FnMut(Pending),
        mut cursor: impl FnMut(RuntimeCmd)) -> Result<(), Transport>
    {
        self.reap(vq)?;
        let submitted = self.submit(vq, dma_env, &mut pop, &mut unpop);
        vq.kick();
        submitted?;
        self.fire_barriers(&mut cursor);
        Ok(())
    }

    fn reap(&mut self, vq: &mut virtio::VirtioSplitQueue) -> Result<(), Transport> {
        while let Some(used) = vq.pop_used().map_err(|_| Transport)? {
            let i = self.inflight.iter().position(|f| f.head == used.head).ok_or(Transport)?;
            let done = self.inflight.swap_remove(i);
            if let Some(f) = done.cmd.fence() { self.signal_earlier(&f.0.fence); }
            if self.kind == QueueKind::Ctrl {
                let va = self.slots.as_ref().ok_or(Transport)?.slot_va(done.slot);
                done.cmd.retire(wire::ctrl_response(va, done.cmd.resp_len()));
            }
            if let Some(run) = done.run { run.release(); }
            self.free |= 1 << done.slot;
        }
        Ok(())
    }

    /// An answered fence completes every earlier fence on its context: a
    /// timeline never shows a later point signaled before an earlier one.
    fn signal_earlier(&self, done: &alloc::sync::Arc<dma_buf::DmaFence>) {
        for f in self.inflight.iter().filter_map(|f| f.cmd.fence()) {
            if f.0.fence.context() == done.context() && done.is_later(&f.0.fence) { f.0.fence.signal(); }
        }
    }

    fn submit(&mut self, vq: &mut virtio::VirtioSplitQueue, dma_env: (u64, pci::Bdf),
        pop: &mut impl FnMut() -> Option<Pending>, unpop: &mut impl FnMut(Pending)) -> Result<(), Transport>
    {
        loop {
            if self.slots.is_some() && self.free == 0 { return Ok(()); }
            let Some(entry) = pop() else { return Ok(()) };
            let cmd = match entry {
                Pending::Cmd(cmd) if cmd.after_ctrl().is_none() => cmd,
                barrier => { self.barriers.push_back((self.next_seq, barrier)); continue; }
            };
            // No slot pool could be allocated: the command fails alone.
            let Some(slots) = self.slots.as_ref() else { cmd.abort(); continue };
            let slot = self.free.trailing_zeros() as usize;
            let (va, dma) = (slots.slot_va(slot), slots.slot_dma(slot));
            let published = match self.kind {
                // SAFETY: `slot` is free (no in-flight command names it) and
                // this engine's worker owns `vq` for the pass.
                QueueKind::Ctrl => unsafe { wire::submit_ctrl_slot(va, dma, dma_env, &cmd, vq) },
                // SAFETY: as above, for a cursor slot of `slots.slot_bytes`.
                QueueKind::Cursor => unsafe { wire::submit_cursor_slot(va, dma, slots.slot_bytes, &cmd, vq) }
                    .map(|head| (head, None)),
            };
            match published {
                Ok((head, run)) => {
                    self.free &= !(1 << slot);
                    self.inflight.push(InFlight { head, slot, seq: self.next_seq, cmd, run });
                    self.next_seq += 1;
                }
                Err(SlotSubmitError::Full) => { unpop(Pending::Cmd(cmd)); return Ok(()); }
                Err(SlotSubmitError::Refused) => cmd.abort(),
                Err(SlotSubmitError::Transport) => { unpop(Pending::Cmd(cmd)); return Err(Transport); }
            }
        }
    }

    fn fire_barriers(&mut self, cursor: &mut impl FnMut(RuntimeCmd)) {
        let oldest = self.inflight.iter().map(|f| f.seq).min().unwrap_or(u64::MAX);
        while self.barriers.front().is_some_and(|(seq, _)| *seq <= oldest) {
            let Some((_, entry)) = self.barriers.pop_front() else { break };
            match entry {
                // Every command that could name these pages was answered.
                Pending::Release(pages) => drop(pages),
                Pending::Cmd(cmd) => if let Some(next) = cmd.after_ctrl() { cursor(next) },
            }
        }
    }

    /// Stop with the device unanswered: every waiter and fence fails now;
    /// the DMA memory commands still name goes to `orphans`. # C: O(n)
    pub(super) fn abandon(&mut self, orphans: &mut Orphans) {
        for f in self.inflight.drain(..) {
            f.cmd.abort();
            orphans.runs.extend(f.run);
        }
        for (_, entry) in self.barriers.drain(..) {
            if let Pending::Release(pages) = entry { orphans.pages.push(pages); }
        }
        orphans.slots.extend(self.slots.take());
        self.free = 0;
    }
}
