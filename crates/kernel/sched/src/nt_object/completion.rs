//! NT I/O completion port: packet queue, remover hand-off and the port's
//! wait signal.
//!
//! A packet posted while removers wait is handed to the most recent waiting
//! remover (removers are served last in, first out); only a packet no
//! remover takes is queued. A woken remover therefore always owns its
//! packet. The port satisfies an ordinary wait while packets are queued,
//! and from its last handle's close until a removal empties the queue.

extern crate alloc;

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
use crate::live::WaitList;
use sync::{Spinlock, TaskList as TaskListClass};

/// One completion notification retained until an NT thread removes it.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtCompletionPacket {
    pub key: u64,
    pub overlapped: u64,
    pub status: u32,
    pub information: u64,
}

/// One waiting remover's claim: a posted packet is handed into it.
pub struct Remover { packet: Spinlock<Option<NtCompletionPacket>, TaskListClass> }

impl Remover {
    fn filled(&self) -> bool { self.packet.lock().is_some() }
}

struct PortState {
    packets: VecDeque<NtCompletionPacket>,
    removers: Vec<Arc<Remover>>,
    /// Threads that have successfully removed a packet from this port.
    associated: Vec<u64>,
}

/// Queue-backed NT completion port. # C: O(1) post, O(N) wake
pub struct NtCompletionPort {
    state: Spinlock<PortState, TaskListClass>,
    /// Queued packets; read under the dispatcher lock by a wait on the port.
    depth: AtomicUsize,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    removers: WaitList,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    blocks: super::WaitBlocks,
    concurrency: u32,
    /// Bumped when the port's last handle closes; a remover that began in
    /// an earlier epoch and holds no packet is abandoned.
    close_epoch: AtomicU64,
    /// Set by the last handle's close, cleared by a removal that leaves the
    /// queue empty: a thread waiting on the port itself is released.
    closed_signal: AtomicBool,
}

/// Why a remover's wait ended.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PortWait { Ready(NtCompletionPacket), Abandoned, TimedOut, Interrupted, Alerted, UserApc }

impl NtCompletionPort {
    pub fn new(concurrency: u32) -> Self {
        Self { state: Spinlock::new(PortState { packets: VecDeque::new(), removers: Vec::new(), associated: Vec::new() }), depth: AtomicUsize::new(0),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            removers: WaitList::new(),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            blocks: super::WaitBlocks::new(),
            concurrency, close_epoch: AtomicU64::new(0), closed_signal: AtomicBool::new(false) }
    }

    /// Hand `packet` to the most recent waiting remover, or queue it. # C: O(1)
    pub fn post(&self, packet: NtCompletionPacket) {
        let handed = {
            let mut state = self.state.lock();
            match state.removers.pop() {
                Some(remover) => { *remover.packet.lock() = Some(packet); true }
                None => { state.packets.push_back(packet); self.depth.fetch_add(1, Ordering::AcqRel); false }
            }
        };
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        if handed { self.removers.wake_all(); } else { self.blocks.wake(); }
        #[cfg(not(any(target_os = "oxide-kernel", test, feature = "hosted")))]
        let _ = handed;
    }

    /// Remove the oldest queued packet. # C: O(1)
    pub fn try_remove(&self) -> Option<NtCompletionPacket> {
        let mut state = self.state.lock();
        let packet = state.packets.pop_front()?;
        self.removed(&state);
        Some(packet)
    }

    /// Remove a queued packet, or register as a waiting remover that the
    /// next post hands its packet to. # C: O(1)
    pub fn begin_remove(&self) -> Result<NtCompletionPacket, Arc<Remover>> {
        let mut state = self.state.lock();
        if let Some(packet) = state.packets.pop_front() { self.removed(&state); return Ok(packet); }
        let remover = Arc::new(Remover { packet: Spinlock::new(None) });
        state.removers.push(Arc::clone(&remover));
        Err(remover)
    }

    /// Withdraw `remover`; a packet handed to it before the withdrawal is
    /// returned, so a claim racing a timeout is never lost. # C: O(N_removers)
    pub fn end_remove(&self, remover: &Arc<Remover>) -> Option<NtCompletionPacket> {
        let mut state = self.state.lock();
        state.removers.retain(|held| !Arc::ptr_eq(held, remover));
        remover.packet.lock().take()
    }

    /// One queued packet left: a queue it empties ends the close signal.
    fn removed(&self, state: &PortState) {
        self.depth.fetch_sub(1, Ordering::AcqRel);
        if state.packets.is_empty() { self.closed_signal.store(false, Ordering::Release); }
    }

    /// Whether an ordinary wait on the port is satisfied: a packet is
    /// queued, or the last handle closed since a removal emptied it. # C: O(1)
    pub fn is_signaled(&self) -> bool { self.depth() != 0 || self.closed_signal.load(Ordering::Acquire) }

    /// Packets queued and not yet removed. # C: O(1)
    pub fn depth(&self) -> usize { self.depth.load(Ordering::Acquire) }

    pub fn concurrency(&self) -> u32 { self.concurrency }

    /// Whether `tid` has successfully removed a packet from this port. # C: O(N)
    pub fn is_thread_associated(&self, tid: u64) -> bool {
        self.state.lock().associated.contains(&tid)
    }

    /// Associate `tid` after a successful packet removal. # C: O(N)
    pub fn associate_thread(&self, tid: u64) {
        let mut state = self.state.lock();
        if !state.associated.contains(&tid) { state.associated.push(tid); }
    }

    /// Wait blocks of the waits naming this port. # C: O(1)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub(crate) fn blocks(&self) -> &super::WaitBlocks { &self.blocks }

    /// Epoch a remover captures before it first looks for a packet. # C: O(1)
    pub fn epoch(&self) -> u64 { self.close_epoch.load(Ordering::Acquire) }

    /// Whether the last handle closed since `epoch`. # C: O(1)
    pub fn abandoned_since(&self, epoch: u64) -> bool { self.epoch() != epoch }

    /// The port's last handle closed: every remover blocked on it is woken
    /// and, holding no packet, reports an abandoned wait; a wait on the port
    /// itself is satisfied. # C: O(N waiters)
    pub fn last_handle_closed(&self) {
        self.closed_signal.store(true, Ordering::Release);
        self.close_epoch.fetch_add(1, Ordering::AcqRel);
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        { self.removers.wake_all(); self.blocks.wake(); }
    }

    /// Sleep until a post hands `remover` a packet, the last handle closes
    /// after `epoch`, an alertable remover (`apc`) finds a user APC, or the
    /// deadline (0: none) expires; withdraws the remover either way.
    /// # Sleeps: yes
    /// # SAFETY: process context holding no lock a poster takes.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait(&self, remover: &Arc<Remover>, epoch: u64, deadline_ns: u64, now: impl Fn() -> u64,
                       apc: Option<&crate::nt_apc::Queue>) -> PortWait {
        let mut alerted = false;
        // SAFETY: forwarded contract; the predicate takes only the remover's
        // own slot lock and the APC queue lock, neither held by a waker.
        let outcome = unsafe { crate::live::wait_event::wait_nt(&self.removers, crate::WaitState::Interruptible, apc.is_some(), deadline_ns, &now, || {
            alerted = apc.is_some_and(|queue| queue.wait_pending(now()));
            remover.filled() || self.abandoned_since(epoch) || alerted
        }) };
        if let Some(packet) = self.end_remove(remover) { return PortWait::Ready(packet); }
        if self.abandoned_since(epoch) { return PortWait::Abandoned; }
        if alerted {
            return if apc.is_some_and(|queue| queue.take_wait_alert()) { PortWait::Alerted } else { PortWait::UserApc };
        }
        match outcome { crate::WaitOutcome::Interrupted => PortWait::Interrupted, _ => PortWait::TimedOut }
    }
}

#[cfg(test)]
#[path = "completion_tests.rs"]
mod tests;
