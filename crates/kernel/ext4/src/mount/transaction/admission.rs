//! Start and extend before progress-dependent locks; commit only without handles.
use alloc::{collections::BTreeSet, sync::Arc};
use core::marker::PhantomData;
use crate::mount::{Mount, MountError, MountState};
use super::{JournalCredits, JournalScope, JournalReservation};
use super::handle::MountRef;

struct Gate<'a>(&'a Mount);
impl Drop for Gate<'_> { fn drop(&mut self) { self.0.txn_release(); } }
struct Admitted { outer: bool, depth: usize, batched: bool }

impl Mount {
    fn journal_slots(&self, credits: JournalCredits) -> Result<u32, MountError> {
        if !self.has_data_journal() { return Ok(0); }
        self.journal_format.as_ref().ok_or(MountError::UnsupportedFeature)?
            .transaction_blocks(credits.metadata, credits.revokes)
    }
    /// Whether one request fits an empty running transaction. # C: O(1)
    pub(crate) fn journal_request_fits(&self, credits: JournalCredits) -> Result<bool, MountError> {
        Ok(!self.has_data_journal() || self.journal_slots(credits)? <= self.journal_capacity()?.div_ceil(2))
    }
    /// Detached completion can land in a different transaction and reserves its own overhead.
    /// # C: O(1)
    pub(crate) fn journal_request_pair_fits(&self, preparation: JournalCredits, completion: JournalCredits)
        -> Result<bool, MountError>
    {
        if !self.has_data_journal() { return Ok(true); }
        let capacity = self.journal_capacity()?;
        Ok(self.journal_slots(preparation)? <= capacity.div_ceil(2)
            && self.journal_slots(completion)? <= capacity / 2)
    }
    /// Recovery is exclusive and pins one anchor slot until its redo is durable.
    /// Reserve the largest grant that fits if every dirtied home is later revoked.
    /// # C: O(log journal blocks)
    fn recovery_credits(&self, header: &crate::jbd2::JournalSuperblock) -> Result<JournalCredits, MountError> {
        let capacity = self.journal_capacity()?.min(header.full_log_end().saturating_sub(header.first)).saturating_sub(1);
        let bit64 = header.feature_incompat & crate::jbd2::superblock::JBD2_INCOMPAT_64BIT != 0;
        let mut low = 0usize;
        let mut high = capacity as usize;
        while low < high {
            let mid = low + (high - low).div_ceil(2);
            let retained = crate::jbd2::emit::transaction_block_count_with_revokes_for(mid, mid,
                header.block_size as usize, bit64, header.checksum_mode()).map_err(|_| MountError::NoSpace)?;
            if retained <= capacity as usize && self.journal_slots(JournalCredits::new(mid, mid))? <= capacity { low = mid; }
            else { high = mid - 1; }
        }
        Ok(JournalCredits::new(low, low))
    }
    /// Admit the exclusive publisher's own update after draining older work.
    /// No wait is possible under the seal. Detached reservations retain priority.
    /// # C: O(log active contexts)
    pub(crate) fn begin_sealed_journal(&self, credits: JournalCredits) -> Result<JournalScope<'_>, MountError> {
        let context = crate::mount::ctx_id();
        let credits = self.effective_credits(credits);
        let mut state = self.state.lock();
        debug_assert!(state.sealing_handles && state.handles.is_empty());
        if !self.fits_journal(&state, credits, 0)? { return Err(MountError::NoSpace); }
        state.running_buffers.get_or_insert_with(BTreeSet::new);
        state.ensure_running_generation();
        state.handles.grant(context, credits);
        Ok(JournalScope { mount: MountRef::Borrowed(self), context, depth: 1, outer: true,
            batched: state.batch, active: true, same_context: PhantomData })
    }
    fn effective_credits(&self, credits: JournalCredits) -> JournalCredits {
        if self.has_data_journal() { credits } else { JournalCredits::ZERO }
    }
    fn journal_capacity(&self) -> Result<u32, MountError> {
        Ok(self.journal_format.as_ref().ok_or(MountError::UnsupportedFeature)?.usable_blocks())
    }
    fn projected_journal_slots(&self, state: &MountState, extra: JournalCredits, reservation: u32)
        -> Result<u32, MountError>
    {
        let used = JournalCredits::new(state.running_buffers.as_ref().map_or(0, BTreeSet::len),
            state.running_forgets.revoke_count());
        let current = used.checked_add(state.handles.demand())?.checked_add(extra)?;
        self.journal_slots(current)?.checked_add(state.handles.reservations())
            .and_then(|slots| slots.checked_add(reservation)).ok_or(MountError::NoSpace)
    }
    fn fits_journal(&self, state: &MountState, extra: JournalCredits, reservation: u32) -> Result<bool, MountError> {
        if !self.has_data_journal() { return Ok(true); }
        Ok(self.projected_journal_slots(state, extra, reservation)?
            <= self.journal_capacity()?.saturating_sub(state.journal_used))
    }
    /// Wake the committer while there is still room for concurrent writers.
    /// A journal-less mount uses its existing metadata cache budget as its watermark.
    /// # C: O(1); # Sleeps: no
    pub(in crate::mount) fn request_batch_writeback(&self) {
        let mut wake = false;
        {
            let state = self.state.lock();
            let homes = state.running_buffers.as_ref().map_or(0, BTreeSet::len);
            let pressure = if self.has_data_journal() {
                let capacity = self.journal_capacity().expect("mounted journal geometry");
                let used = self.journal_slots(JournalCredits::new(homes, state.running_forgets.revoke_count()))
                    .unwrap_or(capacity);
                used != 0 && used >= capacity.saturating_sub(state.journal_used).div_ceil(2)
            } else { homes >= crate::mount::core::metadata::META_CACHE_MAX_BLOCKS / 2 };
            if pressure { wake = !self.batch_full.swap(true, core::sync::atomic::Ordering::AcqRel); }
        }
        if wake { block::pagecache::wake_flusher(); }
    }
    fn admit_journal(&self, credits: JournalCredits, reserved_slots: u32, recovery: bool) -> Result<Admitted, MountError> {
        let context = crate::mount::ctx_id();
        loop {
            self.txn_acquire();
            let gate = Gate(self);
            self.check_journal_writable()?;
            let mut state = self.state.lock();
            if state.handles.contains_key(&context) {
                if reserved_slots != 0 { return Err(MountError::BadBlock); }
                let depth = state.handles.retain(context);
                return Ok(Admitted { outer: false, depth, batched: state.batch });
            }
            if self.has_data_journal() {
                let capacity = self.journal_capacity()?;
                let slots = self.journal_slots(credits)?;
                // A completion can need a mapping or quota lock held by a new
                // updater. Keep room for one maximum live request at all times.
                let max_live = if recovery { capacity } else { capacity.div_ceil(2) };
                if slots > max_live || reserved_slots > capacity / 2 { return Err(MountError::NoSpace); }
                if state.handles.reservations() > capacity / 2 - reserved_slots {
                    drop(state); drop(gate);
                    // SAFETY: submission holds no active handle and waits for an independent completion.
                    unsafe { sched::live::wait_event_uninterruptible(&self.batch_wait, ||
                        self.state.lock().handles.reservations() <= capacity / 2 - reserved_slots
                            || self.journal_aborted.load(core::sync::atomic::Ordering::Acquire)); }
                    continue;
                }
            }
            if state.sealing_handles {
                drop(state); drop(gate);
                // SAFETY: start waits without any handle or transaction gate.
                unsafe { sched::live::wait_event_uninterruptible(&self.batch_wait, ||
                    !self.state.lock().sealing_handles || self.journal_aborted.load(core::sync::atomic::Ordering::Acquire)); }
                continue;
            }
            if self.fits_journal(&state, credits, reserved_slots)? {
                if state.running_buffers.is_none() { state.running_buffers = Some(BTreeSet::new()); }
                state.ensure_running_generation();
                state.handles.reserve(reserved_slots)?;
                state.handles.grant(context, credits);
                return Ok(Admitted { outer: true, depth: 1, batched: state.batch });
            }
            let reserved = state.handles.reservations();
            let progress = !state.handles.is_empty() || !state.pending_checkpoints.is_empty()
                || state.running_buffers.as_ref().is_some_and(|buffers| !buffers.is_empty())
                || !state.running_forgets.is_empty();
            drop(state); drop(gate);
            if progress {
                if self.txn_owner.load(core::sync::atomic::Ordering::Acquire) == context
                    || self.commit_owner.load(core::sync::atomic::Ordering::Acquire) == context {
                    return Err(MountError::NoSpace);
                }
                self.commit_batch()?;
            }
            else {
                // SAFETY: detached work owns capacity and wakes on activation/drop; no caller lock spans admission.
                unsafe { sched::live::wait_event_uninterruptible(&self.batch_wait, ||
                    self.state.lock().handles.reservations() != reserved
                        || self.journal_aborted.load(core::sync::atomic::Ordering::Acquire)); }
            }
        }
    }
    /// Admit a complete operation before mapping/page/allocation locks.
    /// # C: O(log active)+required commit/checkpoint; # Ctx: process; # Sleeps: yes
    pub(crate) fn begin_journal(&self, credits: JournalCredits) -> Result<JournalScope<'_>, MountError> {
        self.begin_journal_scope(credits, false)
    }
    /// # C: O(log journal capacity)
    pub(crate) fn begin_recovery_journal(&self, header: &crate::jbd2::JournalSuperblock) -> Result<JournalScope<'_>, MountError> {
        self.begin_journal_scope(self.recovery_credits(header)?, true)
    }
    fn begin_journal_scope(&self, credits: JournalCredits, recovery: bool) -> Result<JournalScope<'_>, MountError> {
        let admitted = self.admit_journal(self.effective_credits(credits), 0, recovery)?;
        Ok(JournalScope { mount: MountRef::Borrowed(self), context: crate::mount::ctx_id(),
            depth: admitted.depth, outer: admitted.outer, batched: admitted.batched,
            active: true, same_context: PhantomData })
    }
    /// Atomically admit preparation and its independently owned completion capacity.
    /// # C: O(log active)+required commit/checkpoint; # Ctx: process; # Sleeps: yes
    pub(crate) fn begin_journal_reserved(self: &Arc<Self>, preparation: JournalCredits, completion: JournalCredits)
        -> Result<(JournalScope<'static>, JournalReservation), MountError>
    {
        let completion = self.effective_credits(completion);
        let slots = self.journal_slots(completion)?;
        let admitted = self.admit_journal(self.effective_credits(preparation), slots, false)?;
        let scope = JournalScope { mount: MountRef::Owned(self.clone()), context: crate::mount::ctx_id(),
            depth: admitted.depth, outer: admitted.outer, batched: admitted.batched,
            active: true, same_context: PhantomData };
        Ok((scope, JournalReservation { mount: Some(self.clone()), credits: completion, slots }))
    }
    pub(super) fn activate_journal_reservation(&self, credits: JournalCredits, slots: u32)
        -> Result<(bool, usize, bool), MountError>
    {
        self.txn_acquire();
        let _gate = Gate(self);
        self.check_journal_writable()?;
        let mut state = self.state.lock();
        if state.running_buffers.is_none() { state.running_buffers = Some(BTreeSet::new()); }
        state.ensure_running_generation();
        let (outer, depth) = state.handles.activate(crate::mount::ctx_id(), credits, slots);
        let batch = state.batch;
        drop(state);
        self.batch_wait.wake_all();
        Ok((outer, depth, batch))
    }
    /// Nonblocking grant extension. False requires explicit unlock/stop/restart.
    /// # C: O(log active); # Sleeps: no
    pub(crate) fn try_extend_journal(&self, extra: JournalCredits) -> Result<bool, MountError> {
        self.check_journal_writable()?;
        let extra = self.effective_credits(extra);
        let mut state = self.state.lock();
        if state.sealing_handles || !self.fits_journal(&state, extra, 0)? { return Ok(false); }
        state.handles.extend(crate::mount::ctx_id(), extra)?;
        Ok(true)
    }
}
