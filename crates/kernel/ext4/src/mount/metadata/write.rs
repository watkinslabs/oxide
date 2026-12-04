use alloc::vec::Vec;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use crate::mount::{MetadataBuffer, Mount, MountError};
use crate::jbd2::StagedBlock;

pub(crate) struct MetadataWriteGuard {
    owner: Arc<MetadataBuffer>,
}

impl MetadataBuffer {
    pub(super) fn write_lock(self: Arc<Self>, id: u64) -> MetadataWriteGuard {
        if self.write_owner.load(Ordering::Acquire) == id {
            self.write_depth.fetch_add(1, Ordering::Relaxed);
        } else if self.write_owner.compare_exchange(0, id, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            self.write_depth.store(1, Ordering::Release);
        } else {
            // SAFETY: this waiter owns no metadata writer; release publishes
            // owner=0 before waking all contenders to retry the predicate.
            let _ = unsafe { sched::live::wait_event_uninterruptible(&self.write_wait, || {
                if self.write_owner.load(Ordering::Acquire) == id {
                    self.write_depth.fetch_add(1, Ordering::Relaxed);
                    true
                } else if self.write_owner.compare_exchange(0, id, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                    self.write_depth.store(1, Ordering::Release);
                    true
                } else { false }
            }) };
        }
        MetadataWriteGuard { owner: self }
    }
}

impl Drop for MetadataWriteGuard {
    fn drop(&mut self) {
        if self.owner.write_depth.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.owner.write_owner.store(0, Ordering::Release);
            self.owner.write_wait.wake_all();
        }
    }
}

impl Mount {
    /// Retain canonical writer identities for a contiguous physical range.
    /// # C: O(count log cached buffers), waiting only outside the state lock
    pub(crate) fn metadata_write_guards(&self, first: u64, count: u64) -> Vec<MetadataWriteGuard> {
        let id = crate::mount::core::ctx_id();
        let owners: Vec<Arc<MetadataBuffer>> = {
            let mut s = self.state.lock();
            (0..count).map(|i| {
                Arc::clone(&s.metadata_buffers.entry(first + i).or_default().buffer)
            }).collect()
        };
        owners.into_iter().map(|owner| owner.write_lock(id)).collect()
    }

    pub(crate) fn metadata_write_guards_for_lbas(&self, lbas: &[u64]) -> Vec<MetadataWriteGuard> {
        let id = crate::mount::core::ctx_id();
        let owners: Vec<Arc<MetadataBuffer>> = {
            let mut s = self.state.lock();
            lbas.iter().map(|lba| {
                Arc::clone(&s.metadata_buffers.entry(*lba).or_default().buffer)
            }).collect()
        };
        owners.into_iter().map(|owner| owner.write_lock(id)).collect()
    }

    /// Modify single-block ranges from their current canonical images and
    /// publish their complete set once. Overlapping ranges compose in order.
    /// # C: O(N log N + touched blocks * block_size)
    pub(crate) fn metadata_modify_ranges(&self, ranges: &[(u64, usize)],
        modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>) -> Result<(), MountError>
    {
        self.metadata_modify_ranges_seeded(ranges, &[], modify)
    }

    /// Prepare canonical ranges, then admit publication without sleeping.
    /// A veto drops unpublished bytes so a caller can release locks and wait
    /// on its actual contested resource before trying admission again.
    /// # C: O(N log N + touched blocks * block_size)
    pub(crate) fn metadata_modify_ranges_if(&self, ranges: &[(u64, usize)],
        modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>, admit: impl Fn() -> bool) -> Result<bool, MountError>
    {
        self.metadata_modify_ranges_seeded_if(ranges, &[], modify, || admit().then_some(&[]))
    }

    /// Full-block replacements already protected by their caller's group or
    /// descriptor owner need no old-image read. Other blocks use canonical bytes.
    /// # C: O(N log N + touched blocks * block_size)
    pub(crate) fn metadata_modify_ranges_seeded(&self, ranges: &[(u64, usize)], seeds: &[(u64, &[u8])],
        modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>) -> Result<(), MountError>
    {
        self.metadata_modify_ranges_seeded_bounded(ranges, seeds, self.sb.blocks_count(), modify)
    }

    /// Resize-only publication after device-capacity preflight. `limit` is the
    /// transaction's already-validated target geometry, not retained state. # C: O(N log N)
    pub(crate) fn metadata_modify_ranges_seeded_bounded(&self, ranges: &[(u64, usize)],
        seeds: &[(u64, &[u8])], limit: u64,
        modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>) -> Result<(), MountError>
    {
        self.metadata_modify_ranges_seeded_bounded_with_gdt_if(ranges, seeds, limit, None, modify,
            || Some(&[])).map(|_| ())
    }

    /// Resize publication makes descriptor length visible under the same state
    /// lock as the metadata buffers carrying the new group. # C: O(N log N)
    pub(crate) fn metadata_modify_ranges_seeded_resize(&self, ranges: &[(u64, usize)],
        seeds: &[(u64, &[u8])], limit: u64, gdt_len: usize,
        modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>) -> Result<(), MountError>
    {
        self.metadata_modify_ranges_seeded_bounded_with_gdt_if(ranges, seeds, limit, Some(gdt_len), modify,
            || Some(&[])).map(|_| ())
    }

    /// # C: O(ranges log ranges + distinct block I/O)
    pub(crate) fn metadata_modify_ranges_seeded_if<'a>(&self, ranges: &[(u64, usize)], seeds: &[(u64, &[u8])],
        modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>, admit: impl Fn() -> Option<&'a [u64]>) -> Result<bool, MountError>
    {
        self.metadata_modify_ranges_seeded_bounded_with_gdt_if(ranges, seeds, self.sb.blocks_count(), None,
            modify, admit)
    }

    pub(crate) fn metadata_modify_ranges_seeded_bounded_if<'a>(&self,
        ranges: &[(u64, usize)], seeds: &[(u64, &[u8])], limit: u64,
        modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>,
        admit: impl Fn() -> Option<&'a [u64]>) -> Result<bool, MountError>
    {
        self.metadata_modify_ranges_seeded_bounded_with_gdt_if(ranges, seeds, limit, None, modify, admit)
    }

    fn metadata_modify_ranges_seeded_bounded_with_gdt_if<'a>(&self, ranges: &[(u64, usize)],
        seeds: &[(u64, &[u8])], limit: u64, gdt_len: Option<usize>,
        modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>,
        admit: impl Fn() -> Option<&'a [u64]>) -> Result<bool, MountError>
    {
        if ranges.is_empty() { return Ok(admit().is_some()); }
        let bs = u64::from(self.sb.block_size);
        let mut lbas = Vec::with_capacity(ranges.len());
        for &(off, len) in ranges {
            let lba = off / bs;
            if len == 0 || lba >= limit || len as u64 > bs - off % bs {
                return Err(MountError::BadBlock);
            }
            lbas.push(lba);
        }
        lbas.sort_unstable();
        lbas.dedup();
        let scope = if self.current_handle() { None }
            else { Some(self.begin_journal(crate::JournalCredits::new(lbas.len(), 0))?) };
        let result = self.prepare_metadata_ranges(ranges, seeds, &lbas, limit, gdt_len, modify, admit);
        match scope { Some(scope) => scope.finish(result), None => result }
    }

    fn prepare_metadata_ranges<'a>(&self, ranges: &[(u64, usize)], seeds: &[(u64, &[u8])], lbas: &[u64], limit: u64,
        gdt_len: Option<usize>,
        mut modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>, admit: impl Fn() -> Option<&'a [u64]>)
        -> Result<bool, MountError>
    {
        let bs = u64::from(self.sb.block_size);
        let _guards = self.metadata_write_guards_for_lbas(lbas);
        let mut staged = Vec::with_capacity(lbas.len());
        for &lba in lbas {
            let data = match seeds.iter().find(|(off, data)| *off / bs == lba && *off % bs == 0 && data.len() as u64 == bs) {
                Some((_, data)) => data.to_vec(),
                None => self.read_metadata_block(lba)?,
            };
            staged.push(StagedBlock { target_lba: lba, data });
        }
        for (index, &(off, len)) in ranges.iter().enumerate() {
            let slot = lbas.binary_search(&(off / bs)).map_err(|_| MountError::BadBlock)?;
            let inner = (off % bs) as usize;
            modify(index, staged[slot].data.get_mut(inner..inner + len).ok_or(MountError::BadBlock)?)?;
            #[cfg(not(target_os = "oxide-kernel"))]
            if self.should_fail_metadata_write_for_tests() { return Err(MountError::BlockIo); }
        }
        let Some(freed) = admit() else { return Ok(false); };
        self.publish_prepared_with_frees_bounded(staged, freed, limit, gdt_len)?;
        Ok(true)
    }

    /// Metadata write: RMWs the affected fs block(s). Inside a
    /// `run_journaled` scope, stages the resulting full-block
    /// payloads in the in-memory running_buffers buffer (later reads from
    /// the same LBA see the new bytes); the scope close commits
    /// all running_buffers blocks as one JBD2 transaction. Outside any
    /// scope, commits immediately as its own transaction.
    /// # C: O(N affected fs blocks) RMW + (in-scope: O(1) stage / out-of-scope: 1 journal txn)
    pub fn metadata_write(&self, byte_off: u64, data: &[u8]) -> Result<(), MountError> {
        #[cfg(not(target_os = "oxide-kernel"))]
        if self.should_fail_metadata_write_for_tests() { return Err(MountError::BlockIo); }
        if data.is_empty() { return Ok(()); }
        let bs = u64::from(self.sb.block_size);
        let end = byte_off.checked_add(data.len() as u64).ok_or(MountError::BadBlock)?;
        let first = byte_off / bs;
        let count = end.div_ceil(bs) - first;
        if !self.current_handle() {
            return self.run_journaled(crate::JournalCredits::new(count as usize, 0), |mount|
                mount.metadata_write_inner(byte_off, data, first, count));
        }
        self.metadata_write_inner(byte_off, data, first, count)
    }

    fn metadata_write_inner(&self, byte_off: u64, data: &[u8], first: u64, count: u64) -> Result<(), MountError> {
        let bs = u64::from(self.sb.block_size);
        let _guards = self.metadata_write_guards(first, count);
        let mut staged = Vec::with_capacity(count as usize);
        let mut copied = 0;
        for lba in first..first + count {
            let inner = if lba == first { (byte_off % bs) as usize } else { 0 };
            let len = (bs as usize - inner).min(data.len() - copied);
            let source = &data[copied..copied + len];
            let bytes = if len == bs as usize {
                source.to_vec()
            } else {
                let mut bytes = self.read_metadata_block(lba)?;
                bytes[inner..inner + len].copy_from_slice(source);
                bytes
            };
            staged.push(StagedBlock { target_lba: lba, data: bytes });
            copied += len;
        }
        self.publish_prepared_metadata(staged)
    }

    /// All affected buffers are write-owned and fully prepared. A reader sees
    /// this mutation's complete set of metadata blocks at one publication.
    pub(crate) fn publish_prepared_metadata(&self, staged: Vec<StagedBlock>) -> Result<(), MountError> {
        self.publish_prepared_with_frees(staged, &[])
    }

    fn publish_prepared_with_frees(&self, staged: Vec<StagedBlock>, freed: &[u64]) -> Result<(), MountError> {
        self.publish_prepared_with_frees_bounded(staged, freed, self.sb.blocks_count(), None)
    }

    fn publish_prepared_with_frees_bounded(&self, staged: Vec<StagedBlock>, freed: &[u64], limit: u64,
        gdt_len: Option<usize>)
        -> Result<(), MountError>
    {
        let bs = self.sb.block_size as usize;
        if staged.iter().any(|block| block.target_lba >= limit || block.data.len() != bs) {
            return Err(MountError::BadBlock);
        }
        let journal = self.has_data_journal();
        let kind = if !journal || freed.is_empty() { None }
            else if self.behaviour().data.journals_data() { Some(crate::mount::JournalForget::Forget) }
            else { Some(crate::mount::JournalForget::Revoke) };
        let mut s = self.state.lock();
        let dirty = s.running_buffers.as_ref().ok_or(MountError::BadBlock)?;
        if journal {
            // Producers prepare one image per distinct home before publication.
            let fresh = staged.iter().filter(|block| !dirty.contains(&block.target_lba)).count();
            let revokes = if kind == Some(crate::mount::JournalForget::Revoke) {
                freed.iter().filter(|lba| s.needs_new_revoke(**lba)).count()
            } else { 0 };
            s.handles.consume(crate::mount::ctx_id(), crate::JournalCredits::new(fresh, revokes))?;
        }
        s.ensure_running_generation();
        s.metadata_epoch = s.metadata_epoch.wrapping_add(1);
        if let Some(len) = gdt_len { s.gdt_len = len; }
        for block in staged {
            s.running_forgets.cancel(block.target_lba);
            s.running_buffers.as_mut().unwrap().insert(block.target_lba);
            super::cache::publish_metadata(&mut s, block.target_lba, Arc::new(block.data));
        }
        let released = s.record_freed_metadata(freed, kind);
        if journal && released != 0 {
            // Removing running homes releases their slots back to the freeing
            // handle. Checkpoint-only homes never belonged to this transaction.
            s.handles.extend(crate::mount::ctx_id(), crate::JournalCredits::new(released, 0))
                .expect("released running metadata was already admitted");
        }
        Ok(())
    }
}
