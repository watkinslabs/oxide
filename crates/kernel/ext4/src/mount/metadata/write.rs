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
    fn metadata_write_guards(&self, first: u64, count: u64) -> Vec<MetadataWriteGuard> {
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

    /// Metadata write: RMWs the affected fs block(s). Inside a
    /// `run_journaled` scope, stages the resulting full-block
    /// payloads in the in-memory shadow buffer (later reads from
    /// the same LBA see the new bytes); the scope close commits
    /// all shadow blocks as one JBD2 transaction. Outside any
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
        let bs = self.sb.block_size as usize;
        if staged.iter().any(|block| block.target_lba >= self.sb.blocks_count() || block.data.len() != bs) {
            return Err(MountError::BadBlock);
        }
        let mut s = self.state.lock();
        if s.shadow.is_some() {
            s.ensure_running_generation();
            s.metadata_epoch = s.metadata_epoch.wrapping_add(1);
            let id = crate::mount::core::ctx_id();
            for block in staged {
                let lba = block.target_lba;
                let record = s.batch && s.handles.get(&id).and_then(|handle| handle.frames.last())
                    .is_some_and(|frame| !frame.contains_key(&lba));
                if record {
                    let prev = s.shadow.as_ref().unwrap().get(&lba).cloned();
                    s.handles.get_mut(&id).unwrap().frames.last_mut().unwrap().insert(lba, prev);
                }
                s.shadow.as_mut().unwrap().insert(lba, block.data);
                if let Some(entry) = s.metadata_buffers.get(&lba) {
                    entry.buffer.transaction_owner.store(id, Ordering::Release);
                }
            }
            return Ok(());
        }
        drop(s);
        self.commit_metadata(staged.clone())?;
        self.cache_committed(&staged);
        Ok(())
    }
}
