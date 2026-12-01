//! Inode-local preallocation owns buddy-reserved ranges and claim leases.
use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use crate::Mount;

pub(crate) struct InodePrealloc {
    pub(crate) logical_start: u32,
    pub(crate) blocks: Vec<u64>,
    pub(crate) used: Vec<AtomicBool>,
    cluster_ratio: u32,
    leases: AtomicU32,
    closed: AtomicBool,
}

pub(crate) struct InodePaLease {
    owner: Arc<InodePrealloc>,
    offset: usize,
    len: usize,
}

impl InodePrealloc {
    /// Retain a normalized in-core reservation. # C: O(blocks)
    pub(crate) fn new(logical_start: u32, blocks: Vec<u64>, cluster_ratio: u32) -> Arc<Self> {
        Arc::new(Self { logical_start, used: (0..blocks.len()).map(|_| AtomicBool::new(false)).collect(),
            blocks, cluster_ratio, leases: AtomicU32::new(0), closed: AtomicBool::new(false) })
    }
    /// Whether a selected allocation context still owns this reservation. # C: O(1)
    pub(super) fn leased(&self) -> bool { self.leases.load(Ordering::Acquire) != 0 }
    /// Close lookup admission; active leases keep their original bitmap mask. # C: O(1)
    pub(super) fn close(&self) { self.closed.store(true, Ordering::Release); }
    /// Snapshot allocated blocks not yet transferred to an extent. # C: O(blocks)
    pub(super) fn unused_blocks(&self) -> Vec<u64> {
        self.blocks.iter().zip(&self.used).filter_map(|(&block, used)|
            (!used.load(Ordering::Acquire)).then_some(block)).collect()
    }
    /// No reservation remains only after every allocated block transfers to an
    /// extent. Closed unused blocks remain owned until reclaim frees them.
    fn inactive(&self) -> bool {
        self.used.iter().all(|used| used.load(Ordering::Acquire))
    }
}

impl InodePaLease {
    /// Borrow only this allocation context's selected physical range. # C: O(1)
    pub(crate) fn blocks(&self) -> &[u64] { &self.owner.blocks[self.offset..self.offset + self.len] }
    /// Retire the complete allocation cluster containing a mapped block.
    /// Remaining blocks are owned by the inode's implied cluster mapping.
    /// # C: O(log selected blocks + cluster blocks)
    pub(crate) fn consume(&self, physical: u64) -> bool {
        if self.blocks().binary_search(&physical).is_err() { return false; }
        let Some(&origin) = self.owner.blocks.first() else { return false; };
        let cluster = physical.saturating_sub(origin) / u64::from(self.owner.cluster_ratio);
        let mut fresh = false;
        for (candidate, used) in self.owner.blocks.iter().zip(&self.owner.used) {
            if candidate.saturating_sub(origin) / u64::from(self.owner.cluster_ratio) == cluster {
                fresh |= !used.swap(true, Ordering::AcqRel);
            }
        }
        fresh
    }
}
impl Drop for InodePaLease {
    fn drop(&mut self) { self.owner.leases.fetch_sub(1, Ordering::Release); }
}

pub(super) fn prune(map: &mut BTreeMap<u32, Vec<Arc<InodePrealloc>>>) {
    map.retain(|_, entries| { entries.retain(|pa| !pa.inactive()); !entries.is_empty() });
}

fn inode_pa_range(pa: &InodePrealloc, logical: u32, want: u32) -> Option<(usize, usize)> {
    let offset = logical.checked_sub(pa.logical_start)? as usize;
    if offset >= pa.blocks.len() || pa.closed.load(Ordering::Acquire) || pa.leased()
        || pa.used[offset].load(Ordering::Acquire) { return None; }
    let len = pa.used[offset..].iter().take(want as usize).take_while(|bit| !bit.load(Ordering::Acquire)).count();
    (len != 0).then_some((offset, len))
}

#[cfg(test)]
pub(super) fn inode_pa_blocks(pa: &InodePrealloc, logical: u32, want: u32) -> Option<Vec<u64>> {
    let (offset, len) = inode_pa_range(pa, logical, want)?;
    Some(pa.blocks[offset..offset + len].to_vec())
}

#[cfg(test)]
pub(super) fn consume_inode_pa_block(pa: &Arc<InodePrealloc>, logical: u32, want: u32,
    physical: u64) -> bool {
    let (offset, len) = inode_pa_range(pa, logical, want).unwrap();
    pa.leases.fetch_add(1, Ordering::AcqRel);
    InodePaLease { owner: Arc::clone(pa), offset, len }.consume(physical)
}

impl Mount {
    /// Trim a normalized request to the live inode PAs immediately beside the
    /// caller's original logical start. Closed PAs are no longer lookup
    /// candidates and therefore do not bound a new logical reservation.
    /// # C: O(N inode PAs)
    pub(crate) fn adjust_inode_prealloc_range(&self, ino: u32, logical: u32,
        start: u64, end: u64) -> (u64, u64) {
        let mut state = self.state.lock();
        prune(&mut state.inode_prealloc);
        let mut left = start;
        let mut right = end;
        for pa in state.inode_prealloc.get(&ino).into_iter().flatten() {
            if pa.closed.load(Ordering::Acquire) { continue; }
            let pa_start = u64::from(pa.logical_start);
            let pa_end = pa_start.saturating_add(pa.blocks.len() as u64);
            if pa_end <= u64::from(logical) { left = left.max(pa_end); }
            if pa_start > u64::from(logical) { right = right.min(pa_start); }
        }
        (left.min(u64::from(logical)), right.max(u64::from(logical) + 1))
    }

    /// Retain the exact PA identity before releasing the lookup index. Pressure
    /// cannot reclaim its mask until this allocation context ends. # C: O(N PAs + request)
    pub(crate) fn peek_inode_prealloc(&self, ino: u32, logical: u32, want: u32) -> Option<InodePaLease> {
        if want == 0 { return None; }
        let mut state = self.state.lock();
        prune(&mut state.inode_prealloc);
        for pa in state.inode_prealloc.get(&ino)? {
            let Some((offset, len)) = inode_pa_range(pa, logical, want) else { continue; };
            pa.leases.fetch_add(1, Ordering::AcqRel);
            return Some(InodePaLease { owner: Arc::clone(pa), offset, len });
        }
        None
    }

    /// Test construction uses the same indexed reservation object. # C: O(blocks)
    #[cfg(test)]
    pub(crate) fn add_inode_prealloc(&self, ino: u32, logical_start: u32, blocks: Vec<u64>) {
        if blocks.is_empty() { return; }
        self.state.lock().inode_prealloc.entry(ino).or_default().push(
            InodePrealloc::new(logical_start, blocks, self.sb.cluster_ratio));
    }

    /// Count unconsumed reservations, including ones retained by a claim lease. # C: O(N PA blocks)
    pub fn inode_prealloc_free_blocks(&self) -> u32 {
        let mut state = self.state.lock();
        prune(&mut state.inode_prealloc);
        state.inode_prealloc.values().flat_map(|pas| pas.iter())
            .map(|pa| pa.used.iter().filter(|used| !used.load(Ordering::Acquire)).count() as u32).sum()
    }
}
