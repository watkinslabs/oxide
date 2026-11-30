use alloc::{vec, vec::Vec};
use crate::Mount;

/// One contiguous tail reserved for regular-file data.
pub(crate) struct InodePrealloc {
    pub(crate) logical_start: u32,
    pub(crate) blocks: Vec<u64>,
    pub(crate) used: Vec<bool>,
}

pub(super) fn inode_pa_blocks(pa: &InodePrealloc, logical: u32, want: u32) -> Option<Vec<u64>> {
    let offset = logical.checked_sub(pa.logical_start)? as usize;
    if offset >= pa.blocks.len() || pa.used[offset] { return None; }
    let mut blocks = Vec::new();
    for n in offset..pa.blocks.len() {
        if pa.used[n] || blocks.len() == want as usize { break; }
        blocks.push(pa.blocks[n]);
    }
    (!blocks.is_empty()).then_some(blocks)
}

impl Mount {
    /// Return contiguous free physical blocks from an overlapping inode PA.
    /// Linux permits a request to consume an interior PA block, not only its
    /// sequential head. # C: O(N PAs + request)
    pub(crate) fn peek_inode_prealloc(&self, ino: u32, logical: u32, want: u32)
        -> Option<Vec<u64>>
    {
        if want == 0 { return Some(Vec::new()); }
        let s = self.state.lock();
        let pas = s.inode_prealloc.get(&ino)?;
        pas.iter().find_map(|pa| inode_pa_blocks(pa, logical, want))
    }

    /// Retire one block from an inode PA after its extent was published. # C: O(N PAs)
    pub(crate) fn consume_inode_prealloc(&self, ino: u32, logical: u32) -> bool {
        let mut s = self.state.lock();
        let Some(pas) = s.inode_prealloc.get_mut(&ino) else { return false; };
        let Some((idx, offset)) = pas.iter().enumerate().find_map(|(idx, pa)| {
            let offset = logical.checked_sub(pa.logical_start)? as usize;
            (offset < pa.blocks.len() && !pa.used[offset]).then_some((idx, offset))
        }) else { return false; };
        pas[idx].used[offset] = true;
        if pas[idx].used.iter().all(|used| *used) { pas.remove(idx); }
        if pas.is_empty() { s.inode_prealloc.remove(&ino); }
        true
    }

    /// Keep an unconsumed tail for this inode's next sequential write. # C: O(1)
    pub(crate) fn add_inode_prealloc(&self, ino: u32, logical_start: u32, blocks: Vec<u64>) {
        if blocks.is_empty() { return; }
        let group = self.group_of_block(blocks[0]);
        self.state.lock().inode_prealloc.entry(ino).or_default()
            .push(InodePrealloc { logical_start, used: vec![false; blocks.len()], blocks });
        let _ = self.refresh_prealloc_summary(group);
    }

    /// Count unused blocks retained by inode-local preallocation. # C: O(N PA blocks)
    /// # C: O(N PA blocks)
    pub fn inode_prealloc_free_blocks(&self) -> u32 {
        self.state.lock().inode_prealloc.values().flat_map(|pas| pas.iter())
            .map(|pa| pa.used.iter().filter(|used| !**used).count() as u32)
            .sum()
    }
}
