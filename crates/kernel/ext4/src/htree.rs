// Indexed directory lookup descends hash ranges and collision continuations.
// Mutation prepares valid capacity growth, then returns the selected insertion
// location to the canonical namespace metadata publication owner.

use crate::dir;
use crate::inode::Inode;
use crate::mount::{Mount, MountError, PreparedDirInsert};
use crate::superblock::Superblock;

extern crate alloc;

#[path = "htree/hash.rs"]
mod hash;
#[path = "htree/grow.rs"]
mod grow;
#[path = "htree/publication.rs"]
mod publication;
use hash::DirectoryHash;

/// Hash a stored name for no-key presentation. # C: O(name)
pub(crate) fn stored_name_hash(mount: &Mount, dir: &Inode, name: &[u8])
    -> Result<u32, MountError> {
    let version = if dir.i_flags & EXT4_INDEX_FL != 0 {
        let root = mount.read_file_block_meta_shared(dir, 0)?;
        *root.get(0x1C).ok_or(MountError::BadBlock)?
    } else { mount.sb.def_hash_version };
    Ok(DirectoryHash::for_dir(mount, dir, version)?.major(name))
}

/// `EXT4_INDEX_FL` in `i_flags` — directory uses an htree index.
pub const EXT4_INDEX_FL: u32 = 0x1000;

pub(crate) enum HtreeLookup {
    Found(u32),
    Miss,
    /// The index cannot be trusted as a complete lookup answer; callers may
    /// use the ordinary directory scan as the corruption-tolerant fallback.
    Fallback,
}

pub(crate) struct HtreeDirEntry {
    pub(crate) major: u32,
    pub(crate) minor: u32,
    pub(crate) ino: u32,
    pub(crate) file_type: u8,
    pub(crate) name: alloc::vec::Vec<u8>,
}

impl Mount {
    /// Collect one indexed directory in hash order's source representation.
    /// The per-open file owner sorts and resumes these entries; this method
    /// owns index descent, checksum admission and canonical name hashing.
    /// # C: O(index blocks + directory entries)
    pub(crate) fn htree_readdir_entries(
        &self, dir_inode: &Inode,
    ) -> Result<alloc::vec::Vec<HtreeDirEntry>, MountError> {
        let root = self.read_file_block_meta_shared(dir_inode, 0)?;
        if root.len() < 0x28 || !self.dx_block_valid(&root, 0x20) {
            return Err(MountError::BadBlock);
        }
        if !crate::csum::verify_dx_tail(&self.sb, dir_inode.ino, dir_inode.generation,
                                        &root, 0x20) {
            return Err(MountError::BadChecksum);
        }
        let levels = usize::from(root[0x1E]);
        if levels > self.max_dx_levels() { return Err(MountError::BadBlock); }
        let hasher = DirectoryHash::for_dir(self, dir_inode, root[0x1C])?;
        let mut leaf_blocks = alloc::vec::Vec::new();
        let mut visited = alloc::collections::BTreeSet::new();
        self.collect_all_htree_leaves(dir_inode, &root, 0x20, levels,
                                      &mut visited, &mut leaf_blocks)?;

        let mut out = alloc::vec::Vec::new();
        let (dot, next) = dir::next_entry(&root, 0).map_err(MountError::Dir)?;
        let (dotdot, _) = dir::next_entry(&root, next).map_err(MountError::Dir)?;
        for (entry, major) in [(dot, 0), (dotdot, 2)] {
            if entry.inode != 0 {
                out.push(HtreeDirEntry { major, minor: 0, ino: entry.inode,
                    file_type: entry.file_type, name: entry.name.to_vec() });
            }
        }

        let usable = crate::csum::dir_usable_len(&self.sb, self.sb.block_size as usize);
        for block in leaf_blocks {
            let leaf = self.read_file_block_meta_shared(dir_inode, block)?;
            if leaf.len() < usable { return Err(MountError::BadBlock); }
            if self.sb.has_metadata_csum()
                && !crate::csum::verify_dirent_tail(&self.sb, dir_inode.ino,
                                                    dir_inode.generation, &leaf) {
                return Err(MountError::BadChecksum);
            }
            dir::iter_active(&leaf[..usable], |entry| {
                let (major, minor) = hasher.pair(entry.name);
                out.push(HtreeDirEntry { major, minor, ino: entry.inode,
                    file_type: entry.file_type, name: entry.name.to_vec() });
                true
            }).map_err(MountError::Dir)?;
        }
        Ok(out)
    }

    fn collect_all_htree_leaves(
        &self, dir_inode: &Inode, node: &[u8], entries_off: usize, levels: usize,
        visited: &mut alloc::collections::BTreeSet<u32>,
        leaves: &mut alloc::vec::Vec<u32>,
    ) -> Result<(), MountError> {
        if !self.dx_block_valid(node, entries_off) { return Err(MountError::BadBlock); }
        let count = usize::from(u16::from_le_bytes([
            node[entries_off + 2], node[entries_off + 3],
        ]));
        for index in 0..count {
            let off = entries_off + index * 8 + 4;
            let block = u32::from_le_bytes(node[off..off + 4].try_into().unwrap()) & 0x0fff_ffff;
            if !visited.insert(block) { return Err(MountError::BadBlock); }
            if levels == 0 {
                leaves.push(block);
            } else {
                let child = self.read_file_block_meta_shared(dir_inode, block)?;
                if child.len() < 0x10 || !self.dx_block_valid(&child, 0x08) {
                    return Err(MountError::BadBlock);
                }
                if !crate::csum::verify_dx_tail(&self.sb, dir_inode.ino,
                                                dir_inode.generation, &child, 0x08) {
                    return Err(MountError::BadChecksum);
                }
                self.collect_all_htree_leaves(dir_inode, &child, 0x08, levels - 1,
                                              visited, leaves)?;
            }
        }
        Ok(())
    }

    /// Find an abbreviated no-key search through the directory's hash tree.
    /// # C: O(index depth + collision leaves)
    pub(crate) fn htree_lookup_search(&self, dir_node: &Inode,
        search: &fscrypt::name::Search) -> Result<Option<(u32, alloc::vec::Vec<u8>)>, MountError> {
        let Some(hash) = search.hash() else { return Ok(None); };
        let root = self.read_file_block_meta_shared(dir_node, 0)?;
        if root.len() < 0x28 || !self.dx_block_valid(&root, 0x20) { return Ok(None); }
        let levels = root[0x1E] as usize;
        if levels > self.max_dx_levels() { return Ok(None); }
        let usable = crate::csum::dir_usable_len(&self.sb, self.sb.block_size as usize);
        let mut found = None;
        let mut scan_leaf = |leaf_lblk| {
            let leaf = self.read_file_block_meta_shared(dir_node, leaf_lblk)?;
            if leaf.len() < usable { return Ok(false); }
            found = dir::lookup_matching(&leaf[..usable], |name| search.matches(name))?
                .map(|entry| (entry.inode, alloc::vec::Vec::from(entry.name)));
            Ok(found.is_some())
        };
        if !self.collect_htree_leaves(dir_node, &root, 0x20, levels, hash, &mut scan_leaf)? {
            return Ok(None);
        }
        Ok(found)
    }

    /// Look up one name through an indexed directory's dx tree. The selected
    /// leaf is the normal Linux `ext4_dx_find_entry` path; callers may retain
    /// a linear fallback for collision runs or an index that cannot describe
    /// the requested leaf. # C: O(index depth + leaf entries)
    pub(crate) fn htree_lookup_in_dir(
        &self, dir_node: &Inode, name: &[u8],
    ) -> Result<HtreeLookup, MountError> {
        if dir_node.i_flags & EXT4_INDEX_FL == 0 { return Ok(HtreeLookup::Fallback); }
        let root = self.read_file_block_meta_shared(dir_node, 0)?;
        if root.len() < 0x28 { return Ok(HtreeLookup::Fallback); }
        let hash_version = root[0x1C];
        let hash = DirectoryHash::for_dir(self, dir_node, hash_version)?.major(name);
        if !self.dx_block_valid(&root, 0x20) {
            return Ok(HtreeLookup::Fallback);
        }
        let usable = crate::csum::dir_usable_len(&self.sb, self.sb.block_size as usize);
        let levels = root[0x1E] as usize;
        if levels > self.max_dx_levels() { return Ok(HtreeLookup::Fallback); }
        let mut found = None;
        let mut scan_leaf = |leaf_lblk| {
            let leaf = self.read_file_block_meta_shared(dir_node, leaf_lblk)?;
            if leaf.len() < usable { return Ok(false); }
            if dir_node.i_flags & crate::inode::flags::EXT4_CASEFOLD_FL == 0 {
                if let Some(ino) = dir::lookup_bytes(&leaf[..usable], name)? { found = Some(ino); }
            } else {
                found = dir::lookup_matching(&leaf[..usable], |entry| {
                    self.names_equal(dir_node, entry, name)
                })?.map(|entry| entry.inode);
            }
            Ok(found.is_some())
        };
        if !self.collect_htree_leaves(dir_node, &root, 0x20, levels, hash, &mut scan_leaf)? {
            return Ok(HtreeLookup::Fallback);
        }
        Ok(found.map_or(HtreeLookup::Miss, HtreeLookup::Found))
    }

    /// Insert `(name → child_ino)` into an htree directory by hashing
    /// the name and descending the dx index to the covering leaf. The
    /// index itself is left untouched (only leaf contents change), so
    /// the on-disk hash ranges stay valid and Linux's lookup finds the
    /// new entry. A full target leaf returns `DirFull`.
    /// # C: O(index entries) + 1 leaf RMW
    pub(crate) fn prepare_htree_insert<'m, 'n>(
        &'m self, dir_node: &Inode, dir_ino: u32, gen: u32,
        name: &'n [u8], child_ino: u32, file_type: u8,
    ) -> Result<PreparedDirInsert<'m, 'n>, MountError> {
        let bs = self.sb.block_size as usize;
        let usable = crate::csum::dir_usable_len(&self.sb, bs);
        let root = self.read_file_block_meta(dir_node, 0)?;
        // dx_root info: hash_version @ 0x1C (28), indirect_levels @ 0x1E (30).
        let hash_version = root[0x1C];
        let indirect = root[0x1E];
        let hash = DirectoryHash::for_dir(self, dir_node, hash_version)?.major(name);

        let levels = usize::from(indirect);
        if levels > self.max_dx_levels() { return Err(MountError::BadBlock); }
        // Keep the exact logical ancestors visited by the hash descent.
        // Their child pointers, not their depth alone, determine where a
        // split sibling may be linked.
        let mut path = [0u32; 4];
        let mut node = root;
        for level in 0..=levels {
            let offset = if level == 0 { 0x20 } else { 0x08 };
            let child = self.dx_find_leaf(&node, offset, hash)?;
            if !crate::csum::verify_dx_tail(&self.sb, dir_ino, gen, &node, offset) {
                return Err(MountError::BadChecksum);
            }
            if path[..=level].contains(&child) { return Err(MountError::BadBlock); }
            path[level + 1] = child;
            if level < levels { node = self.read_file_block_meta(dir_node, child)?; }
        }
        let frames = &path[..=levels];
        let count_off = if levels == 0 { 0x20 } else { 0x08 };
        let leaf_lblk = path[levels + 1];

        let mut leaf = self.read_file_block_meta(dir_node, leaf_lblk)?;
        if leaf.len() < bs { leaf.resize(bs, 0); }
        match dir::insert(&mut leaf[..usable], child_ino, file_type, name) {
            Ok(()) => {
                return self.prepare_dir_leaf_insert(dir_node, leaf_lblk, name, child_ino, file_type);
            }
            Err(dir::DirError::Full) => {} // full leaf → split (Linux `ext4_dx_add_entry`)
            Err(e) => return Err(MountError::Dir(e)),
        }
        self.htree_split(dir_node, dir_ino, gen, leaf_lblk, frames, count_off,
                         hash_version, name, child_ino, file_type)
    }

    /// Split the full leaf `leaf_lblk` (Linux `ext4_dx_add_entry` → `do_split`):
    /// redistribute its entries + the new one by hash across the old leaf and a
    /// freshly allocated one, then add a `dx_entry {split_hash, new_leaf}` to the
    /// dx block at `dx_lblk`. A full dx block grows the index a level first.
    /// # C: O(entries) + 2 leaf writes + 1 dx write
    #[allow(clippy::too_many_arguments)]
    fn htree_split<'m, 'n>(
        &'m self, dir_node: &Inode, dir_ino: u32, gen: u32,
        leaf_lblk: u32, frames: &[u32], count_off: usize, hash_version: u8,
        new_name: &'n [u8], new_ino: u32, new_ft: u8,
    ) -> Result<PreparedDirInsert<'m, 'n>, MountError> {
        let bs = self.sb.block_size as usize;
        let usable = crate::csum::dir_usable_len(&self.sb, bs);
        let hasher = DirectoryHash::for_dir(self, dir_node, hash_version)?;
        let dx_lblk = *frames.last().ok_or(MountError::BadBlock)?;
        let mut leased = alloc::vec![self.resolve_pblock(dir_node, leaf_lblk)?, self.resolve_pblock(dir_node, dx_lblk)?];
        leased.sort_unstable(); leased.dedup();
        let guards = self.metadata_write_guards_for_lbas(&leased);
        let dx = self.read_file_block_meta(dir_node, dx_lblk)?;
        let limit = u16::from_le_bytes([dx[count_off], dx[count_off + 1]]);
        let count = u16::from_le_bytes([dx[count_off + 2], dx[count_off + 3]]);
        if count >= limit {
            drop(guards);
            self.htree_grow(dir_node, frames)?;
            let grown = self.read_inode(dir_ino)?;
            return self.prepare_htree_insert(&grown, dir_ino, gen, new_name, new_ino, new_ft);
        }

        // Gather all entries (existing leaf + the new one) tagged by hash, sorted.
        let leaf = self.read_file_block_meta(dir_node, leaf_lblk)?;
        let mut ents: alloc::vec::Vec<(u32, u32, u8, alloc::vec::Vec<u8>)> = alloc::vec::Vec::new();
        dir::iter_active(&leaf[..usable.min(leaf.len())], |e| {
            ents.push((hasher.major(e.name), e.inode, e.file_type, e.name.to_vec()));
            true
        }).map_err(MountError::Dir)?;
        // Shrink the gap, then finish adjacent passes. Stack use is constant
        // even in a nested directory transaction. The name orders hash ties.
        let mut gap = ents.len();
        let mut swapped = true;
        while gap > 1 || swapped {
            gap = (gap * 10 / 13).max(1);
            if gap == 9 || gap == 10 { gap = 11; }
            swapped = false;
            for i in gap..ents.len() {
                let lo = i - gap;
                if (ents[lo].0, &ents[lo].3) > (ents[i].0, &ents[i].3) {
                    ents.swap(lo, i);
                    swapped = true;
                }
            }
        }

        // Balance occupied bytes. With names up to 255 bytes and blocks
        // of at least 1 KiB, the closest interior boundary to half the used
        // bytes leaves space for the pending entry on either side.
        let used: usize = ents.iter().map(|e| dir::entry_actual_len(e.3.len() as u8)).sum();
        if ents.len() < 2 { return Err(MountError::DirFull); }
        let mut left = 0usize;
        let mut split = 1;
        let mut closest = used;
        for (index, entry) in ents[..ents.len() - 1].iter().enumerate() {
            left += dir::entry_actual_len(entry.3.len() as u8);
            let difference = left.abs_diff(used - left);
            if difference < closest { split = index + 1; closest = difference; }
        }
        let split_hash = ents[split].0;
        let boundary = split_hash | u32::from(ents[split - 1].0 == split_hash);
        let old_buf = self.build_leaf_block(bs, usable, &ents[..split], dir_ino, gen)?;
        let new_buf = self.build_leaf_block(bs, usable, &ents[split..], dir_ino, gen)?;

        let new_lblk = u32::try_from(dir_node.size.div_ceil(bs as u64)).map_err(|_| MountError::BadBlock)?;
        let mut dx = dx;
        let count = u16::from_le_bytes([dx[count_off + 2], dx[count_off + 3]]) as usize;
        let old_slot = (0..count).find(|slot| {
            let pos = count_off + slot * 8 + 4;
            u32::from_le_bytes(dx[pos..pos + 4].try_into().unwrap()) & 0x0fff_ffff == leaf_lblk
        }).ok_or(MountError::BadBlock)?;
        let src = count_off + (old_slot + 1) * 8;
        let end = count_off + count * 8;
        dx.copy_within(src..end, src + 8);
        dx[src..src + 4].copy_from_slice(&boundary.to_le_bytes());
        dx[src + 4..src + 8].copy_from_slice(&new_lblk.to_le_bytes());
        dx[count_off + 2..count_off + 4].copy_from_slice(&((count as u16) + 1).to_le_bytes());
        crate::csum::stamp_dx_tail(&self.sb, dir_ino, gen, &mut dx, count_off);
        let prepared = alloc::vec![
            crate::jbd2::StagedBlock { target_lba: self.resolve_pblock(dir_node, leaf_lblk)?, data: old_buf },
            crate::jbd2::StagedBlock { target_lba: self.resolve_pblock(dir_node, dx_lblk)?, data: dx },
        ];
        self.append_dir_with_metadata(dir_ino, &new_buf, prepared, 0)?;
        drop(guards);
        let grown = self.read_inode(dir_ino)?;
        let selected = if hasher.major(new_name) >= split_hash { new_lblk } else { leaf_lblk };
        self.prepare_dir_leaf_insert(&grown, selected, new_name, new_ino, new_ft)
    }

    /// Build a leaf dir block from `ents` (a run of `{_hash, ino, ft, name}`):
    /// one free entry spanning the usable region, then each name inserted; tail
    /// csum stamped. # C: O(entries)
    fn build_leaf_block(
        &self, bs: usize, usable: usize, ents: &[(u32, u32, u8, alloc::vec::Vec<u8>)],
        dir_ino: u32, gen: u32,
    ) -> Result<alloc::vec::Vec<u8>, MountError> {
        let mut buf = alloc::vec![0u8; bs];
        buf[4..6].copy_from_slice(&(usable as u16).to_le_bytes()); // free entry: inode=0, rec_len=usable
        for (_h, ino, ft, name) in ents {
            dir::insert(&mut buf[..usable], *ino, *ft, name).map_err(MountError::Dir)?;
        }
        crate::csum::stamp_dirent_tail(&self.sb, dir_ino, gen, &mut buf);
        Ok(buf)
    }

    /// Find the logical dir block whose hash range covers `hash` in a
    /// dx index whose `dx_entry[]` array starts at byte `entries_off`.
    /// The first entry overlays `{__le16 limit, __le16 count}`; its
    /// `block` field (at entries_off+4) is the hash-0 child.
    fn dx_find_leaf(&self, node: &[u8], entries_off: usize, hash: u32)
        -> Result<u32, MountError>
    {
        if !self.dx_block_valid(node, entries_off) { return Err(MountError::BadBlock); }
        let count = usize::from(u16::from_le_bytes([node[entries_off + 2], node[entries_off + 3]]));
        let off = entries_off + 8 * dx_upper_bound(node, entries_off, count, hash) + 4;
        Ok(u32::from_le_bytes(node[off..off + 4].try_into().unwrap()) & 0x0fff_ffff)
    }

    /// Linux `dx_probe` rejects an index whose count/limit range is malformed
    /// before binary-searching it. Keep the caller's corruption-tolerant
    /// fallback contract: a bad dx block is not a false `ENOENT`, and it must
    /// never become an out-of-bounds slice in this parser.
    fn dx_block_valid(&self, node: &[u8], entries_off: usize) -> bool {
        let tail = if self.sb.has_metadata_csum() { 8 } else { 0 };
        if entries_off.checked_add(8).is_none()
            || entries_off + 8 > node.len()
            || node.len() < entries_off + tail { return false; }
        let limit = crate::csum::dx_entry_limit(&self.sb, node.len(), entries_off) as usize;
        let stored_limit = u16::from_le_bytes([node[entries_off], node[entries_off + 1]]) as usize;
        let count = u16::from_le_bytes([node[entries_off + 2], node[entries_off + 3]]) as usize;
        stored_limit == limit
            && count != 0
            && count <= limit
            && entries_off.saturating_add(count.saturating_mul(8)) <= node.len()
    }

    /// Descend the selected dx entry and every equal-hash continuation entry.
    /// This is the read-side shape of Linux `dx_probe()` followed by
    /// `ext4_htree_next_block()`: `levels` counts interior nodes below this
    /// block, so zero means that its entries directly name directory leaves.
    /// The output stays bounded by the collision run in the index; ordinary
    /// lookups therefore still read exactly one leaf.
    fn collect_htree_leaves(
        &self, dir_inode: &Inode, node: &[u8], entries_off: usize,
        levels: usize, hash: u32, visit: &mut dyn FnMut(u32) -> Result<bool, MountError>,
    ) -> Result<bool, MountError> {
        if !self.dx_block_valid(node, entries_off) { return Ok(false); }
        let count = u16::from_le_bytes([node[entries_off + 2], node[entries_off + 3]]) as usize;
        // Linux's dx_probe uses an upper-bound binary search over the sorted
        // entries.  The old linear walk made every htree lookup inspect half
        // the index on average, turning a directory lookup back into O(index
        // entries) even though the format is explicitly a tree.
        let chosen_idx = dx_upper_bound(node, entries_off, count, hash);
        let chosen_off = entries_off + chosen_idx * 8;
        let chosen_block = u32::from_le_bytes([
            node[chosen_off + 4], node[chosen_off + 5],
            node[chosen_off + 6], node[chosen_off + 7]]) & 0x0fff_ffff;
        for i in chosen_idx..count {
            let eo = entries_off + i * 8;
            let ehash = if i == 0 { 0 } else {
                u32::from_le_bytes([node[eo], node[eo + 1], node[eo + 2], node[eo + 3]]) & !1
            };
            if i != chosen_idx && ehash != hash { break; }
            let child = if i == chosen_idx { chosen_block } else {
                u32::from_le_bytes([node[eo + 4], node[eo + 5], node[eo + 6], node[eo + 7]])
                    & 0x0fff_ffff
            };
            if levels == 0 {
                if visit(child)? { return Ok(true); }
            } else {
                let child_node = self.read_file_block_meta_shared(dir_inode, child)?;
                if !self.collect_htree_leaves(dir_inode, &child_node, 0x08,
                                               levels - 1, hash, visit)? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

/// Return the last dx entry whose stored hash is no greater than `hash`.
/// Entry zero is the implicit lower-bound entry and is never compared.
/// This is the `p = upper_bound(hash); at = p - 1` part of Linux's
/// `dx_probe`. # C: O(log index entries)
fn dx_upper_bound(node: &[u8], entries_off: usize, count: usize, hash: u32) -> usize {
    let mut lo = 1usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let eo = entries_off + mid * 8;
        let ehash = u32::from_le_bytes([
            node[eo], node[eo + 1], node[eo + 2], node[eo + 3]]);
        if ehash <= hash { lo = mid + 1; } else { hi = mid; }
    }
    lo - 1
}

/// Re-export for the superblock-less hash callers / tests.
pub fn default_hash_version(sb: &Superblock) -> u8 { sb.def_hash_version }

#[cfg(test)]
mod tests {
    use super::*;
    use super::hash::dirhash_major;

    // Vectors captured from a real e2fsprogs-built htree dir
    // (hash_version 1 = half_md4, seed UUID 14d9057c-8c41-4093-8a0f-23e3f08b2db9).
    const SEED: [u32; 4] = [0x7c05_d914, 0x9340_418c, 0xe323_0f8a, 0xb92d_8bf0];

    #[test]
    fn half_md4_matches_e2fsprogs() {
        assert_eq!(dirhash_major(b"sub_entry_number_64", 1, &SEED), 0x02d0_92e6);
        assert_eq!(dirhash_major(b"sub_entry_number_56", 1, &SEED), 0x02e2_6dd8);
        assert_eq!(dirhash_major(b"sub_entry_number_74", 1, &SEED), 0x03e7_7e64);
    }

    #[test]
    fn hash_low_bit_cleared() {
        assert_eq!(dirhash_major(b"anything", 1, &SEED) & 1, 0);
    }

    #[test]
    fn dx_upper_bound_matches_linux_probe_boundaries() {
        // countlimit entry 0 is the implicit hash-0 lower bound.  The
        // remaining entries are sorted exactly as ext4 stores them.
        let mut node = [0u8; 8 * 5];
        for (i, hash) in [0u32, 0x20, 0x40, 0x80, 0xc0].into_iter().enumerate() {
            let off = i * 8;
            node[off..off + 4].copy_from_slice(&hash.to_le_bytes());
        }
        assert_eq!(dx_upper_bound(&node, 0, 5, 0x00), 0);
        assert_eq!(dx_upper_bound(&node, 0, 5, 0x1f), 0);
        assert_eq!(dx_upper_bound(&node, 0, 5, 0x20), 1);
        assert_eq!(dx_upper_bound(&node, 0, 5, 0x7f), 2);
        assert_eq!(dx_upper_bound(&node, 0, 5, 0xff), 4);
    }
}
