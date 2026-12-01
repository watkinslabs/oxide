//! Recovery enrollment composes with the caller's existing publication owner.
use super::*;
use core::cell::Cell;

enum Destination { File(Inode, u64, usize), Chain(u32) }

impl Mount {
    /// Prepare all recovery locations before one caller-selected publication.
    /// Caller callbacks run before recovery edits, so enrollment sees current
    /// reference counts. The publisher must not retain the supplied callback.
    /// # C: O(candidates * chain length + orphan-file slots)
    pub(crate) fn with_prepared_orphan_add_many(
        &self, inos: &[u32], extra: &[(u64, usize)],
        mut modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>,
        enroll: impl Fn(u32) -> bool,
        publish: impl FnOnce(&[(u64, usize)], &mut dyn FnMut(usize, &mut [u8]) -> Result<(), MountError>) -> Result<bool, MountError>,
    ) -> Result<bool, MountError> {
        if inos.is_empty() || !self.has_data_journal() { return publish(extra, &mut modify); }
        self.run_journaled_planned(|m| m.orphan_metadata_credits(inos, extra), |m| {
            // SAFETY: metadata mutation runs in sleepable process context.
            let _chain = unsafe { m.orphan_lock.lock() };
            let head = m.read_sb_last_orphan()?;
            let mut candidates: alloc::collections::BTreeSet<_> = inos.iter().copied().collect();
            if candidates.iter().any(|&ino| ino == 0 || ino > m.sb.inodes_count) {
                return Err(MountError::BadBlock);
            }
            let mut existing = alloc::collections::BTreeSet::new();
            let mut vacant = Vec::new();
            if m.sb.feature_compat & crate::superblock::COMPAT_ORPHAN_FILE != 0 {
                let file = m.orphan_file_inode()?;
                for logical in 0..file.size.div_ceil(u64::from(m.sb.block_size)) {
                    let logical = u32::try_from(logical).map_err(|_| MountError::BadBlock)?;
                    let physical = m.resolve_pblock(&file, logical)?;
                    let data = m.read_metadata_block_shared(physical)?;
                    let capacity = m.orphan_file_capacity(&file, physical, &data)?;
                    for slot in 0..capacity {
                        let off = slot * 4;
                        let ino = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
                        if ino == 0 {
                            if vacant.len() < candidates.len() { vacant.push((file, physical, off)); }
                        } else if candidates.contains(&ino) { existing.insert(ino); }
                    }
                }
            }
            let mut destinations = Vec::new();
            let mut ranges = extra.to_vec();
            for &ino in inos {
                if !candidates.remove(&ino) { continue; }
                if existing.contains(&ino) || m.orphan_predecessor(head, ino)?.is_some() { continue; }
                if let Some((file, physical, off)) = vacant.pop() {
                    ranges.push((physical * u64::from(m.sb.block_size), m.sb.block_size as usize));
                    destinations.push((ino, Destination::File(file, physical, off)));
                } else {
                    ranges.push((m.inode_byte_offset(ino)?, m.sb.inode_size as usize));
                    destinations.push((ino, Destination::Chain(ino)));
                }
            }
            let chain_head = Cell::new(head);
            let has_chain = destinations.iter().any(|(_, target)| matches!(target, Destination::Chain(_)));
            if has_chain { ranges.push((m.superblock_offset(), SUPERBLOCK_LEN)); }
            let mut apply = |index: usize, bytes: &mut [u8]| {
                if index < extra.len() { return modify(index, bytes); }
                let index = index - extra.len();
                if let Some((ino, target)) = destinations.get(index) {
                    if !enroll(*ino) { return Ok(()); }
                    match target {
                        Destination::File(file, physical, off) => {
                            m.orphan_file_capacity(file, *physical, bytes)?;
                            if bytes[*off..*off + 4] != [0; 4] { return Err(MountError::BadBlock); }
                            bytes[*off..*off + 4].copy_from_slice(&ino.to_le_bytes());
                            stamp_orphan(&m.sb, file, *physical, bytes);
                        }
                        Destination::Chain(ino) => {
                            #[cfg(not(target_os = "oxide-kernel"))]
                            m.check_inode_write_for_tests(*ino)?;
                            bytes[I_OFF_DTIME..I_OFF_DTIME + 4].copy_from_slice(&chain_head.get().to_le_bytes());
                            chain_head.set(*ino);
                            crate::csum::stamp_inode_csum(&m.sb, *ino, bytes);
                        }
                    }
                } else {
                    bytes[SB_OFF_LAST_ORPHAN..SB_OFF_LAST_ORPHAN + 4].copy_from_slice(&chain_head.get().to_le_bytes());
                    crate::csum::stamp_superblock_csum(&m.sb, bytes);
                }
                Ok(())
            };
            let published = publish(&ranges, &mut apply)?;
            if published { for &(ino, _) in &destinations { if enroll(ino) { m.mark_inode_dirty(ino, false); } } }
            Ok(published)
        })
    }
}
