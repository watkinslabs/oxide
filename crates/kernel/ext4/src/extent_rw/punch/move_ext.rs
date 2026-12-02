use alloc::vec::Vec;

use crate::{inode::{self, I_BLOCK_LEN}, Mount, MountError};
use crate::extent_rw::collect::PhysRun;
use super::{plan::Change, tree::TreeEdit};

struct Planned<'a> {
    edit: TreeEdit<'a>,
    root: [u8; I_BLOCK_LEN],
    old_sectors: u64,
    new_sectors: u64,
    raw: Vec<u8>,
}

fn containing(runs: &[PhysRun], at: u64) -> Option<PhysRun> {
    runs.iter().copied().find(|run| u64::from(run.logical) <= at
        && at < u64::from(run.logical) + u64::from(run.len))
}

fn advance_hole(runs: &[PhysRun], at: u64, left: u64) -> u64 {
    runs.iter().find(|run| u64::from(run.logical) > at)
        .map_or(left, |run| (u64::from(run.logical) - at).min(left))
}

impl Mount {
    fn plan_remap(&self, ino: u32, first: u64, len: u32, phys: u64, unwritten: bool)
        -> Result<Planned<'_>, MountError> {
        let (raw, _) = self.read_inode_bytes(ino)?;
        let old_sectors = inode::i_blocks(&raw, &self.sb)?;
        let mut old_root = [0; I_BLOCK_LEN];
        old_root.copy_from_slice(&raw[0x28..0x28 + I_BLOCK_LEN]);
        let mut edit = TreeEdit::new(self, ino, Self::inode_generation(&raw));
        let change = Change::Remap { first, end: first + u64::from(len), phys, unwritten };
        match edit.plan(&old_root, change, old_sectors) {
            Ok((root, new_sectors)) => Ok(Planned { edit, root, old_sectors, new_sectors, raw }),
            Err(error) => { edit.abort()?; Err(error) }
        }
    }

    fn publish_move_chunk(&self, orig_ino: u32, donor_ino: u32, orig_at: u64,
        donor_at: u64, orig_phys: u64, donor_phys: u64, len: u32,
        copy: Option<&[u8]>) -> Result<(), MountError> {
        let both_unwritten = copy.is_none();
        let mut orig = self.plan_remap(orig_ino, orig_at, len, donor_phys, both_unwritten)?;
        let mut donor = match self.plan_remap(donor_ino, donor_at, len, orig_phys, true) {
            Ok(plan) => plan,
            Err(error) => { orig.edit.abort()?; return Err(error); }
        };
        let mut orig_charged = false;
        let mut donor_charged = false;
        let result = (|| {
            orig.edit.prepare()?;
            donor.edit.prepare()?;
            if orig.old_sectors != orig.new_sectors {
                self.account_i_blocks_delta64(orig_ino, orig.old_sectors, orig.new_sectors)?;
                orig_charged = true;
            }
            if donor.old_sectors != donor.new_sectors {
                self.account_i_blocks_delta64(donor_ino, donor.old_sectors, donor.new_sectors)?;
                donor_charged = true;
            }
            let orig_nodes = orig.edit.writes.len();
            let donor_nodes = donor.edit.writes.len();
            let mut freed = orig.edit.freed.clone();
            freed.extend_from_slice(&donor.edit.freed);
            let mut ranges: Vec<_> = orig.edit.writes.iter().map(|block|
                (block.target_lba * u64::from(self.sb.block_size), block.data.len())).collect();
            ranges.extend(donor.edit.writes.iter().map(|block|
                (block.target_lba * u64::from(self.sb.block_size), block.data.len())));
            ranges.push((self.inode_byte_offset(orig_ino)?, self.sb.inode_size as usize));
            ranges.push((self.inode_byte_offset(donor_ino)?, self.sb.inode_size as usize));
            if let Some(data) = copy { ranges.push((donor_phys * u64::from(self.sb.block_size), data.len())); }
            self.free_blocks_with_metadata_modify(&freed, &ranges, |index, bytes| {
                if let Some(node) = orig.edit.writes.get(index) { bytes.copy_from_slice(&node.data); return Ok(()); }
                if let Some(node) = donor.edit.writes.get(index - orig_nodes) { bytes.copy_from_slice(&node.data); return Ok(()); }
                if index == orig_nodes + donor_nodes {
                    #[cfg(not(target_os = "oxide-kernel"))]
                    self.check_inode_write_for_tests(orig_ino)?;
                    publish_inode(self, orig_ino, bytes, &orig.root, orig.old_sectors, orig.new_sectors)?;
                    orig.raw.clear(); orig.raw.extend_from_slice(bytes); return Ok(());
                }
                if index == orig_nodes + donor_nodes + 1 {
                    #[cfg(not(target_os = "oxide-kernel"))]
                    self.check_inode_write_for_tests(donor_ino)?;
                    publish_inode(self, donor_ino, bytes, &donor.root, donor.old_sectors, donor.new_sectors)?;
                    donor.raw.clear(); donor.raw.extend_from_slice(bytes); return Ok(());
                }
                let data = copy.ok_or(MountError::BadBlock)?;
                bytes.copy_from_slice(data);
                Ok(())
            })?;
            self.mark_inode_dirty(orig_ino, true);
            self.mark_inode_dirty(donor_ino, true);
            Ok(())
        })();
        if let Err(error) = result {
            let error = if donor_charged {
                self.rollback_i_blocks_delta64(donor_ino, donor.new_sectors, donor.old_sectors, error)
            } else { error };
            let error = if orig_charged {
                self.rollback_i_blocks_delta64(orig_ino, orig.new_sectors, orig.old_sectors, error)
            } else { error };
            orig.edit.abort()?;
            donor.edit.abort()?;
            return Err(error);
        }
        Ok(())
    }

    /// Move mapped chunks while preserving one transaction per page-sized swap.
    /// # C: O(extents + moved blocks)
    pub(crate) fn move_extents(&self, orig_ino: u32, donor_ino: u32,
        mut orig_at: u64, mut donor_at: u64, mut left: u64) -> Result<u64, (MountError, u64)> {
        let mut moved = 0;
        let bs = u64::from(self.sb.block_size);
        let page_blocks = (hal::PAGE_SIZE_BYTES / bs).max(1);
        let orig_inode = self.read_inode(orig_ino).map_err(|error| (error, moved))?;
        let donor_inode = self.read_inode(donor_ino).map_err(|error| (error, moved))?;
        let orig_runs = self.collect_inode_phys_extents(&orig_inode).map_err(|error| (error, moved))?;
        let donor_runs = self.collect_inode_phys_extents(&donor_inode).map_err(|error| (error, moved))?;
        while left != 0 {
            let Some(orig_run) = containing(&orig_runs, orig_at) else {
                let step = advance_hole(&orig_runs, orig_at, left); orig_at += step; donor_at += step; left -= step; continue;
            };
            let mut count = (u64::from(orig_run.logical) + u64::from(orig_run.len) - orig_at).min(left);
            count = count.min(page_blocks - orig_at % page_blocks);
            let Some(donor_run) = containing(&donor_runs, donor_at) else {
                let step = advance_hole(&donor_runs, donor_at, count); orig_at += step; donor_at += step; left -= step; continue;
            };
            count = count.min(u64::from(donor_run.logical) + u64::from(donor_run.len) - donor_at);
            count = count.min(page_blocks - donor_at % page_blocks);
            let count32 = count as u32;
            let orig_phys = orig_run.phys + orig_at - u64::from(orig_run.logical);
            let donor_phys = donor_run.phys + donor_at - u64::from(donor_run.logical);
            let data = if orig_run.unwritten && donor_run.unwritten { None } else {
                let mut data = Vec::with_capacity(count as usize * bs as usize);
                for block in 0..count32 {
                    data.extend_from_slice(&self.read_file_block(&orig_inode, orig_at as u32 + block)
                        .map_err(|error| (error, moved))?);
                }
                Some(data)
            };
            self.publish_move_chunk(orig_ino, donor_ino, orig_at, donor_at, orig_phys,
                donor_phys, count32, data.as_deref()).map_err(|error| (error, moved))?;
            moved += count; orig_at += count; donor_at += count; left -= count;
        }
        Ok(moved)
    }
}

fn publish_inode(mount: &Mount, ino: u32, bytes: &mut [u8], root: &[u8; I_BLOCK_LEN],
    old: u64, new: u64) -> Result<(), MountError> {
    let current = inode::i_blocks(bytes, &mount.sb)?;
    let delta = i128::from(new) - i128::from(old);
    let updated = u64::try_from(i128::from(current) + delta).map_err(|_| MountError::BadBlock)?;
    inode::set_i_blocks(bytes, &mount.sb, updated)?;
    bytes[0x28..0x28 + I_BLOCK_LEN].copy_from_slice(root);
    crate::csum::stamp_inode_csum(&mount.sb, ino, bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
    use sync::TaskList;

    use crate::{extent_rw::records::extent_run, DataMode, JournalCredits, Mount};

    fn fixture(orig_unwritten: bool, donor_unwritten: bool) -> (Mount, u32, u32) {
        let image = include_bytes!("../../../tests/mini.img");
        let disk = MemDisk::<TaskList>::new(512, (image.len() / 512) as u64);
        disk.submit_sync(&mut BlockRequest { op: BlockOp::Write, start_block: 0,
            len_blocks: (image.len() / 512) as u32, buffer: image.to_vec(), ..Default::default() }).unwrap();
        let mount = Mount::open(disk).unwrap();
        let orig = mount.create_file(2, b"move-orig", 0o644, 0, 0).unwrap();
        let donor = mount.create_file(2, b"move-donor", 0o644, 0, 0).unwrap();
        let bs = u64::from(mount.sb.block_size);
        mount.truncate_inode(orig, bs * 3).unwrap();
        mount.truncate_inode(donor, bs * 3).unwrap();
        for (phys, fill) in [(100, b'A'), (110, b'B')] {
            assert_eq!(mount.set_assigned_blocks(phys, 3, true).unwrap(), 3);
            mount.write_data_byte_range(DataMode::Writeback, phys * bs, &vec![fill; 3 * bs as usize]).unwrap();
        }
        mount.run_journaled(JournalCredits::ZERO, |m| {
            let mut raw = m.read_inode_bytes(orig)?.0;
            m.write_extent_tree(orig, &mut raw, &[extent_run(0, 100, 3, orig_unwritten)], None)?;
            let mut raw = m.read_inode_bytes(donor)?.0;
            m.write_extent_tree(donor, &mut raw, &[extent_run(0, 110, 3, donor_unwritten)], None)?;
            Ok(())
        }).unwrap();
        (mount, orig, donor)
    }

    #[test]
    fn written_move_swaps_blocks_and_preserves_origin_bytes() {
        let (mount, orig, donor) = fixture(false, false);
        assert_eq!(mount.move_extents(orig, donor, 1, 1, 1), Ok(1));
        assert_eq!(mount.extent_map(orig).unwrap(), vec![(0,100,1,false),(1,111,1,false),(2,102,1,false)]);
        assert_eq!(mount.extent_map(donor).unwrap(), vec![(0,110,1,false),(1,101,1,true),(2,112,1,false)]);
        let orig_raw = mount.read_inode(orig).unwrap();
        let donor_raw = mount.read_inode(donor).unwrap();
        assert!(mount.read_file_block(&orig_raw, 1).unwrap().iter().all(|byte| *byte == b'A'));
        assert!(mount.read_file_block(&donor_raw, 1).unwrap().iter().all(|byte| *byte == 0));
    }

    #[test]
    fn unwritten_move_swaps_without_initializing_either_side() {
        let (mount, orig, donor) = fixture(true, true);
        assert_eq!(mount.move_extents(orig, donor, 0, 0, 3), Ok(3));
        assert_eq!(mount.extent_map(orig).unwrap(), vec![(0,110,3,true)]);
        assert_eq!(mount.extent_map(donor).unwrap(), vec![(0,100,3,true)]);
    }

    #[test]
    fn origin_holes_advance_without_counting_progress() {
        let (mount, orig, donor) = fixture(false, false);
        mount.punch_hole_inode(orig, 0, u64::from(mount.sb.block_size)).unwrap();
        assert_eq!(mount.move_extents(orig, donor, 0, 0, 2), Ok(1));
        assert_eq!(mount.extent_map(orig).unwrap(), vec![(1,111,1,false),(2,102,1,false)]);
    }

    #[test]
    fn second_inode_preparation_failure_publishes_neither_side() {
        let (mount, orig, donor) = fixture(false, false);
        let before_orig = mount.extent_map(orig).unwrap();
        let before_donor = mount.extent_map(donor).unwrap();
        mount.fail_inode_write_after_for_tests(1);
        assert!(matches!(mount.move_extents(orig, donor, 1, 1, 1),
            Err((crate::MountError::BlockIo, 0))));
        assert_eq!(mount.extent_map(orig).unwrap(), before_orig);
        assert_eq!(mount.extent_map(donor).unwrap(), before_donor);
        let raw = mount.read_inode(donor).unwrap();
        assert!(mount.read_file_block(&raw, 1).unwrap().iter().all(|byte| *byte == b'B'));
    }
}
