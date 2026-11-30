//! Apply one checksummed prefix before the mount admits inode or directory users.
use alloc::{collections::{BTreeMap, BTreeSet}, vec::Vec};
use crate::extent_rw::LoggedExtent;
use crate::{Mount, MountError};
use crate::jbd2::{JournalLogReader, JournalSuperblock};
use super::{Committed, Record, NameOp};

impl Committed {
    pub(in crate::journal) fn present(&self) -> bool { self.end.is_some() }

    pub(in crate::journal) fn apply(&self, m: &Mount, journal: &impl JournalLogReader,
        sb: &JournalSuperblock) -> Result<(), MountError> {
        let mut discarded: Vec<(u64,u64)> = Vec::new();
        let mut affected = BTreeSet::new();
        let mut ranges: BTreeMap<u32, Vec<LoggedExtent>> = BTreeMap::new();
        self.walk(journal, sb, m.sb.inode_size, |r| {
            if let Record::Range { phys, count, .. } = r {
                if count == 0 { return Err(MountError::BadBlock); }
                m.update_assigned_blocks(phys, count, true, |new| {
                    if let Some(last) = discarded.last_mut() {
                        if last.1 == new { last.1 += 1; return; }
                    }
                    discarded.push((new, new + 1));
                })?;
            }
            Ok(())
        })?;
        self.walk(journal, sb, m.sb.inode_size, |r| {
            match r {
                Record::Range { ino, logical, phys, count, unwritten } => {
                    if affected.contains(&ino) || m.replay_inode_present(ino)? {
                        affected.insert(ino);
                        ranges.entry(ino).or_default().push(LoggedExtent { logical, count, mapping: Some((phys, unwritten)) });
                    }
                }
                Record::RemoveRange { ino, logical, count } => {
                    if affected.contains(&ino) || m.replay_inode_present(ino)? {
                        affected.insert(ino);
                        ranges.entry(ino).or_default().push(LoggedExtent { logical, count, mapping: None });
                    }
                }
                Record::Inode { ino, bytes } => {
                    if let Some(changes) = ranges.remove(&ino) { m.replay_extent_ranges(ino, &changes, &mut discarded)?; }
                    m.restore_fc_inode(ino, bytes)?;
                    affected.insert(ino);
                }
                Record::Name { op, parent, ino, name } => {
                    for n in [parent, ino] {
                        if let Some(changes) = ranges.remove(&n) { m.replay_extent_ranges(n, &changes, &mut discarded)?; }
                    }
                    m.replay_dentry(op,parent,ino,name)?;
                }
                _ => {}
            }
            Ok(())
        })?;
        for (ino, changes) in ranges { m.replay_extent_ranges(ino, &changes, &mut discarded)?; }
        let mut retained = Vec::new();
        for ino in affected {
            let i = m.read_inode(ino)?;
            if i.i_flags & crate::inode::EXT4_EXTENTS_FL == 0 { continue; }
            m.restore_extent_bitmap(&i, &mut retained)?;
        }
        // Reuse across records and across inodes is legal. Free only the old
        // ownership that no replayed extent retained.
        retained.sort_unstable();
        discarded.sort_unstable();
        let mut used = 0;
        let mut previous = 0;
        for (start, end) in discarded {
            let mut from = previous.max(start);
            previous = previous.max(end);
            while from < end {
                while used < retained.len() && retained[used].1 <= from { used += 1; }
                let next = retained.get(used).copied().unwrap_or((end, end));
                if next.0 > from {
                    let stop = next.0.min(end);
                    m.set_assigned_blocks(from, (stop - from) as u32, false)?;
                    from = stop;
                } else { from = next.1; }
            }
        }
        Ok(())
    }
}

impl Mount {
    fn replay_inode_present(&self, ino: u32) -> Result<bool, MountError> {
        if ino > self.sb.inodes_count || (ino < self.sb.first_ino && ino != crate::superblock::EXT4_ROOT_INO)
            || self.sb.is_quota_inode(ino) || ino == self.sb.orphan_file_inum { return Ok(false); }
        self.inode_allocated(ino)
    }

    fn replay_dentry(&self, op: NameOp, parent: u32, ino: u32, name: &[u8]) -> Result<(), MountError> {
        if !self.replay_inode_present(parent)? || !self.replay_inode_present(ino)? { return Ok(()); }
        if name == b"." || name == b".." || name.contains(&0) || name.contains(&b'/') { return Err(MountError::BadBlock); }
        let mut child = self.read_inode(ino)?;
        let dir = self.read_inode(parent)?;
        let found = match self.lookup_in_dir(&dir, name) {
            Ok(n) => Some(n), Err(MountError::NotFound) => None, Err(error) => return Err(error),
        };
        if op == NameOp::Unlink {
            if let Some(found) = found {
                if found == ino { self.dir_unlink_in_transaction(parent, name)?; }
                if self.adjust_nlink_in_transaction(ino, -1)? == 0 { self.orphan_add(ino)?; }
            }
        } else {
            if op == NameOp::Create && child.is_dir() { self.restore_directory_dot_entries(&mut child, parent)?; }
            if found.is_none() {
                self.dir_link_in_transaction_with_inode(&dir, name, ino, crate::dir::dirent_dt(&child))?;
                if op == NameOp::Link && self.adjust_nlink_in_transaction(ino, 1)? == 1 {
                    self.orphan_del(ino)?;
                }
            }
            if op == NameOp::Create {
                self.adjust_nlink_in_transaction(ino, 1 - i32::from(child.links_count))?;
            }
        }
        Ok(())
    }
}
