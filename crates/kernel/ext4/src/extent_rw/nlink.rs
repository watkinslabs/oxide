use crate::timestamp::{I_CTIME, I_CTIME_EXTRA, I_MTIME, I_MTIME_EXTRA, set_xtime};
use crate::mount::{Mount, MountError};

impl Mount {
    /// Bump or decrement the link count of an inode, saturating at zero.
    /// # C: O(1) I/O
    pub fn adjust_nlink(&self, ino: u32, delta: i32) -> Result<u16, MountError> {
        self.run_journaled(crate::JournalCredits::new(1, 0), |m| m.adjust_nlink_in_transaction(ino, delta))
    }

    /// Adjust a link count inside an already-open journal transaction. # C: O(1) I/O
    pub(crate) fn adjust_nlink_in_transaction(&self, ino: u32, delta: i32) -> Result<u16, MountError> {
        self.adjust_nlink_ctime_in_transaction(ino, delta, None)
    }

    /// Persist the link count and optional change time together. # C: O(1) inode I/O
    pub(crate) fn adjust_nlink_ctime_in_transaction(
        &self, ino: u32, delta: i32, ctime: Option<vfs::Timespec64>,
    ) -> Result<u16, MountError> {
        let offset = self.inode_byte_offset(ino)?;
        let mut nlink = 0;
        self.metadata_modify_ranges(&[(offset, self.sb.inode_size as usize)], |_, bytes| {
            nlink = self.modify_inode_nlink(ino, bytes, delta, ctime)?;
            Ok(())
        })?;
        self.mark_inode_dirty(ino, false);
        Ok(nlink)
    }

    /// Modify the current canonical inode slot as part of a prepared metadata
    /// publication. Callers retain the inode mutation lock. # C: O(inode_size)
    pub(crate) fn modify_inode_nlink(&self, ino: u32, bytes: &mut [u8], delta: i32,
        ctime: Option<vfs::Timespec64>) -> Result<u16, MountError>
    {
        self.modify_inode_nlink_times(ino, bytes, delta, ctime, None)
    }

    /// Compose link metadata and parent directory timestamps in one current
    /// inode slot. # C: O(inode_size)
    pub(crate) fn modify_inode_nlink_times(&self, ino: u32, bytes: &mut [u8], delta: i32,
        ctime: Option<vfs::Timespec64>, mtime: Option<vfs::Timespec64>) -> Result<u16, MountError>
    {
        #[cfg(not(target_os = "oxide-kernel"))]
        self.check_inode_write_for_tests(ino)?;
        let cur = u16::from_le_bytes([bytes[0x1A], bytes[0x1B]]);
        let new = if delta >= 0 { cur.saturating_add(delta as u16) }
            else { cur.saturating_sub((-delta) as u16) };
        bytes[0x1A..0x1C].copy_from_slice(&new.to_le_bytes());
        if let Some(now) = ctime {
            set_xtime(bytes, self.sb.inode_size as usize, I_CTIME, I_CTIME_EXTRA, now);
        }
        if let Some(now) = mtime {
            set_xtime(bytes, self.sb.inode_size as usize, I_MTIME, I_MTIME_EXTRA, now);
        }
        crate::csum::stamp_inode_csum(&self.sb, ino, bytes);
        Ok(new)
    }
}
