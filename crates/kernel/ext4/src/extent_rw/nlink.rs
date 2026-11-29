use crate::timestamp::{I_CTIME, I_CTIME_EXTRA, set_xtime};
use crate::mount::{Mount, MountError};

impl Mount {
    /// Bump or decrement the link count of an inode, saturating at zero.
    /// # C: O(1) I/O
    pub fn adjust_nlink(&self, ino: u32, delta: i32) -> Result<u16, MountError> {
        self.run_journaled(|m| m.adjust_nlink_in_transaction(ino, delta))
    }

    /// Adjust a link count inside an already-open journal transaction. # C: O(1) I/O
    pub(crate) fn adjust_nlink_in_transaction(&self, ino: u32, delta: i32) -> Result<u16, MountError> {
        self.adjust_nlink_ctime_in_transaction(ino, delta, None)
    }

    /// Persist the link count and optional change time together. # C: O(1) inode I/O
    pub(crate) fn adjust_nlink_ctime_in_transaction(
        &self, ino: u32, delta: i32, ctime: Option<vfs::Timespec64>,
    ) -> Result<u16, MountError> {
        let (mut bytes, _) = self.read_inode_bytes(ino)?;
        let cur = u16::from_le_bytes([bytes[0x1A], bytes[0x1B]]);
        let new = if delta >= 0 {
            cur.saturating_add(delta as u16)
        } else {
            cur.saturating_sub((-delta) as u16)
        };
        bytes[0x1A..0x1C].copy_from_slice(&new.to_le_bytes());
        if let Some(now) = ctime {
            set_xtime(&mut bytes, self.sb.inode_size as usize, I_CTIME, I_CTIME_EXTRA, now);
        }
        self.write_inode_bytes(ino, &bytes)?;
        Ok(new)
    }
}
