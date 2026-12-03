//! Top-level regular-file write admission shared by buffered and direct I/O.

use crate::mount::{Mount, MountError};

impl Mount {
    /// Write hidden fs-verity bytes through the ordinary mapper while keeping
    /// the visible inode size unchanged in the same journal transaction.
    pub(crate) fn write_verity_metadata(&self, ino: u32, visible_size: u64, off: u64,
        data: &[u8], crypt: Option<&fscrypt::Info>) -> Result<(), MountError> {
        let mut written = 0usize;
        while written < data.len() {
            let start = off.checked_add(written as u64).ok_or(MountError::BadBlock)?;
            let limit = (data.len() - written).min(super::super::DATA_WRITE_CLUSTER_BYTES);
            let (len, credits) = self.write_credit_window(ino, start, limit)?;
            self.run_journaled(credits, |m| {
                m.write_at_inner(ino, start, &data[written..written + len], None, crypt)?;
                m.set_inode_size(ino, visible_size)
            })?;
            written += len;
        }
        Ok(())
    }

    /// Write plaintext through the canonical mapper under optional fscrypt state.
    /// # C: O(file growth + N_blocks_in_range) I/O
    pub(crate) fn write_at_crypt(&self, ino: u32, off: u64, data: &[u8],
        crypt: Option<&fscrypt::Info>) -> Result<(), MountError> {
        if self.current_handle() {
            return self.run_journaled_joined(|m| m.write_at_inner(ino, off, data, None, crypt).map(|_| ()));
        }
        let mut written = 0;
        while written < data.len() {
            let start = off.checked_add(written as u64).ok_or(MountError::BadBlock)?;
            let limit = (data.len() - written).min(super::super::DATA_WRITE_CLUSTER_BYTES);
            let (len, credits) = self.write_credit_window(ino, start, limit)?;
            self.run_journaled(credits, |m| m.write_at_inner(ino, start,
                &data[written..written + len], None, crypt).map(|_| ()))?;
            written += len;
        }
        Ok(())
    }
}
