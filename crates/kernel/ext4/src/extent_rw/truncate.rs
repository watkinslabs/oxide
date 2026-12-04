use crate::inode;
use crate::extent_rw::meta::InodeMetaUpdate;
use crate::mount::{Mount, MountError};

impl Mount {
    /// Truncate `ino` to `new_len`, freeing trailing data and extent metadata.
    /// # C: O(N_extents) + N_blocks_freed I/O
    pub fn truncate_inode(&self, ino: u32, new_len: u64) -> Result<(), MountError> {
        let inode = self.read_inode(ino)?;
        self.truncate_inode_inner(inode, inode.size, new_len, None, true, true, &mut None).map(|_| ())
    }

    /// Buffered writes can extend i_size before writeback updates the disk inode.
    /// The caller samples the live EOF under the mapping invalidate lock.
    pub(crate) fn truncate_file_inode(&self, ino: u32, old_size: u64, new_len: u64, meta: Option<InodeMetaUpdate>)
        -> Result<u64, MountError>
    {
        self.truncate_inode_inner(self.read_inode(ino)?, old_size, new_len, meta, true, true, &mut None)
    }

    /// Final-deletion truncate releases physical-block quota at the same
    /// boundary as its mapping. A later inode-finalization retry cannot lose it.
    pub(crate) fn truncate_inode_for_deletion(&self, ino: u32) -> Result<(), MountError> {
        let inode = self.read_inode(ino)?;
        // Device numbers and short symlink contents share i_block with
        // block maps. Only mapped data belongs to the truncate path.
        if inode.i_blocks == 0 || inode.fast_symlink_target().is_some() || !(inode.is_reg() || inode.is_dir() || inode.is_link()) {
            return Ok(());
        }
        self.truncate_inode_inner(inode, inode.size, 0, None, true, true, &mut None).map(|_| ())
    }

    /// # C: O(removed mapping windows + journal I/O)
    pub(crate) fn truncate_inode_inner(&self, mut inode: inode::Inode, old_size: u64, new_len: u64,
        meta: Option<InodeMetaUpdate>, account_quota: bool, backing_edges: bool,
        published: &mut Option<u64>)
        -> Result<u64, MountError>
    {
        let bs = self.sb.block_size as u64;
        let ino = inode.ino;
        // Inline payload bytes must be converted before truncate chooses an
        // extent or legacy pointer-tree owner; they are never indirect roots.
        if inode.i_flags & inode::EXT4_INLINE_DATA_FL != 0 {
            self.convert_range_inline(&inode, None)?;
            inode = self.read_inode(ino)?;
        }
        if new_len > old_size {
            // Growth exposes zeros without allocating the new EOF block.
            if backing_edges && old_size % bs != 0 {
                self.zero_block_part(&inode, old_size, (new_len - old_size).min(bs - old_size % bs))?;
            }
            return self.set_inode_size_with_meta_count(ino, new_len, meta);
        }
        // Even an unchanged EOF can have KEEP_SIZE extents beyond it.
        self.release_inode_prealloc(ino)?;
        let result = self.retire_extent_windows(ino, new_len.div_ceil(bs)..1u64 << 32,
            Some(new_len), meta, account_quota, published, &mut None);
        if backing_edges && new_len % bs != 0 && (result.is_ok() || published.is_some()) {
            let current = self.read_inode(ino)?;
            self.zero_block_part(&current, new_len, bs - new_len % bs)?;
        }
        result
    }
}
