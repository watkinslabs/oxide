//! One regular-file truncate preparation and cache/accounting completion owner.
use vfs::{Inode, KResult};
use super::data::Ext4FileData;
use crate::extent_rw::meta::InodeMetaUpdate;

/// Caller retains inode, DIO and mapping exclusion through publication/completion.
/// Warning delivery runs after the caller drops its mapping exclusion. # C: O(mapping work + affected cache pages)
pub(super) fn truncate_regular(inode: &Inode, data: &Ext4FileData, size: u64,
    meta: Option<InodeMetaUpdate>) -> KResult<vfs::quota::DquotWarns>
{
    // Growth must retire cached post-EOF bytes as well as shrink tails.
    let cache = data.frames.prepare_cache_truncate(size.min(inode.size()))?;
    let reserved = data.frames.delayed.prepare_truncate(&data.st.mount, data.ino, size)
        .map_err(|error| super::regular::fs_err(&data.st, error))?;
    let sectors = data.st.mount.truncate_file_inode(data.ino, inode.size(), size, meta)
        .map_err(|error| super::regular::fs_err(&data.st, error))?;
    let warnings = reserved.complete();
    super::data::publish_size(inode, size);
    inode.set_blocks(sectors);
    cache.complete(inode);
    Ok(warnings)
}
