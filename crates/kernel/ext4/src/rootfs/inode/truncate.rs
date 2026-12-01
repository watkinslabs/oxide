//! One regular-file truncate preparation and cache/accounting completion owner.
use vfs::{Inode, KResult};
use super::data::Ext4FileData;
use crate::extent_rw::meta::InodeMetaUpdate;

/// Caller retains inode, DIO and mapping exclusion through publication/completion.
/// Warning delivery runs after the caller drops its mapping exclusion. # C: O(mapping work + affected cache pages)
pub(super) fn truncate_regular(inode: &Inode, data: &Ext4FileData, size: u64,
    meta: Option<InodeMetaUpdate>, warnings: &mut vfs::quota::DquotWarns) -> KResult<()>
{
    // Growth must retire cached post-EOF bytes as well as shrink tails.
    let cache = data.frames.prepare_cache_truncate(size.min(inode.size()))?;
    let reserved = data.frames.delayed.prepare_truncate(&data.st.mount, data.ino, size)
        .map_err(|error| super::regular::fs_err(&data.st, error))?;
    let raw = data.st.mount.read_inode(data.ino).map_err(|e| super::regular::fs_err(&data.st, e))?;
    let mut published = None;
    let old_size = inode.size();
    let bs = u64::from(data.st.mount.sb.block_size);
    if size > old_size && old_size % bs != 0 {
        data.frames.zero_mapped_range(old_size, size.min(old_size + bs - old_size % bs))?;
    } else if size < old_size && size % bs != 0 {
        data.frames.zero_mapped_range(size, size + bs - size % bs)?;
    }
    let result = data.st.mount.truncate_inode_inner(raw, old_size, size, meta, true, false,
        &mut published);
    if let Some(sectors) = result.as_ref().ok().copied().or(published) {
        // A later leaf can fail after the new EOF and orphan entry committed.
        // Complete the cache/reservation transition at that published EOF too.
        *warnings = reserved.complete();
        super::data::publish_size(inode, size);
        inode.set_blocks(sectors);
        cache.complete(inode);
    }
    result.map(|_| ()).map_err(|e| super::regular::fs_err(&data.st, e))
}
