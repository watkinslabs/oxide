use alloc::vec::Vec;
use crate::{inode::{self, Extent, I_BLOCK_LEN}, Mount, MountError};
use crate::extent_rw::meta::InodeMetaUpdate;
use super::{plan::Change, tree::TreeEdit};

impl TreeEdit<'_> {
    fn plan(&mut self, root: &[u8; I_BLOCK_LEN], change: Change<'_>, old: u64)
        -> Result<([u8; I_BLOCK_LEN], u64), MountError>
    {
        let root = self.apply(root, change)?;
        let retired_metadata = self.freed.len() as u64;
        let removed_data = self.finish_data_frees(change)?;
        let cluster_sectors = self.mount.sb.sectors_per_cluster();
        let added = (self.fresh.len() as u64).checked_mul(cluster_sectors).ok_or(MountError::BadBlock)?;
        let removed = retired_metadata.checked_mul(cluster_sectors)
            .and_then(|metadata| metadata.checked_add(removed_data)).ok_or(MountError::BadBlock)?;
        let sectors = old.checked_add(added).and_then(|sectors| sectors.checked_sub(removed)).ok_or(MountError::BadBlock)?;
        Ok((root, sectors))
    }

    fn commit(mut self, raw: &mut Vec<u8>, root: [u8; I_BLOCK_LEN], sectors: u64,
        size: Option<u64>, meta: Option<InodeMetaUpdate>, account_quota: bool) -> Result<(u64, u64), MountError>
    {
        let old = inode::i_blocks(raw, &self.mount.sb)?;
        let mut charged = false;
        let result = (|| {
            if account_quota && old != sectors {
                self.mount.account_i_blocks_delta64(self.ino, old, sectors)?;
                charged = true;
            }
            self.prepare()?;
            if !self.zeroes.is_empty() {
                let inode = inode::Inode::parse(raw, &self.mount.sb)?;
                for zero in &self.zeroes { zero.apply(self.mount, &inode)?; }
            }
            let offset = self.mount.inode_byte_offset(self.ino)?;
            let mut ranges: Vec<_> = self.writes.iter().map(|block|
                (block.target_lba * u64::from(self.mount.sb.block_size), block.data.len())).collect();
            ranges.push((offset, self.mount.sb.inode_size as usize));
            let mut next = Vec::new();
            let delta = i128::from(sectors) - i128::from(old);
            let mut published_counts = (old, sectors);
            self.mount.free_blocks_with_metadata_modify(&self.freed, &ranges, |index, bytes| {
                if let Some(node) = self.writes.get(index) { bytes.copy_from_slice(&node.data); return Ok(()); }
                #[cfg(not(target_os = "oxide-kernel"))]
                self.mount.check_inode_write_for_tests(self.ino)?;
                let current = inode::i_blocks(bytes, &self.mount.sb)?;
                let updated = u64::try_from(i128::from(current) + delta).map_err(|_| MountError::BadBlock)?;
                inode::set_i_blocks(bytes, &self.mount.sb, updated)?;
                published_counts = (current, updated);
                bytes[0x28..0x28 + I_BLOCK_LEN].copy_from_slice(&root);
                if let Some(size) = size {
                    bytes[0x04..0x08].copy_from_slice(&(size as u32).to_le_bytes());
                    bytes[0x6c..0x70].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
                }
                if let Some(meta) = meta { self.mount.stamp_inode_meta_fields(bytes, meta); }
                crate::csum::stamp_inode_csum(&self.mount.sb, self.ino, bytes);
                // This final range always runs before publication. Retain the
                // actual merged image for the caller only after success.
                next.extend_from_slice(bytes);
                Ok(())
            })?;
            *raw = next;
            self.mount.mark_inode_dirty(self.ino, true);
            Ok(published_counts)
        })();
        if let Err(error) = result {
            let error = if charged { self.mount.rollback_i_blocks_delta64(self.ino, sectors, old, error) } else { error };
            self.abort()?;
            return Err(error);
        }
        result
    }
}

impl Mount {
    /// Edit only affected extent paths; inode geometry and every returned
    /// bitmap bit become visible in the same metadata publication.
    /// # C: O(affected nodes + retired blocks)
    pub(in crate::extent_rw) fn mutate_extent_range(&self, ino: u32, change: Change<'_>,
        size: Option<u64>, meta: Option<InodeMetaUpdate>, account_quota: bool) -> Result<(u64, u64), MountError>
    {
        self.mutate_extent_range_if(ino, change, size, meta, account_quota, || Ok(true))
    }

    pub(in crate::extent_rw) fn mutate_extent_range_if(&self, ino: u32, change: Change<'_>,
        size: Option<u64>, meta: Option<InodeMetaUpdate>, account_quota: bool,
        may_zeroout: impl FnOnce() -> Result<bool, MountError>) -> Result<(u64, u64), MountError> {
        let (mut raw, _) = self.read_inode_bytes(ino)?;
        let result = self.apply_extent_range(ino, &mut raw, change, size, meta, account_quota, None);
        if matches!(change, Change::State { .. }) {
            if let Err(error @ (MountError::NoSpace | MountError::Quota(vfs::VfsError::Edquot))) = result {
                // The failed plan/publication has released its unpublished
                // split nodes. Prepare a no-allocation state edit from the
                // original root, including quota-denied metadata splits.
                if !may_zeroout()? { return Err(error); }
                return self.apply_extent_range(ino, &mut raw, change, size, meta, account_quota, Some(error));
            }
        }
        result
    }

    fn apply_extent_range(&self, ino: u32, raw: &mut Vec<u8>, change: Change<'_>,
        size: Option<u64>, meta: Option<InodeMetaUpdate>, account_quota: bool, split_error: Option<MountError>)
        -> Result<(u64, u64), MountError>
    {
        let old = inode::i_blocks(raw, &self.sb)?;
        let mut root = [0; I_BLOCK_LEN];
        root.copy_from_slice(&raw[0x28..0x28 + I_BLOCK_LEN]);
        let mut edit = TreeEdit::new(self, ino, Self::inode_generation(raw));
        if let Some(error) = split_error {
            let eof = inode::Inode::parse(raw, &self.sb)?.size.div_ceil(u64::from(self.sb.block_size));
            edit.conversion_fallback = Some((error, eof));
        }
        let prepared = edit.plan(&root, change, old);
        let split_error = edit.conversion_fallback.map(|(error, _)| error);
        match prepared {
            Ok((root, sectors)) => {
                if root == raw[0x28..0x28 + I_BLOCK_LEN] && edit.writes.is_empty()
                    && edit.freed.is_empty() && edit.fresh.is_empty() && edit.zeroes.is_empty()
                    && size.is_none() && meta.is_none()
                { return Ok((old, old)); }
                edit.commit(raw, root, sectors, size, meta, account_quota)
                    .map_err(|error| split_error.unwrap_or(error))
            },
            Err(error) => { edit.abort()?; Err(split_error.unwrap_or(error)) }
        }
    }

    /// Full-map replacement belongs to replay, rather than small
    /// range edits. Retire the old metadata nodes with the replacement root.
    /// # C: O(old metadata nodes + replacement extents)
    pub(in crate::extent_rw) fn write_extent_tree(&self, ino: u32, raw: &mut Vec<u8>, extents: &[Extent],
        replay_discarded: Option<&mut Vec<(u64, u64)>>) -> Result<(u64, u64), MountError> {
        let mut old = [0; I_BLOCK_LEN];
        old.copy_from_slice(&raw[0x28..0x28 + I_BLOCK_LEN]);
        let h = inode::parse_extent_header(&old)?;
        inode::i_blocks(raw, &self.sb)?;
        let mut edit = TreeEdit::new(self, ino, Self::inode_generation(raw));
        let prepared = (|| {
            self.collect_extent_meta(ino, Self::inode_generation(raw), &old, &h, &mut edit.freed)?;
            let root = edit.replace(extents)?;
            let data_clusters = super::clusters::extent_cluster_count(&self.sb, extents)?;
            let blocks = data_clusters.checked_add(edit.fresh.len() as u64).ok_or(MountError::BadBlock)?;
            let xattrs = u64::from(self.xattr_sectors(raw)?);
            let sectors = blocks.checked_mul(self.sb.sectors_per_cluster())
                .and_then(|sectors| sectors.checked_add(xattrs))
                .ok_or(MountError::BadBlock)?;
            Ok((root, sectors))
        })();
        match prepared {
            Ok((root, sectors)) => {
                // Replay reconciles cross-record/cross-inode reuse only after
                // every retained map is restored. That existing owner receives
                // obsolete metadata after this replacement actually publishes.
                let deferred = if replay_discarded.is_some() { core::mem::take(&mut edit.freed) } else { Vec::new() };
                let result = edit.commit(raw, root, sectors, None, None, true)?;
                if let Some(discarded) = replay_discarded { discarded.extend(deferred.into_iter().map(|block| (block, block + 1))); }
                Ok(result)
            }
            Err(error) => { edit.abort()?; Err(error) }
        }
    }
}
