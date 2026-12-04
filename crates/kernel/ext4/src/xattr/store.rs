use alloc::{string::String, vec::Vec};
use crate::mount::{Mount, MountError};
use super::{external, collect_ea_inode_refs, encode_ibody, BLOCK_HDR_LEN,
            DEFAULT_EXTRA_ISIZE, EXT4_GOOD_OLD_INODE_SIZE};

impl Mount {
    /// Persist the full xattr set (Linux `ext4_xattr_set_handle` placement): try
    /// the IBODY first; on overflow spill ALL on-disk entries to the EXTERNAL
    /// block (`i_file_acl`), allocating one if needed and stamping its
    /// header/hash/csum. When everything fits IBODY, any previously-allocated
    /// external block is freed (else its stale entries would resurface, since
    /// `load_xattrs` reads the block too). One journaled transaction. `NoSpace`
    /// if the entries fit neither IBODY nor one external block. # C: O(N) + I/O
    pub fn store_xattrs(&self, ino: u32, entries: &[(String, Vec<u8>)]) -> Result<(), MountError> {
        self.store_xattrs_with_update(ino, entries, None, || Ok(()))
    }

    /// One publication owns xattrs and optional mode/time, then notifies the live inode.
    /// # C: O(entries + affected metadata)
    pub(crate) fn store_xattrs_with_update(&self, ino: u32, entries: &[(String, Vec<u8>)],
        update: Option<super::XattrUpdate>, mut published: impl FnMut() -> Result<(), MountError>) -> Result<(), MountError>
    {
        let isize = self.sb.inode_size as usize;
        if isize <= EXT4_GOOD_OLD_INODE_SIZE { return Err(MountError::NoSpace); }
        let bs = self.sb.block_size as usize;
        self.run_journaled_planned(|m| m.xattr_credits(ino, entries), |m| {
            let mut provisional = super::provisional::Provisional::new(m);
            let result = (|| {
            let (mut bytes, _off) = m.read_inode_bytes(ino)?;
            let mut extra = Self::extra_isize_of(&bytes, isize);
            if extra == 0 {
                if EXT4_GOOD_OLD_INODE_SIZE + DEFAULT_EXTRA_ISIZE + 4 > isize {
                    return Err(MountError::NoSpace);
                }
                bytes[0x80..0x82].copy_from_slice(&(DEFAULT_EXTRA_ISIZE as u16).to_le_bytes());
                extra = DEFAULT_EXTRA_ISIZE;
            }
            let hdr_off = EXT4_GOOD_OLD_INODE_SIZE + extra;
            let old_facl = Self::file_acl_of(&bytes);
            let old_image = if old_facl == 0 { None } else {
                Some(m.read_metadata_block(old_facl)?)
            };
            let original_sectors = crate::inode::i_blocks(&bytes, &m.sb)?;
            let mut old_ea = Vec::new();
            m.collect_ibody_ea_refs(&bytes, &mut old_ea);
            let ibody_ea = old_ea.clone();
            let mut block_ea = Vec::new();
            if let Some(image) = old_image.as_ref() {
                collect_ea_inode_refs(image, BLOCK_HDR_LEN, image.len(), &mut block_ea);
                old_ea.extend_from_slice(&block_ea);
            }
            // Try IBODY-only. Encode into the live buffer; on overflow the buffer
            // is discarded (re-read) before the external path.
            if encode_ibody(&mut bytes, hdr_off, isize, entries).is_ok() {
                if old_facl != 0 { m.detach_external_block(&mut bytes)?; }
                let current_sectors = crate::inode::i_blocks(&bytes, &m.sb)?;
                let old_ea_sectors = old_ea.iter().try_fold(0u32, |sum, ea_ino|
                    Ok::<u32, MountError>(sum.checked_add(m.ea_inode_sectors(*ea_ino)?).ok_or(MountError::BadBlock)?))?;
                let new_sectors = current_sectors.checked_sub(u64::from(old_ea_sectors)).ok_or(MountError::BadBlock)?;
                crate::inode::set_i_blocks(&mut bytes, &m.sb, new_sectors)?;
                let retired = m.replace_xattr_storage(ino, &bytes, None, (old_facl != 0).then_some(old_facl),
                    false, &ibody_ea, &block_ea, 0, update)?;
                published()?;
                for ea in retired { m.reclaim_detached_ea_inode(ea)?; }
                return Ok(());
            }
            // IBODY overflow → external block. Re-read to drop the partial encode.
            let (mut bytes, _off) = m.read_inode_bytes(ino)?;
            encode_ibody(&mut bytes, hdr_off, isize, &[]).map_err(|_| MountError::NoSpace)?;
            let mut ea = Vec::new();
            let mut new_ea_sectors = 0u32;
            if m.live_feature_incompat() & crate::superblock::INCOMPAT_EA_INODE != 0 {
                for index in external::external_value_indices(entries, bs)? {
                    let (name, value) = &entries[index];
                    let (ea_ino, _) = m.lookup_create_ea_inode(ino, value)?;
                    provisional.value(ea_ino);
                    let hash = m.ea_value_hash(value);
                    ea.push((name.clone(), ea_ino, hash));
                    let value_sectors = m.sb.cluster_sectors_for_bytes(value.len() as u64)
                        .and_then(|sectors| u32::try_from(sectors).ok()).ok_or(MountError::BadBlock)?;
                    new_ea_sectors = new_ea_sectors.checked_add(value_sectors).ok_or(MountError::BadBlock)?;
                }
            }
            let mut blk = external::encode_block_with_ea(entries, &ea, bs)
                .map_err(|_| MountError::NoSpace)?;
            let cached = m.xattr_cache_find(&blk);
            let shared = cached.as_ref().filter(|lease| lease.id() != old_facl);
            let same_old = cached.as_ref().is_some_and(|lease| lease.id() == old_facl);
            let block_nr = if old_facl != 0 && (same_old || (shared.is_none() && m.xattr_block_make_private(old_facl)?)) {
                // An unshared block is the inode's private xattr storage and
                // may be rewritten in place. Byte-identical shared storage
                // needs no mutation and remains attached as-is.
                old_facl
            } else if let Some(lease) = shared {
                // Linux mbcache shares the existing physical block, but the
                // inode still owns one i_blocks charge for its reference.
                m.attach_external_block(&mut bytes, lease.id())?;
                lease.id()
            } else {
                let b = m.alloc_block(0)?;
                provisional.block(b);
                m.attach_external_block(&mut bytes, b)?;
                b
            };
            let rewrite = !same_old && shared.is_none();
            if rewrite {
                crate::csum::stamp_xattr_block_csum(&m.sb, block_nr, &mut blk);
            }
            let old_ea_sectors = old_ea.iter().try_fold(0u32, |sum, ea_ino|
                Ok::<u32, MountError>(sum.checked_add(m.ea_inode_sectors(*ea_ino)?).ok_or(MountError::BadBlock)?))?;
            let new_sectors = original_sectors.checked_sub(u64::from(old_ea_sectors))
                .and_then(|value| value.checked_add(u64::from(new_ea_sectors)))
                .and_then(|value| value.checked_add(if old_facl == 0 { m.sb.sectors_per_cluster() } else { 0 }))
                .ok_or(MountError::BadBlock)?;
            crate::inode::set_i_blocks(&mut bytes, &m.sb, new_sectors)?;
            let storage = if rewrite { Some(super::lifecycle::NewXattrBlock::Write(block_nr, blk.as_slice())) }
                else { shared.map(super::lifecycle::NewXattrBlock::Share) };
            if !rewrite { provisional.release_values()?; }
            let retired = m.replace_xattr_storage(ino, &bytes, storage,
                (old_facl != 0 && block_nr != old_facl).then_some(old_facl),
                rewrite && block_nr == old_facl, &ibody_ea, &block_ea, ea.len() as u64, update)?;
            provisional.published();
            published()?;
            if rewrite { m.xattr_cache_insert(block_nr, &blk); }
            for ea in retired { m.reclaim_detached_ea_inode(ea)?; }
            Ok(())
            })();
            if result.is_err() { provisional.cleanup()?; }
            result
        })
    }

}
