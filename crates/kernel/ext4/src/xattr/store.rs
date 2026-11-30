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
        let isize = self.sb.inode_size as usize;
        if isize <= EXT4_GOOD_OLD_INODE_SIZE { return Err(MountError::NoSpace); }
        let bs = self.sb.block_size as usize;
        self.run_journaled(|m| {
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
            let original_sectors = Self::i_blocks_of(&bytes);
            let mut old_ea = Vec::new();
            m.collect_ibody_ea_refs(&bytes, &mut old_ea);
            let ibody_refs = old_ea.len();
            if let Some(image) = old_image.as_ref() {
                collect_ea_inode_refs(image, BLOCK_HDR_LEN, image.len(), &mut old_ea);
            }
            // Try IBODY-only. Encode into the live buffer; on overflow the buffer
            // is discarded (re-read) before the external path.
            if encode_ibody(&mut bytes, hdr_off, isize, entries).is_ok() {
                if old_facl != 0 { Self::detach_external_block(&mut bytes, bs); }
                let current_sectors = Self::i_blocks_of(&bytes);
                let old_ea_sectors = old_ea.iter().try_fold(0u32, |sum, ea_ino|
                    Ok::<u32, MountError>(sum.saturating_add(m.ea_inode_sectors(*ea_ino)?)))?;
                let new_sectors = current_sectors.saturating_sub(old_ea_sectors);
                bytes[0x1C..0x20].copy_from_slice(&new_sectors.to_le_bytes());
                m.write_inode_bytes(ino, &bytes)?;
                if old_facl != 0 {
                    m.release_xattr_block(old_facl, old_image.as_ref().expect("old xattr image"))?;
                }
                for &ea_ino in &old_ea[..ibody_refs] { m.put_ea_inode(ea_ino)?; }
                // Release usage only after both the inode and its old storage
                // have been updated. A failed free aborts this handle.
                return m.account_i_blocks_delta(ino, original_sectors, new_sectors);
            }
            // IBODY overflow → external block. Re-read to drop the partial encode.
            let (mut bytes, _off) = m.read_inode_bytes(ino)?;
            encode_ibody(&mut bytes, hdr_off, isize, &[]).map_err(|_| MountError::NoSpace)?;
            let mut ea = Vec::new();
            let mut new_ea_sectors = 0u32;
            if m.sb.feature_incompat & crate::superblock::INCOMPAT_EA_INODE != 0 {
                for index in external::external_value_indices(entries, bs)? {
                    let (name, value) = &entries[index];
                    let (ea_ino, _) = m.lookup_create_ea_inode(ino, value)?;
                    let hash = m.ea_value_hash(value);
                    ea.push((name.clone(), ea_ino, hash));
                    new_ea_sectors = new_ea_sectors.saturating_add(
                        (value.len().div_ceil(bs) as u32).saturating_mul(m.sb.sectors_per_block()));
                }
            }
            let mut blk = external::encode_block_with_ea(entries, &ea, bs)
                .map_err(|_| MountError::NoSpace)?;
            let old_sectors = Self::i_blocks_of(&bytes);
            let mut charged_sectors = old_sectors;
            let old_refs = if old_facl == 0 { 0 } else { m.xattr_block_refcount(old_facl)? };
            let cached = m.xattr_cache_find(&blk);
            let shared = cached.filter(|block| *block != old_facl);
            let same_old = cached == Some(old_facl);
            let mut allocated = false;
            let block_nr = if old_facl != 0 && (same_old || (old_refs == 1 && shared.is_none())) {
                // An unshared block is the inode's private xattr storage and
                // may be rewritten in place. Byte-identical shared storage
                // needs no mutation and remains attached as-is.
                old_facl
            } else if let Some(existing) = shared {
                // Linux mbcache shares the existing physical block, but the
                // inode still owns one i_blocks charge for its reference.
                blk = m.xattr_block_get(existing)?;
                Self::attach_external_block(&mut bytes, existing, bs);
                existing
            } else {
                charged_sectors = old_sectors.saturating_add(m.sb.sectors_per_block());
                m.account_i_blocks_delta(ino, old_sectors, charged_sectors)?;
                let b = match m.alloc_block(0) {
                    Ok(b) => b,
                    Err(e) => {
                        return Err(m.rollback_i_blocks_delta(ino, charged_sectors, old_sectors, e));
                    }
                };
                allocated = true;
                Self::attach_external_block(&mut bytes, b, bs);
                b
            };
            let rewrite = !same_old && shared.is_none();
            if rewrite {
                crate::csum::stamp_xattr_block_csum(&m.sb, block_nr, &mut blk);
            }
            if rewrite {
                if let Err(e) = m.metadata_write(block_nr * bs as u64, &blk) {
                    if allocated { let _ = m.free_block(block_nr); }
                    return if old_facl == 0 {
                        Err(m.rollback_i_blocks_delta(ino, charged_sectors, old_sectors, e))
                    } else { Err(e) };
                }
            }
            if let Err(e) = m.write_inode_bytes(ino, &bytes) {
                if allocated {
                    let _ = m.free_block(block_nr);
                }
                return if old_facl == 0 {
                    Err(m.rollback_i_blocks_delta(ino, charged_sectors, old_sectors, e))
                    } else { Err(e) };
            }
            let old_ea_sectors = old_ea.iter().try_fold(0u32, |sum, ea_ino|
                Ok::<u32, MountError>(sum.saturating_add(m.ea_inode_sectors(*ea_ino)?)))?;
            let current_sectors = Self::i_blocks_of(&bytes);
            let new_sectors = original_sectors.saturating_sub(old_ea_sectors)
                .saturating_add(new_ea_sectors)
                .saturating_add(if old_facl == 0 { m.sb.sectors_per_block() } else { 0 });
            if current_sectors != new_sectors {
                m.account_i_blocks_delta(ino, current_sectors, new_sectors)?;
                bytes[0x1C..0x20].copy_from_slice(&new_sectors.to_le_bytes());
                m.write_inode_bytes(ino, &bytes)?;
            }
            if old_facl != 0 && block_nr != old_facl {
                m.release_xattr_block(old_facl, old_image.as_ref().expect("old xattr image"))?;
            }
            // A physical entry owns an EA inode reference. Reusing an existing
            // xattr block created no entries; discard the provisional references.
            if !rewrite {
                for (_, ea_ino, _) in ea { m.put_ea_inode(ea_ino)?; }
            } else if block_nr == old_facl {
                for &ea_ino in &old_ea[ibody_refs..] { m.put_ea_inode(ea_ino)?; }
            }
            if rewrite {
                if block_nr != old_facl {
                    m.xattr_cache_insert(block_nr, &blk);
                } else {
                    m.xattr_cache_remove(old_facl, old_image.as_ref().expect("old xattr image"));
                    m.xattr_cache_insert(block_nr, &blk);
                }
            }
            for &ea_ino in &old_ea[..ibody_refs] { m.put_ea_inode(ea_ino)?; }
            Ok(())
        })
    }

}
