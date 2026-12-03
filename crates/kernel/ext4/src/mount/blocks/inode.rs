use crate::{gdt, inode::Inode, Mount, MountError};
#[cfg(feature = "debug-fillverify")]
use crate::inode::InodeError;

impl Mount {
    /// Decode an inode using the owner-width policy selected for this mount.
    /// # C: O(inode_size)
    pub(crate) fn parse_inode(&self, buf: &[u8]) -> Result<Inode, crate::inode::InodeError> {
        Inode::parse_nouid32(buf, &self.sb, self.behaviour().no_uid32,
            self.live_feature_incompat() & crate::superblock::INCOMPAT_EA_INODE != 0)
    }

    /// Read inode `ino` (1-indexed) from disk.
    /// # C: O(1) I/O + O(1) parse
    #[inline(never)]
    pub fn read_inode(&self, ino: u32) -> Result<Inode, MountError> {
        #[cfg(not(target_os = "oxide-kernel"))]
        if self.should_fail_inode_read_for_tests() { return Err(MountError::BlockIo); }
        let (group, idx) = gdt::locate_inode(&self.sb, ino)?;
        let (gd, unused) = self.group_desc_with_unused(group)?;
        let off_in_table = (idx as u64) * (self.sb.inode_size as u64);
        let byte_off = gd.inode_table * (self.sb.block_size as u64) + off_in_table;
        let ra = self.behaviour().inode_readahead_blks;
        if ra != 0 {
            let bs = self.sb.block_size as u64;
            // Linux ext4_iget does not readahead inode-table blocks belonging
            // only to the never-used tail (`bg_itable_unused`).  On lazy
            // initialized groups those blocks are deliberately not valid
            // inode contents yet, so warming them wastes I/O and cache space.
            let itable_unused = u64::from(unused)
                .min(u64::from(self.sb.inodes_per_group));
            let live_inodes = u64::from(self.sb.inodes_per_group).saturating_sub(itable_unused);
            let table_blocks = (live_inodes
                .saturating_mul(u64::from(self.sb.inode_size))
                .saturating_add(bs - 1)) / bs;
            let target = off_in_table / bs;
            let aligned = target & !(u64::from(ra) - 1);
            let start = gd.inode_table.saturating_add(aligned);
            let end = core::cmp::min(start.saturating_add(u64::from(ra)),
                                     gd.inode_table.saturating_add(table_blocks));
            if end > start {
                let target_cached = self.state.lock().metadata_image(gd.inode_table + target).is_some();
                if !target_cached {
                    self.prefetch_metadata_blocks_async(start, (end - start) as u32);
                }
            }
        }
        let buf = self.read_meta_byte_range(byte_off, self.sb.inode_size as usize)?;
        self.decode_inode_slot(ino, byte_off, &buf)
    }

    /// Decode an already-read canonical slot with checksum and inode identity.
    /// # C: O(inode_size)
    pub(crate) fn decode_inode_slot(&self, ino: u32, byte_off: u64, buf: &[u8]) -> Result<Inode, MountError> {
        // metadata_csum verify on read (Linux ext4_inode_csum_verify → EFSBADCRC):
        // refuse a slot whose stored i_checksum does not match a recompute rather
        // than silently trusting corrupt bytes. No-op without metadata_csum.
        if !crate::csum::verify_inode_csum(&self.sb, ino, &buf) {
            crate::mount::first_csum_failure(b"inode", ino as u64, byte_off);
            return Err(MountError::BadChecksum);
        }
        let mut node = match self.parse_inode(&buf) {
            Ok(node) => node,
            Err(error) => {
                #[cfg(feature = "debug-fillverify")]
                {
                    klog::write_raw(b"[FILLVERIFY] inode-parse failed ino=");
                    klog::write_dec_u64(ino as u64);
                    klog::write_raw(b" byte-off=");
                    klog::write_hex_u64(byte_off);
                    klog::write_raw(b" got=");
                    klog::write_dec_u64(buf.len() as u64);
                    klog::write_raw(b" need=");
                    klog::write_dec_u64(self.sb.inode_size as u64);
                    klog::write_raw(b" why=");
                    let label: &'static [u8] = match error {
                        InodeError::BadLen => b"bad-len",
                        InodeError::BadExtentMagic => b"bad-extent-magic",
                        InodeError::TooManyExtents => b"too-many-extents",
                    };
                    klog::write_raw(label);
                    klog::write_raw(b"\n");
                }
                return Err(MountError::Inode(error));
            }
        };
        node.ino = ino; // stamp so dir/extent-block verify can key the inode seed
        Ok(node)
    }

    /// Read `(i_flags, i_generation)` for `ino`; `i_flags` drives the htree
    /// (`EXT4_INDEX_FL`) branch; the generation keys the dir-block metadata_csum.
    /// # C: O(1) I/O
    pub fn inode_flags_gen(&self, ino: u32) -> Result<(u32, u32), MountError> {
        let (raw, _) = self.read_inode_bytes(ino)?;
        let flags = u32::from_le_bytes([raw[0x20], raw[0x21], raw[0x22], raw[0x23]]);
        let gen   = u32::from_le_bytes([raw[0x64], raw[0x65], raw[0x66], raw[0x67]]);
        Ok((flags, gen))
    }
}
