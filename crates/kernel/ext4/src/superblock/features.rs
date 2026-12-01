// Superblock feature predicates and checksum-seed selection.

use super::*;
use super::layout::COMPAT_SPARSE_SUPER2;

impl Superblock {
    /// True iff this fs uses ext4 extents (vs ext2/3 indirect blocks). # C: O(1)
    pub fn has_extents(&self) -> bool { self.feature_incompat & INCOMPAT_EXTENTS != 0 }

    /// Total block count, including the 64-bit high half. # C: O(1)
    pub fn blocks_count(&self) -> u64 {
        u64::from(self.blocks_count_lo) | u64::from(self.blocks_count_hi) << 32
    }

    /// True iff the filesystem uses metadata CRC32C. # C: O(1)
    pub fn has_metadata_csum(&self) -> bool {
        self.feature_ro_compat & RO_COMPAT_METADATA_CSUM != 0
    }

    /// Inode checksum words occupy creator-specific fields. # C: O(1)
    pub(crate) fn has_inode_csum(&self) -> bool {
        self.linux_inode_layout && self.has_metadata_csum()
    }

    /// Location of primary and backup superblocks. # C: O(log group)
    pub(crate) fn group_has_super(&self, group: u32) -> bool {
        if group == 0 { return true; }
        if self.feature_compat & COMPAT_SPARSE_SUPER2 != 0 {
            return self.backup_bgs.contains(&group);
        }
        if group == 1 || !self.has_sparse_super() { return true; }
        if group % 2 == 0 { return false; }
        [3, 5, 7].into_iter().any(|base| {
            let mut n = group;
            while n % base == 0 { n /= base; }
            n == 1
        })
    }

    /// True iff sparse-super backup layout is enabled. # C: O(1)
    pub fn has_sparse_super(&self) -> bool {
        self.feature_ro_compat & RO_COMPAT_SPARSE_SUPER != 0
    }

    /// True iff 48-bit or filesystem-block `i_blocks` encoding is enabled. # C: O(1)
    pub fn has_huge_file(&self) -> bool {
        self.feature_ro_compat & RO_COMPAT_HUGE_FILE != 0
    }

    /// True iff project-id quota and inheritance fields are meaningful. # C: O(1)
    pub fn has_project(&self) -> bool {
        self.feature_ro_compat & RO_COMPAT_PROJECT != 0
    }

    /// True iff hidden quota files are kernel-owned and mount-enabled. # C: O(1)
    pub fn has_quota(&self) -> bool {
        self.feature_ro_compat & RO_COMPAT_QUOTA != 0
    }

    /// Whether `ino` names one of the hidden quota files. # C: O(1)
    pub fn is_quota_inode(&self, ino: u32) -> bool {
        ino != 0 && (ino == self.usr_quota_inum || ino == self.grp_quota_inum
            || ino == self.prj_quota_inum)
    }

    /// True iff legacy GDT CRC16 is enabled. # C: O(1)
    pub fn has_gdt_csum(&self) -> bool {
        self.feature_ro_compat & RO_COMPAT_GDT_CSUM != 0
    }

    /// Canonical metadata CRC32C seed. # C: O(16)
    pub fn metadata_csum_seed(&self) -> u32 {
        if self.feature_incompat & INCOMPAT_CSUM_SEED != 0 { self.stored_csum_seed }
        else { crc::crc32c_update(0xffff_ffff, &self.uuid) }
    }
}
