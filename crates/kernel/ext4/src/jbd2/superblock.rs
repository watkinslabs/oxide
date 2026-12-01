// Journal superblock: block 0 of the journal device. Two
// versions (v1 = 1024 bytes, v2 = 1024 bytes with feature words);
// we read the fields that matter for replay.
//
// All multi-byte fields are big-endian per JBD2 convention.

pub(crate) const FEATURE_COMPAT_OFFSET: usize = 0x24;
pub(crate) const FEATURE_INCOMPAT_OFFSET: usize = 0x28;
pub(crate) const CHECKSUM_TYPE_OFFSET: usize = 0x50;
pub(crate) const MAXLEN_OFFSET: usize = 0x10;
pub(crate) const NR_USERS_OFFSET: usize = 0x40;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct JournalSuperblock {
    /// JBD2 superblock format: 3 is the legacy 1024-byte form, 4 carries
    /// the feature words and checksum type.
    pub block_type: u32,
    /// Block size of the journal device in bytes.
    pub block_size:    u32,
    /// Total number of journal blocks (incl. superblock).
    pub maxlen:        u32,
    /// Reserved fast-commit blocks; zero unless the journal advertises this area.
    pub fc_blocks:     u32,
    /// First block index that holds log data (skip header + revoke
    /// reserved area). Set to 1 by default.
    pub first:         u32,
    /// Sequence number of the first transaction expected on log.
    pub sequence:      u32,
    /// Block index of the first transaction's descriptor.
    pub start:         u32,
    pub feature_compat:   u32,
    pub feature_incompat: u32,
    pub feature_ro:    u32,
    /// Journal UUID carried by the first tag of every descriptor block.
    pub uuid:          [u8; 16],
    /// `s_checksum_type`; crc32c (4) is required by checksum v2/v3.
    pub checksum_type: u8,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum JournalSuperblockError {
    Short,
    BadMagic,
    BadType,
    BadFeatures,
    BadChecksumType,
    BadGeometry,
    BadChecksum,
}

impl JournalSuperblock {
    /// Parse the journal superblock from `buf` (≥ 1024 bytes).
    /// # C: O(1)
    pub fn parse(buf: &[u8]) -> Result<Self, JournalSuperblockError> {
        if buf.len() < super::checksum::SUPERBLOCK_BYTES { return Err(JournalSuperblockError::Short); }
        // Header at offset 0..12.
        let magic = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != super::JBD2_MAGIC { return Err(JournalSuperblockError::BadMagic); }
        let bt = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        if bt != 3 && bt != 4 { return Err(JournalSuperblockError::BadType); }
        // Body at offset 12 onward.
        let mut uuid = [0u8; 16];
        if bt == 4 { uuid.copy_from_slice(&buf[0x30..0x40]); }
        let feature_compat = if bt == 4 { u32::from_be_bytes(buf[FEATURE_COMPAT_OFFSET..FEATURE_COMPAT_OFFSET + 4].try_into().unwrap()) } else { 0 };
        let feature_incompat = if bt == 4 { u32::from_be_bytes(buf[FEATURE_INCOMPAT_OFFSET..FEATURE_INCOMPAT_OFFSET + 4].try_into().unwrap()) } else { 0 };
        let feature_ro = if bt == 4 { u32::from_be_bytes(buf[0x2c..0x30].try_into().unwrap()) } else { 0 };
        if feature_incompat & !KNOWN_INCOMPAT != 0 || feature_ro != 0 { return Err(JournalSuperblockError::BadFeatures); }
        let maxlen = u32::from_be_bytes(buf[MAXLEN_OFFSET..MAXLEN_OFFSET + 4].try_into().unwrap());
        let first = u32::from_be_bytes(buf[0x14..0x18].try_into().unwrap());
        let start = u32::from_be_bytes(buf[0x1c..0x20].try_into().unwrap());
        let fc_blocks = if feature_incompat & JBD2_INCOMPAT_FAST_COMMIT == 0 { 0 } else {
            match u32::from_be_bytes(buf[0x54..0x58].try_into().unwrap()) { 0 => DEFAULT_FC_BLOCKS, n => n }
        };
        let full_end = maxlen.checked_sub(fc_blocks).ok_or(JournalSuperblockError::BadGeometry)?;
        if first == 0 || full_end <= first || (bt == 4 && full_end < MIN_JOURNAL_BLOCKS)
            || (start != 0 && !(first..full_end).contains(&start)) { return Err(JournalSuperblockError::BadGeometry); }
        let checksum_type = if bt == 4 { buf[CHECKSUM_TYPE_OFFSET] } else { 0 };
        let v1 = feature_compat & JBD2_COMPAT_CHECKSUM != 0;
        let v2 = feature_incompat & JBD2_INCOMPAT_CSUM_V2 != 0;
        let v3 = feature_incompat & JBD2_INCOMPAT_CSUM_V3 != 0;
        if (v2 && v3) || (v1 && (v2 || v3)) {
            return Err(JournalSuperblockError::BadFeatures);
        }
        if v2 || v3 {
            if checksum_type != super::checksum::JBD2_CRC32C_CHKSUM {
                return Err(JournalSuperblockError::BadChecksumType);
            }
            if buf.len() < super::checksum::SUPERBLOCK_BYTES {
                return Err(JournalSuperblockError::Short);
            }
            if !super::checksum::verify_zeroed_word(
                0xFFFF_FFFF,
                &buf[..super::checksum::SUPERBLOCK_BYTES],
                super::checksum::SUPERBLOCK_CHECKSUM_OFFSET,
            ) {
                return Err(JournalSuperblockError::BadChecksum);
            }
        }
        Ok(JournalSuperblock {
            block_type: bt,
            block_size:       u32::from_be_bytes([buf[0x0C], buf[0x0D], buf[0x0E], buf[0x0F]]),
            maxlen, fc_blocks, first,
            sequence:         u32::from_be_bytes([buf[0x18], buf[0x19], buf[0x1A], buf[0x1B]]),
            start,
            feature_compat,
            feature_incompat,
            feature_ro,
            uuid,
            checksum_type,
        })
    }

    /// Reserve the configured logical tail when beginning a new writable log.
    pub(crate) fn configured_fast_blocks(&self, raw: &[u8]) -> Result<u32, JournalSuperblockError> {
        if self.block_type != 4 { return Err(JournalSuperblockError::BadFeatures); }
        let count = u32::from_be_bytes(raw[0x54..0x58].try_into().unwrap());
        let count = if count == 0 { DEFAULT_FC_BLOCKS } else { count };
        if self.maxlen.saturating_sub(count) < MIN_JOURNAL_BLOCKS
            || self.maxlen.saturating_sub(count) <= self.first { return Err(JournalSuperblockError::BadGeometry); }
        Ok(count)
    }

    pub(crate) fn enable_fast_log(&mut self, raw: &mut [u8]) -> Result<(), JournalSuperblockError> {
        self.fc_blocks = self.configured_fast_blocks(raw)?;
        self.feature_incompat |= JBD2_INCOMPAT_FAST_COMMIT;
        raw[0x28..0x2c].copy_from_slice(&self.feature_incompat.to_be_bytes());
        Ok(())
    }

    /// Exclusive end of the circular full-transaction log. # C: O(1)
    pub fn full_log_end(&self) -> u32 { self.maxlen.saturating_sub(self.fc_blocks) }

    /// Appended fast-commit blocks are linear. The first reserved block is skipped.
    /// # C: O(1)
    pub fn fast_log(&self) -> core::ops::Range<u32> {
        self.full_log_end().saturating_add(1)..self.maxlen
    }

    /// Return the physical backing length only after validating the journal's view of it.
    /// # C: O(1)
    pub fn validate_backing(&self, block_size: u32, inode_blocks: u64) -> Result<(), JournalSuperblockError> {
        if self.block_size != block_size || u64::from(self.maxlen) > inode_blocks
            || self.maxlen - self.first < MIN_JOURNAL_BLOCKS - 1 {
            return Err(JournalSuperblockError::BadGeometry);
        }
        Ok(())
    }

    /// Returns `true` iff the journal needs replay (start != 0).
    /// Per linux/jbd2: `s_start = 0` means "log is clean".
    /// # C: O(1)
    pub fn needs_recovery(&self) -> bool { self.start != 0 }

    /// Validated checksum layout advertised by this journal.
    /// # C: O(1)
    pub fn checksum_mode(&self) -> super::checksum::ChecksumMode {
        if self.feature_incompat & JBD2_INCOMPAT_CSUM_V3 != 0 {
            super::checksum::ChecksumMode::V3
        } else if self.feature_incompat & JBD2_INCOMPAT_CSUM_V2 != 0 {
            super::checksum::ChecksumMode::V2
        } else if self.feature_compat & JBD2_COMPAT_CHECKSUM != 0 {
            super::checksum::ChecksumMode::V1
        } else {
            super::checksum::ChecksumMode::None
        }
    }

    /// Select the JBD2 checksum feature set used by future transactions.
    /// Existing log replay must happen before this is called: changing the
    /// feature words while `s_start` names an old-format transaction would
    /// make the recovery reader interpret that transaction incorrectly.
    /// # C: O(1)
    pub fn set_checksum_mode(&mut self, mode: super::checksum::ChecksumMode) {
        self.feature_compat &= !JBD2_COMPAT_CHECKSUM;
        self.feature_incompat &= !(JBD2_INCOMPAT_CSUM_V2 | JBD2_INCOMPAT_CSUM_V3);
        self.checksum_type = 0;
        match mode {
            super::checksum::ChecksumMode::V1 => {
                self.feature_compat |= JBD2_COMPAT_CHECKSUM;
                self.checksum_type = super::checksum::JBD2_CRC32_CHKSUM;
            }
            super::checksum::ChecksumMode::V2 => {
                self.feature_incompat |= JBD2_INCOMPAT_CSUM_V2;
                self.checksum_type = super::checksum::JBD2_CRC32C_CHKSUM;
            }
            super::checksum::ChecksumMode::V3 => {
                self.feature_incompat |= JBD2_INCOMPAT_CSUM_V3;
                self.checksum_type = super::checksum::JBD2_CRC32C_CHKSUM;
            }
            super::checksum::ChecksumMode::None => {}
        }
    }

    /// Re-stamp the 1024-byte journal superblock checksum after changing a
    /// dynamic field. No-op for unchecksummed/checksum-v1 journals.
    /// # C: O(1024)
    pub fn stamp_checksum(&self, buf: &mut [u8]) -> bool {
        if !self.checksum_mode().has_block_checksums() { return true; }
        if buf.len() < super::checksum::SUPERBLOCK_BYTES { return false; }
        super::checksum::stamp_zeroed_word(
            0xFFFF_FFFF,
            &mut buf[..super::checksum::SUPERBLOCK_BYTES],
            super::checksum::SUPERBLOCK_CHECKSUM_OFFSET,
        )
    }
}

/// JBD2 COMPAT feature bits per the on-disk journal superblock format.
pub const JBD2_COMPAT_CHECKSUM: u32 = 0x0001;

/// JBD2 INCOMPAT feature bits per the on-disk journal superblock format.
pub const JBD2_INCOMPAT_REVOKE:    u32 = 0x0001;
pub const JBD2_INCOMPAT_64BIT:     u32 = 0x0002;
pub const JBD2_INCOMPAT_ASYNC_COMMIT: u32 = 0x0004;
pub const JBD2_INCOMPAT_CSUM_V2:   u32 = 0x0008;
pub const JBD2_INCOMPAT_CSUM_V3:   u32 = 0x0010;
pub const JBD2_INCOMPAT_FAST_COMMIT: u32 = 0x0020;
const KNOWN_INCOMPAT: u32 = JBD2_INCOMPAT_REVOKE | JBD2_INCOMPAT_64BIT | JBD2_INCOMPAT_ASYNC_COMMIT
    | JBD2_INCOMPAT_CSUM_V2 | JBD2_INCOMPAT_CSUM_V3 | JBD2_INCOMPAT_FAST_COMMIT;
const DEFAULT_FC_BLOCKS: u32 = 256;
const MIN_JOURNAL_BLOCKS: u32 = 1024;

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sb(block_size: u32, maxlen: u32, first: u32, seq: u32, start: u32) -> std::vec::Vec<u8> {
        let mut v = std::vec![0u8; 1024];
        v[0..4].copy_from_slice(&super::super::JBD2_MAGIC.to_be_bytes());
        v[4..8].copy_from_slice(&3u32.to_be_bytes());  // v1 type
        v[0x0C..0x10].copy_from_slice(&block_size.to_be_bytes());
        v[0x10..0x14].copy_from_slice(&maxlen.to_be_bytes());
        v[0x14..0x18].copy_from_slice(&first.to_be_bytes());
        v[0x18..0x1C].copy_from_slice(&seq.to_be_bytes());
        v[0x1C..0x20].copy_from_slice(&start.to_be_bytes());
        v
    }

    #[test]
    fn parse_v1() {
        let b = build_sb(1024, 1024, 1, 1, 0);
        let sb = JournalSuperblock::parse(&b).unwrap();
        assert_eq!(sb.block_size, 1024);
        assert_eq!(sb.maxlen, 1024);
        assert_eq!(sb.start, 0);
        assert!(!sb.needs_recovery());
    }

    #[test]
    fn parse_needs_recovery() {
        let b = build_sb(4096, 8192, 1, 5, 100);
        let sb = JournalSuperblock::parse(&b).unwrap();
        assert!(sb.needs_recovery());
        assert_eq!(sb.start, 100);
    }

    #[test]
    fn parse_v2_retains_descriptor_uuid() {
        let uuid = [0x5Au8; 16];
        let mut b = build_sb(4096, 8192, 1, 5, 100);
        b[4..8].copy_from_slice(&4u32.to_be_bytes());
        b[0x30..0x40].copy_from_slice(&uuid);
        let sb = JournalSuperblock::parse(&b).unwrap();
        assert_eq!(sb.uuid, uuid);
    }

    #[test]
    fn parse_checksum_v3_verifies_superblock() {
        let mut b = build_sb(4096, 8192, 1, 5, 100);
        b[4..8].copy_from_slice(&4u32.to_be_bytes());
        b[0x28..0x2C].copy_from_slice(&JBD2_INCOMPAT_CSUM_V3.to_be_bytes());
        b[0x50] = super::super::checksum::JBD2_CRC32C_CHKSUM;
        assert!(super::super::checksum::stamp_zeroed_word(
            0xFFFF_FFFF, &mut b, super::super::checksum::SUPERBLOCK_CHECKSUM_OFFSET));
        let sb = JournalSuperblock::parse(&b).unwrap();
        assert_eq!(sb.checksum_mode(), super::super::checksum::ChecksumMode::V3);
        b[0x60] ^= 1;
        assert_eq!(JournalSuperblock::parse(&b), Err(JournalSuperblockError::BadChecksum));
    }

    #[test]
    fn checksum_mode_mutation_selects_linux_feature_sets() {
        let mut sb = JournalSuperblock::parse(&build_sb(4096, 8192, 1, 1, 0)).unwrap();
        sb.block_type = 4;
        sb.set_checksum_mode(super::super::checksum::ChecksumMode::V3);
        assert_eq!(sb.checksum_mode(), super::super::checksum::ChecksumMode::V3);
        assert_eq!(sb.checksum_type, super::super::checksum::JBD2_CRC32C_CHKSUM);
        sb.set_checksum_mode(super::super::checksum::ChecksumMode::V1);
        assert_eq!(sb.checksum_mode(), super::super::checksum::ChecksumMode::V1);
        assert_eq!(sb.checksum_type, super::super::checksum::JBD2_CRC32_CHKSUM);
        sb.set_checksum_mode(super::super::checksum::ChecksumMode::None);
        assert_eq!(sb.checksum_mode(), super::super::checksum::ChecksumMode::None);
        assert_eq!(sb.checksum_type, 0);
    }

    #[test]
    fn rejects_bad_magic() {
        let b = std::vec![0u8; 1024];
        assert_eq!(JournalSuperblock::parse(&b), Err(JournalSuperblockError::BadMagic));
    }
}
