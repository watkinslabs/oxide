//! Mounted journal geometry and record format; live mount options are inputs only.
use crate::{jbd2::{JournalSuperblock, checksum::ChecksumMode}, mount_opts::Ext4Behaviour};
use crate::mount::MountError;
use crate::jbd2::superblock::{JBD2_INCOMPAT_64BIT, JBD2_INCOMPAT_ASYNC_COMMIT, FEATURE_COMPAT_OFFSET, FEATURE_INCOMPAT_OFFSET, CHECKSUM_TYPE_OFFSET};

#[derive(Clone, Copy)]
pub(crate) struct JournalFormat {
    block_size: u32,
    first: u32,
    maxlen: u32,
    fc_blocks: u32,
    bit64: bool,
    checksum: ChecksumMode,
    asynchronous: bool,
}

impl JournalFormat {
    /// Resolve once before replay or mutation, retaining no journal block cache.
    /// # C: O(1)
    pub(crate) fn resolve(header: &JournalSuperblock, raw: &[u8], options: Ext4Behaviour,
        sb: &crate::Superblock) -> Result<Self, MountError>
    {
        let metadata_csum = sb.has_metadata_csum();
        let fast_commit = sb.feature_compat & crate::superblock::COMPAT_FAST_COMMIT != 0;
        let enabled = options.journal_checksum.unwrap_or(metadata_csum) || options.journal_async_commit;
        let checksum = if enabled {
            if metadata_csum { ChecksumMode::V3 } else { ChecksumMode::V1 }
        } else { ChecksumMode::None };
        let fc_blocks = if fast_commit { header.configured_fast_blocks(raw)
            .map_err(super::map_journal_superblock_error)? } else { header.fc_blocks };
        Ok(Self { block_size: header.block_size, first: header.first, maxlen: header.maxlen,
            fc_blocks, bit64: (header.feature_incompat & JBD2_INCOMPAT_64BIT != 0)
                || (sb.feature_incompat & crate::superblock::INCOMPAT_64BIT != 0),
            checksum, asynchronous: options.journal_async_commit })
    }

    /// Exact mounted-format slots for metadata and revoke publication.
    /// Empty running membership emits no transaction or commit record.
    /// # C: O(1)
    pub(crate) fn transaction_blocks(&self, metadata: usize, revokes: usize) -> Result<u32, MountError> {
        if metadata == 0 && revokes == 0 { return Ok(0); }
        let blocks = crate::jbd2::emit::transaction_block_count_with_revokes_for(
            metadata, revokes, self.block_size as usize, self.bit64, self.checksum)
            .map_err(|_| MountError::NoSpace)?;
        u32::try_from(blocks).map_err(|_| MountError::NoSpace)
    }

    /// Physical full-log slots; fast-commit tail is excluded. # C: O(1)
    pub(crate) fn usable_blocks(&self) -> u32 { self.maxlen.saturating_sub(self.fc_blocks).saturating_sub(self.first) }

    /// Apply first-mount negotiation after recovery; never change log geometry.
    /// # C: O(1)
    pub(super) fn configure(&self, header: &mut JournalSuperblock, raw: &mut [u8]) -> Result<bool, MountError> {
        if !self.geometry_matches(header) || (header.fc_blocks != 0 && header.fc_blocks != self.fc_blocks) {
            return Err(MountError::UnsupportedFeature);
        }
        let differs = (header.feature_incompat & JBD2_INCOMPAT_64BIT != 0) != self.bit64
            || header.checksum_mode() != self.checksum
            || (header.feature_incompat & JBD2_INCOMPAT_ASYNC_COMMIT != 0) != self.asynchronous;
        if !differs { return Ok(false); }
        if header.needs_recovery() || header.block_type != 4 { return Err(MountError::UnsupportedFeature); }
        header.set_checksum_mode(self.checksum);
        if self.bit64 { header.feature_incompat |= JBD2_INCOMPAT_64BIT; }
        else { header.feature_incompat &= !JBD2_INCOMPAT_64BIT; }
        if self.asynchronous { header.feature_incompat |= JBD2_INCOMPAT_ASYNC_COMMIT; }
        else { header.feature_incompat &= !JBD2_INCOMPAT_ASYNC_COMMIT; }
        raw[FEATURE_COMPAT_OFFSET..FEATURE_COMPAT_OFFSET + 4].copy_from_slice(&header.feature_compat.to_be_bytes());
        raw[FEATURE_INCOMPAT_OFFSET..FEATURE_INCOMPAT_OFFSET + 4].copy_from_slice(&header.feature_incompat.to_be_bytes());
        raw[CHECKSUM_TYPE_OFFSET] = header.checksum_type;
        if !header.stamp_checksum(raw) { return Err(MountError::BadChecksum); }
        Ok(true)
    }

    /// Re-arm the immutable fast tail only when starting a new dirty anchor.
    /// Clean retirement suppresses its feature bit without changing geometry.
    /// # C: O(1)
    pub(super) fn begin_recording(&self, header: &mut JournalSuperblock, raw: &mut [u8]) -> Result<(), MountError> {
        if header.fc_blocks == 0 && self.fc_blocks != 0 && !header.needs_recovery() {
            if !self.geometry_matches(header) { return Err(MountError::UnsupportedFeature); }
            header.enable_fast_log(raw).map_err(super::map_journal_superblock_error)?;
        }
        self.validate(header)
    }

    /// Ordinary publication consumes the mounted format without renegotiation.
    /// # C: O(1)
    pub(super) fn validate(&self, header: &JournalSuperblock) -> Result<(), MountError> {
        let tail_matches = header.fc_blocks == self.fc_blocks
            || (header.fc_blocks == 0 && !header.needs_recovery());
        if !self.geometry_matches(header) || !tail_matches
            || (header.feature_incompat & JBD2_INCOMPAT_64BIT != 0) != self.bit64
            || header.checksum_mode() != self.checksum
            || (header.feature_incompat & JBD2_INCOMPAT_ASYNC_COMMIT != 0) != self.asynchronous
        { return Err(MountError::UnsupportedFeature); }
        Ok(())
    }
    fn geometry_matches(&self, header: &JournalSuperblock) -> bool {
        header.block_size == self.block_size && header.first == self.first && header.maxlen == self.maxlen
    }

}

#[cfg(test)]
#[path = "format_tests.rs"]
mod tests;
