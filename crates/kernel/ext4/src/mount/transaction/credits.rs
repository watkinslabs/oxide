//! Metadata and revoke demand; descriptor/commit slots belong to mounted format.
use crate::MountError;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JournalCredits { pub metadata: usize, pub revokes: usize }
impl JournalCredits {
    pub const ZERO: Self = Self { metadata: 0, revokes: 0 };
    /// Distinct metadata homes and possible revoke records. # C: O(1)
    pub const fn new(metadata: usize, revokes: usize) -> Self { Self { metadata, revokes } }
    /// Compose independently bounded operation phases. # C: O(1)
    pub fn checked_add(self, other: Self) -> Result<Self, MountError> {
        Ok(Self { metadata: self.metadata.checked_add(other.metadata).ok_or(MountError::NoSpace)?,
            revokes: self.revokes.checked_add(other.revokes).ok_or(MountError::NoSpace)? })
    }
    /// Repeat one bounded phase without integer wrap. # C: O(1)
    pub fn checked_mul(self, count: usize) -> Result<Self, MountError> {
        Ok(Self { metadata: self.metadata.checked_mul(count).ok_or(MountError::NoSpace)?,
            revokes: self.revokes.checked_mul(count).ok_or(MountError::NoSpace)? })
    }
    pub(super) fn checked_sub(self, other: Self) -> Option<Self> {
        Some(Self { metadata: self.metadata.checked_sub(other.metadata)?, revokes: self.revokes.checked_sub(other.revokes)? })
    }
}
