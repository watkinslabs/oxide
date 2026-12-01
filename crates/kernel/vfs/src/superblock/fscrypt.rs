//! Filesystem callbacks used by the common fscrypt owner.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::{Inode, KResult, SuperBlock};

/// Filesystem geometry and format promises needed to validate a policy.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FscryptFacts {
    pub max_file_bytes: u64,
    pub blkbits: u8,
    pub max_name_len: usize,
    pub stable_inodes: bool,
    pub inodes_32bit: bool,
    pub subblock_data_units: bool,
}

/// `fscrypt_operations`: storage callbacks only; common fscrypt owns policy.
pub trait FscryptOperations: Send + Sync {
    /// Whether this mounted format advertises encryption. # C: O(1)
    fn enabled(&self, sb: &SuperBlock) -> bool;
    /// Read the inode's persisted context bytes. # C: backend-dependent
    fn get_context(&self, inode: &Inode) -> KResult<Vec<u8>>;
    /// Persist a new context and encrypted-inode flag atomically. # C: backend-dependent
    fn set_context(&self, inode: &Inode, context: &[u8]) -> KResult<()>;
    /// Whether a directory contains no names other than dot entries. # C: backend-dependent
    fn empty_dir(&self, inode: &Inode) -> KResult<bool>;
    /// Format facts used by common policy validation. # C: O(1)
    fn facts(&self, inode: &Inode) -> KResult<FscryptFacts>;
    /// Read the filesystem password salt, if one has been initialized. # C: backend-dependent
    fn get_pwsalt(&self, inode: &Inode) -> KResult<Option<[u8; 16]>>;
    /// Durably initialize the filesystem password salt. # C: backend-dependent
    fn set_pwsalt(&self, inode: &Inode, fresh: [u8; 16]) -> KResult<[u8; 16]>;
    /// Derive the software secret for a hardware-wrapped key through the
    /// mounted filesystem's primary data device. # C: one device operation
    fn derive_sw_secret(&self, inode: &Inode, wrapped: &[u8]) -> KResult<Vec<u8>>;
}

impl SuperBlock {
    /// Install the mounted filesystem's sole fscrypt callback table. # C: O(1)
    pub fn set_fscrypt_operations(&self, ops: Arc<dyn FscryptOperations>) -> KResult<()> {
        let mut slot = self.s_cop.lock();
        if slot.is_some() { return Err(crate::VfsError::Ebusy); }
        *slot = Some(ops);
        Ok(())
    }

    /// Snapshot `s_cop`; no callback runs under the slot lock. # C: O(1)
    pub fn fscrypt_operations(&self) -> Option<Arc<dyn FscryptOperations>> {
        self.s_cop.lock().clone()
    }
}
