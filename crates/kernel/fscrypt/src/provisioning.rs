//! Canonical keyring service consumed by the common fscrypt owner.

use alloc::vec::Vec;

/// Read one provisioning key without copying or owning keyring state.
pub trait ProvisioningKeys: Send + Sync {
    /// Validate search permission, payload type and flags, then copy the
    /// ephemeral key bytes for one add-key operation. # C: keyring-dependent
    fn read(&self, serial: u32, expected_type: u32, expected_flags: u32)
        -> Result<Vec<u8>, i32>;
}
