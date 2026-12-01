//! Filesystem-independent policy wire codec used by fscrypt ioctls.

#[path = "ioctl/arg.rs"]
pub mod arg;
#[path = "ioctl/request.rs"]
pub mod request;
#[path = "ioctl/spec.rs"]
pub mod spec;

use alloc::vec::Vec;

use crate::policy::{KeyId, Policy};
use crate::uapi::*;
use crate::FscryptError;

const W_VERSION: usize = 0;
const W_CONTENTS_MODE: usize = 1;
const W_FILENAMES_MODE: usize = 2;
const W_FLAGS: usize = 3;
const W_V1_DESCRIPTOR: usize = 4;
const W_V2_LOG2_DU: usize = 4;
const W_V2_RESERVED: usize = 5;
const W_V2_RESERVED_LEN: usize = 3;
const W_V2_IDENTIFIER: usize = 8;

/// Decode a policy from its userspace record. # C: O(1)
pub fn parse_policy(b: &[u8]) -> Result<Policy, FscryptError> {
    let version = *b.first().ok_or(FscryptError::BadContext)?;
    match version {
        POLICY_V1 => {
            if b.len() < POLICY_V1_SIZE as usize { return Err(FscryptError::BadContext); }
            let mut descriptor = [0u8; KEY_DESCRIPTOR_SIZE];
            descriptor.copy_from_slice(&b[W_V1_DESCRIPTOR..W_V1_DESCRIPTOR + KEY_DESCRIPTOR_SIZE]);
            Ok(Policy { version, contents_mode: b[W_CONTENTS_MODE],
                filenames_mode: b[W_FILENAMES_MODE], flags: b[W_FLAGS],
                log2_data_unit_size: 0, key: KeyId::Descriptor(descriptor) })
        }
        POLICY_V2 => {
            if b.len() < POLICY_V2_SIZE as usize { return Err(FscryptError::BadContext); }
            if b[W_V2_RESERVED..W_V2_RESERVED + W_V2_RESERVED_LEN].iter().any(|&x| x != 0) {
                return Err(FscryptError::ReservedSet);
            }
            let mut identifier = [0u8; KEY_IDENTIFIER_SIZE];
            identifier.copy_from_slice(&b[W_V2_IDENTIFIER..W_V2_IDENTIFIER + KEY_IDENTIFIER_SIZE]);
            Ok(Policy { version, contents_mode: b[W_CONTENTS_MODE],
                filenames_mode: b[W_FILENAMES_MODE], flags: b[W_FLAGS],
                log2_data_unit_size: b[W_V2_LOG2_DU], key: KeyId::Identifier(identifier) })
        }
        _ => Err(FscryptError::UnknownContextVersion(version)),
    }
}

/// Number of bytes occupied by a policy's userspace record. # C: O(1)
pub fn policy_len(policy: &Policy) -> usize {
    match policy.key {
        KeyId::Descriptor(_) => POLICY_V1_SIZE as usize,
        KeyId::Identifier(_) => POLICY_V2_SIZE as usize,
    }
}

/// Encode a policy for the extended policy query. # C: O(1)
pub fn encode_policy(policy: &Policy) -> Vec<u8> {
    let mut bytes = alloc::vec![0u8; policy_len(policy)];
    bytes[W_CONTENTS_MODE] = policy.contents_mode;
    bytes[W_FILENAMES_MODE] = policy.filenames_mode;
    bytes[W_FLAGS] = policy.flags;
    match policy.key {
        KeyId::Descriptor(descriptor) => {
            bytes[W_VERSION] = POLICY_V1;
            bytes[W_V1_DESCRIPTOR..W_V1_DESCRIPTOR + KEY_DESCRIPTOR_SIZE]
                .copy_from_slice(&descriptor);
        }
        KeyId::Identifier(identifier) => {
            bytes[W_VERSION] = POLICY_V2;
            bytes[W_V2_LOG2_DU] = policy.log2_data_unit_size;
            bytes[W_V2_IDENTIFIER..W_V2_IDENTIFIER + KEY_IDENTIFIER_SIZE]
                .copy_from_slice(&identifier);
        }
    }
    bytes
}

/// Encode the legacy query or refuse a policy it cannot represent. # C: O(1)
pub fn encode_policy_v1(policy: &Policy) -> Option<Vec<u8>> {
    match policy.key {
        KeyId::Descriptor(_) => Some(encode_policy(policy)),
        KeyId::Identifier(_) => None,
    }
}

#[cfg(test)]
#[path = "tests/ioctl.rs"]
mod tests;
