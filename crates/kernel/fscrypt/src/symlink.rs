//! An encrypted symbolic link's target.
//!
//! The stored form is a two-byte little-endian ciphertext length followed by
//! the ciphertext, and then a terminator that is counted in the file's size
//! but is not part of the ciphertext. The length is redundant with the file's
//! size and is stored anyway, for the same reason it always has been: a reader
//! that trusts the size instead reads the terminator as ciphertext and
//! produces a target one block wrong.
//!
//! The target is encrypted the way a NAME is, not the way contents are — it is
//! a path, padded and encrypted whole under the link's own key.

use alloc::vec::Vec;

use super::inode::Info;
use super::uapi::*;
use super::{nokey, FscryptError};

/// Bytes the stored length field takes.
const LEN_FIELD: usize = 2;

/// Stored record length for a plaintext target under `policy`. # C: O(1)
pub fn encoded_len(policy: &crate::Policy, target_len: usize, max_len: usize)
    -> Result<usize, FscryptError> {
    let cipher_max = max_len.checked_sub(LEN_FIELD + 1).ok_or(FscryptError::NameTooLong)?;
    let cipher_len = super::fname::encrypted_size(target_len, policy.padding(), cipher_max)
        .ok_or(FscryptError::NameTooLong)?;
    cipher_len.checked_add(LEN_FIELD + 1).filter(|len| *len <= max_len)
        .ok_or(FscryptError::NameTooLong)
}

/// The bytes stored for a link whose target is `target`.
///
/// A trailing zero is written after the ciphertext and counted in the file's
/// size, matching what a reader expects to skip.
/// # C: O(len(target))
pub fn encode(info: &Info, target: &[u8]) -> Result<Vec<u8>, FscryptError> {
    encode_with_limit(info, target, info.encrypted_name_size(target.len())
        .ok_or(FscryptError::NameTooLong)? + LEN_FIELD + 1)
}

/// Stored symlink bytes under the filesystem's complete record ceiling.
/// # C: O(len(target))
pub fn encode_with_limit(info: &Info, target: &[u8], max_len: usize)
    -> Result<Vec<u8>, FscryptError> {
    if target.is_empty() { return Err(FscryptError::CorruptName); }
    let total = encoded_len(info.policy(), target.len(), max_len)?;
    let olen = total - LEN_FIELD - 1;
    let cipher_max = max_len - LEN_FIELD - 1;
    let ct = info.encrypt_name_with_limit(target, cipher_max)?;
    if ct.len() != olen { return Err(FscryptError::BadLength(ct.len())); }
    let mut out = Vec::with_capacity(LEN_FIELD + olen + 1);
    out.extend_from_slice(&(olen as u16).to_le_bytes());
    out.extend_from_slice(&ct);
    out.push(0);
    Ok(out)
}

/// The ciphertext a stored link holds. # C: O(1)
pub fn ciphertext(stored: &[u8]) -> Result<&[u8], FscryptError> {
    if stored.len() < LEN_FIELD + 1 { return Err(FscryptError::CorruptName); }
    let len = usize::from(u16::from_le_bytes([stored[0], stored[1]]));
    if len == 0 || len + LEN_FIELD > stored.len() { return Err(FscryptError::CorruptName); }
    Ok(&stored[LEN_FIELD..LEN_FIELD + len])
}

/// The target a link presents: the plaintext with the key, and the encoded
/// form without it.
///
/// A link has no directory hash to carry, so the encoded form's hash words are
/// zero — the entry is found by the link's own inode, not by a bucket.
/// # C: O(len(stored))
pub fn present(info: Option<&Info>, stored: &[u8]) -> Result<Vec<u8>, FscryptError> {
    let ct = ciphertext(stored)?;
    if ct.len() < FNAME_MIN_MSG_LEN { return Err(FscryptError::CorruptName); }
    let out = match info {
        Some(i) => i.decrypt_name(ct)?,
        None => nokey::present(0, 0, ct)?,
    };
    // A target that decrypts to nothing is a link to nowhere, which is a
    // corrupt record rather than an empty path.
    if out.is_empty() { return Err(FscryptError::CorruptName); }
    Ok(out)
}
