//! Argument narrowing for the NT token services.
//!
//! A caller spells a BOOLEAN in the low byte of its argument slot; the bits
//! above it are not part of the value and are not required to be zero. A
//! service that compares the whole slot against one refuses every TRUE a
//! caller spells with a wider register, and a service that range-checks a
//! ULONG slot refuses every call whose slot kept a previous value in its
//! upper half.

/// The BOOLEAN a caller passed: the low byte of the slot, never the slot.
/// # C: O(1)
pub const fn boolean(raw: u64) -> bool { raw as u8 != 0 }

/// The ULONG a caller passed, discarding the slot's upper half. # C: O(1)
pub const fn ulong(raw: u64) -> u32 { raw as u32 }

/// Token type naming a token that can be a process's own.
pub const TOKEN_PRIMARY: u32 = 1;
/// Token type naming a token a thread wears while impersonating.
pub const TOKEN_IMPERSONATION: u32 = 2;

/// Whether a duplication names one of the two token types. # C: O(1)
pub const fn duplicate_type_admitted(raw: u64) -> bool {
    matches!(ulong(raw), TOKEN_PRIMARY | TOKEN_IMPERSONATION)
}

/// `OBJECT_ATTRIBUTES.SecurityQualityOfService` offset (x64).
pub const ATTRIBUTES_SECURITY_QOS: u64 = 40;
/// `SECURITY_QUALITY_OF_SERVICE.ImpersonationLevel` offset.
pub const QOS_IMPERSONATION_LEVEL: u64 = 4;
/// `PRIVILEGE_SET` / `TOKEN_PRIVILEGES` header and entry sizes.
pub const TOKEN_PRIVILEGES_HEADER: u64 = 4;
pub const LUID_AND_ATTRIBUTES_BYTES: u64 = 12;

/// Previous-state entries a `NtAdjustPrivilegesToken` buffer of `length`
/// bytes holds; the length bounds only that buffer, never the new state.
/// # C: O(1)
pub const fn previous_capacity(has_previous: bool, length: u32) -> usize {
    if !has_previous || (length as u64) < TOKEN_PRIVILEGES_HEADER { return 0; }
    ((length as u64 - TOKEN_PRIVILEGES_HEADER) / LUID_AND_ATTRIBUTES_BYTES) as usize
}

/// `SetInformationToken(TokenDefaultDacl)` ACL admission: an empty ACL
/// clears the default; anything else must decode as an ACL. # C: O(ACL)
pub fn default_dacl_valid(acl: &[u8]) -> bool { acl.is_empty() || ntsec::Acl::decode(acl).is_some() }

#[cfg(test)]
#[path = "tests/nt_token_args.rs"]
mod tests;
