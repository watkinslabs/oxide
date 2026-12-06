//! SID codec and the well-known SIDs the identity and default descriptors name.

use alloc::vec::Vec;

/// `SID_REVISION`.
pub const REVISION: u8 = 1;
/// `SID_MAX_SUB_AUTHORITIES`.
pub const MAX_SUB_AUTHORITIES: usize = 15;
/// Bytes before the sub-authority array: revision, count, 48-bit authority.
pub const HEADER_BYTES: usize = 8;
const SUB_AUTHORITY_BYTES: usize = 4;

/// `SECURITY_WORLD_SID_AUTHORITY`.
pub const WORLD_AUTHORITY: u64 = 1;
/// `SECURITY_LOCAL_SID_AUTHORITY`.
pub const LOCAL_AUTHORITY: u64 = 2;
/// `SECURITY_CREATOR_SID_AUTHORITY`.
pub const CREATOR_AUTHORITY: u64 = 3;
/// `SECURITY_NT_AUTHORITY`.
pub const NT_AUTHORITY: u64 = 5;
/// `SECURITY_WORLD_RID`.
pub const WORLD_RID: u32 = 0;
/// `SECURITY_LOCAL_RID`.
pub const LOCAL_RID: u32 = 0;
/// `SECURITY_CREATOR_OWNER_RID` / `SECURITY_CREATOR_GROUP_RID`.
pub const CREATOR_OWNER_RID: u32 = 0;
pub const CREATOR_GROUP_RID: u32 = 1;
/// `SECURITY_INTERACTIVE_RID`, `SECURITY_AUTHENTICATED_USER_RID`,
/// `SECURITY_RESTRICTED_CODE_RID`, `SECURITY_LOCAL_SYSTEM_RID`.
pub const INTERACTIVE_RID: u32 = 4;
pub const AUTHENTICATED_USER_RID: u32 = 11;
pub const RESTRICTED_CODE_RID: u32 = 12;
pub const LOCAL_SYSTEM_RID: u32 = 18;
/// `SECURITY_BUILTIN_DOMAIN_RID` and its two aliases.
pub const BUILTIN_DOMAIN_RID: u32 = 32;
pub const ALIAS_ADMINS_RID: u32 = 544;
pub const ALIAS_USERS_RID: u32 = 545;
/// `SECURITY_NT_NON_UNIQUE`: the domain prefix a Unix id is published under.
pub const NON_UNIQUE_RID: u32 = 21;
/// `DOMAIN_GROUP_RID_USERS`.
pub const DOMAIN_USERS_RID: u32 = 513;

/// One SID: 48-bit identifier authority and up to fifteen sub-authorities.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Sid { authority: u64, subs: Vec<u32> }

impl Sid {
    /// # C: O(subs)
    pub fn new(authority: u64, subs: &[u32]) -> Self { Self { authority: authority & 0xffff_ffff_ffff, subs: subs.to_vec() } }
    /// # C: O(1)
    pub fn authority(&self) -> u64 { self.authority }
    /// # C: O(1)
    pub fn subs(&self) -> &[u32] { &self.subs }
    /// Encoded length (`RtlLengthSid`). # C: O(1)
    pub fn len(&self) -> usize { HEADER_BYTES + self.subs.len() * SUB_AUTHORITY_BYTES }
    /// # C: O(1)
    pub fn is_empty(&self) -> bool { false }

    /// Decode one SID at the start of `bytes`; `None` when the revision,
    /// count or length is not one. Returns the SID and its encoded length.
    /// # C: O(subs)
    pub fn decode(bytes: &[u8]) -> Option<(Self, usize)> {
        if bytes.len() < HEADER_BYTES || bytes[0] != REVISION { return None; }
        let count = bytes[1] as usize;
        if count > MAX_SUB_AUTHORITIES { return None; }
        let len = HEADER_BYTES + count * SUB_AUTHORITY_BYTES;
        if bytes.len() < len { return None; }
        let mut authority = [0u8; 8]; authority[2..].copy_from_slice(&bytes[2..HEADER_BYTES]);
        let subs = bytes[HEADER_BYTES..len].chunks_exact(SUB_AUTHORITY_BYTES)
            .map(|word| u32::from_le_bytes([word[0], word[1], word[2], word[3]])).collect();
        Some((Self { authority: u64::from_be_bytes(authority), subs }, len))
    }

    /// Append the binary SID. # C: O(subs)
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(REVISION); out.push(self.subs.len() as u8);
        out.extend_from_slice(&self.authority.to_be_bytes()[2..]);
        for sub in &self.subs { out.extend_from_slice(&sub.to_le_bytes()); }
    }

    /// # C: O(subs)
    pub fn to_vec(&self) -> Vec<u8> { let mut out = Vec::with_capacity(self.len()); self.encode_into(&mut out); out }
}

/// Text form `S-1-<authority>-<sub>...`, as `ConvertSidToStringSid` writes it.
impl core::fmt::Display for Sid {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(out, "S-1-{}", self.authority)?;
        for sub in &self.subs { write!(out, "-{sub}")?; }
        Ok(())
    }
}

/// `S-1-1-0`. # C: O(1)
pub fn everyone() -> Sid { Sid::new(WORLD_AUTHORITY, &[WORLD_RID]) }
/// `S-1-2-0`, every user logged on locally. # C: O(1)
pub fn local() -> Sid { Sid::new(LOCAL_AUTHORITY, &[LOCAL_RID]) }
/// `S-1-3-0`, replaced by the new object's owner on inheritance. # C: O(1)
pub fn creator_owner() -> Sid { Sid::new(CREATOR_AUTHORITY, &[CREATOR_OWNER_RID]) }
/// `S-1-3-1`, replaced by the new object's group on inheritance. # C: O(1)
pub fn creator_group() -> Sid { Sid::new(CREATOR_AUTHORITY, &[CREATOR_GROUP_RID]) }
/// `S-1-5-4`. # C: O(1)
pub fn interactive() -> Sid { Sid::new(NT_AUTHORITY, &[INTERACTIVE_RID]) }
/// `S-1-5-11`. # C: O(1)
pub fn authenticated_users() -> Sid { Sid::new(NT_AUTHORITY, &[AUTHENTICATED_USER_RID]) }
/// `S-1-5-12`. # C: O(1)
pub fn restricted() -> Sid { Sid::new(NT_AUTHORITY, &[RESTRICTED_CODE_RID]) }
/// `S-1-5-18`. # C: O(1)
pub fn local_system() -> Sid { Sid::new(NT_AUTHORITY, &[LOCAL_SYSTEM_RID]) }
/// `S-1-5-32-544`. # C: O(1)
pub fn administrators() -> Sid { Sid::new(NT_AUTHORITY, &[BUILTIN_DOMAIN_RID, ALIAS_ADMINS_RID]) }
/// `S-1-5-32-545`. # C: O(1)
pub fn users() -> Sid { Sid::new(NT_AUTHORITY, &[BUILTIN_DOMAIN_RID, ALIAS_USERS_RID]) }
/// `S-1-5-21-0-0-0-<id>`: the SID a Unix uid or gid is published as, a
/// relative id in the local non-unique domain, as the object server names
/// its user (`S-1-5-21-0-0-0-1000`). # C: O(1)
pub fn unix_id(id: u32) -> Sid { Sid::new(NT_AUTHORITY, &[NON_UNIQUE_RID, 0, 0, 0, id]) }

/// The current form of a Unix-id SID stored before ids were domain relative
/// ids: `S-1-5-21-<id>` (two sub-authorities, a shape no domain SID has)
/// becomes `unix_id(id)`; `None` for any other SID. # C: O(1)
pub fn upgrade_legacy_unix_id(sid: &Sid) -> Option<Sid> {
    match sid.subs() { [NON_UNIQUE_RID, id] if sid.authority() == NT_AUTHORITY => Some(unix_id(*id)), _ => None }
}

/// `upgrade_legacy_unix_id` of a SID's text form (`S-1-5-21-<id>`). # C: O(text)
pub fn upgrade_legacy_unix_text(text: &str) -> Option<Sid> {
    let id = text.strip_prefix("S-1-5-21-")?;
    if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_digit()) { return None; }
    id.parse::<u32>().ok().map(unix_id)
}
/// `S-1-5-21-0-0-0-513`, the local domain's users group. # C: O(1)
pub fn domain_users() -> Sid { Sid::new(NT_AUTHORITY, &[NON_UNIQUE_RID, 0, 0, 0, DOMAIN_USERS_RID]) }
