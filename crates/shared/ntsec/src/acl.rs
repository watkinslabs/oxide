//! ACE and ACL codec.

use alloc::vec::Vec;
use crate::sid::Sid;

/// `ACL_REVISION` and `ACL_REVISION_DS`.
pub const ACL_REVISION: u8 = 2;
pub const ACL_REVISION_DS: u8 = 4;
/// `sizeof(ACL)`.
pub const ACL_HEADER_BYTES: usize = 8;
/// `ACE_HEADER` plus the access mask before `SidStart`.
pub const ACE_FIXED_BYTES: usize = 8;
const ACL_MAX_BYTES: usize = u16::MAX as usize;

/// ACE types whose body is one access mask and one SID.
pub const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
pub const ACCESS_DENIED_ACE_TYPE: u8 = 1;
pub const SYSTEM_AUDIT_ACE_TYPE: u8 = 2;
pub const SYSTEM_ALARM_ACE_TYPE: u8 = 3;
pub const SYSTEM_MANDATORY_LABEL_ACE_TYPE: u8 = 0x11;

/// ACE flags.
pub const OBJECT_INHERIT_ACE: u8 = 0x01;
pub const CONTAINER_INHERIT_ACE: u8 = 0x02;
pub const NO_PROPAGATE_INHERIT_ACE: u8 = 0x04;
pub const INHERIT_ONLY_ACE: u8 = 0x08;
pub const INHERITED_ACE: u8 = 0x10;
pub const VALID_INHERIT_FLAGS: u8 = 0x1f;

/// One mask-and-SID ACE.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ace { pub kind: u8, pub flags: u8, pub mask: u32, pub sid: Sid }

impl Ace {
    /// # C: O(1)
    pub fn allow(flags: u8, mask: u32, sid: Sid) -> Self { Self { kind: ACCESS_ALLOWED_ACE_TYPE, flags, mask, sid } }
    /// # C: O(1)
    pub fn deny(flags: u8, mask: u32, sid: Sid) -> Self { Self { kind: ACCESS_DENIED_ACE_TYPE, flags, mask, sid } }
    /// Encoded `AceSize`. # C: O(1)
    pub fn len(&self) -> usize { ACE_FIXED_BYTES + self.sid.len() }
    /// # C: O(1)
    pub fn is_empty(&self) -> bool { false }
}

/// An ACL: revision and ordered ACEs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Acl { pub revision: u8, pub aces: Vec<Ace> }

impl Acl {
    /// # C: O(1)
    pub fn new(aces: Vec<Ace>) -> Self { Self { revision: ACL_REVISION, aces } }

    /// Encoded `AclSize`. # C: O(aces)
    pub fn len(&self) -> usize { ACL_HEADER_BYTES + self.aces.iter().map(Ace::len).sum::<usize>() }
    /// # C: O(1)
    pub fn is_empty(&self) -> bool { self.aces.is_empty() }

    /// Decode one ACL at the start of `bytes` (`RtlValidAcl`): revision,
    /// declared size within `bytes`, and every ACE a mask-and-SID ACE whose
    /// SID fits its declared size. # C: O(aces)
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < ACL_HEADER_BYTES { return None; }
        let revision = bytes[0];
        if revision != ACL_REVISION && revision != ACL_REVISION_DS { return None; }
        let size = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
        let count = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
        if size < ACL_HEADER_BYTES || size > bytes.len() { return None; }
        let mut aces = Vec::new();
        let mut at = ACL_HEADER_BYTES;
        for _ in 0..count {
            let header = bytes.get(at..at + ACE_FIXED_BYTES)?;
            let ace_size = u16::from_le_bytes([header[2], header[3]]) as usize;
            if ace_size < ACE_FIXED_BYTES || at + ace_size > size { return None; }
            let kind = header[0];
            if !matches!(kind, ACCESS_ALLOWED_ACE_TYPE | ACCESS_DENIED_ACE_TYPE | SYSTEM_AUDIT_ACE_TYPE | SYSTEM_ALARM_ACE_TYPE | SYSTEM_MANDATORY_LABEL_ACE_TYPE) { return None; }
            let (sid, sid_len) = Sid::decode(&bytes[at + ACE_FIXED_BYTES..at + ace_size])?;
            if ACE_FIXED_BYTES + sid_len > ace_size { return None; }
            aces.push(Ace { kind, flags: header[1], mask: u32::from_le_bytes([header[4], header[5], header[6], header[7]]), sid });
            at += ace_size;
        }
        Some(Self { revision, aces })
    }

    /// Append the binary ACL; `None` when it exceeds the 16-bit size field.
    /// # C: O(aces)
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Option<()> {
        let size = self.len();
        if size > ACL_MAX_BYTES || self.aces.len() > u16::MAX as usize { return None; }
        out.push(self.revision); out.push(0);
        out.extend_from_slice(&(size as u16).to_le_bytes());
        out.extend_from_slice(&(self.aces.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        for ace in &self.aces {
            out.push(ace.kind); out.push(ace.flags);
            out.extend_from_slice(&(ace.len() as u16).to_le_bytes());
            out.extend_from_slice(&ace.mask.to_le_bytes());
            ace.sid.encode_into(out);
        }
        Some(())
    }
}
