//! A subject carried across a process boundary: its byte form, and whether
//! the party that carries it may act as it. The registry service runs a
//! request with the token the kernel sends with it, after checking that the
//! connection's own identity may assert that token, as `SCM_CREDENTIALS`
//! admits a sender's own credentials or any with privilege.
use alloc::vec::Vec;
use super::{Group, Subject, SE_TCB_PRIVILEGE};
use crate::{Acl, Sid};

impl Subject {
    /// Byte form: user, owner and primary group SIDs, the default DACL,
    /// then counted groups `(SID, attributes u32)` and privileges `(luid
    /// u64, attributes u32)`. `None` when a part exceeds its size field.
    /// # C: O(groups + privileges + ACEs)
    pub fn encode(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        for sid in [&self.user, &self.owner, &self.primary_group] { sid.encode_into(&mut out); }
        self.default_dacl.encode_into(&mut out)?;
        out.extend_from_slice(&u32::try_from(self.groups.len()).ok()?.to_le_bytes());
        for group in &self.groups { group.sid.encode_into(&mut out); out.extend_from_slice(&group.attributes.to_le_bytes()); }
        out.extend_from_slice(&u32::try_from(self.privileges.len()).ok()?.to_le_bytes());
        for (luid, attributes) in &self.privileges { out.extend_from_slice(&luid.to_le_bytes()); out.extend_from_slice(&attributes.to_le_bytes()); }
        Some(out)
    }

    /// Inverse of `encode`; `None` for malformed or trailing bytes.
    /// # C: O(bytes)
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut at = 0;
        let sid = |at: &mut usize| { let (sid, used) = Sid::decode(bytes.get(*at..)?)?; *at += used; Some(sid) };
        let (user, owner, primary_group) = (sid(&mut at)?, sid(&mut at)?, sid(&mut at)?);
        let default_dacl = Acl::decode(bytes.get(at..)?)?;
        at += default_dacl.len();
        let count = |at: &mut usize| { let word = bytes.get(*at..*at + 4)?; *at += 4; Some(u32::from_le_bytes(word.try_into().ok()?) as usize) };
        let groups_len = count(&mut at)?;
        if groups_len > MAX_ENTRIES { return None; }
        let mut groups = Vec::with_capacity(groups_len);
        for _ in 0..groups_len {
            let (sid, used) = Sid::decode(bytes.get(at..)?)?; at += used;
            let attributes = u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?); at += 4;
            groups.push(Group { sid, attributes });
        }
        let privileges_len = count(&mut at)?;
        if privileges_len > MAX_ENTRIES { return None; }
        let mut privileges = Vec::with_capacity(privileges_len);
        for _ in 0..privileges_len {
            let luid = u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?);
            let attributes = u32::from_le_bytes(bytes.get(at + 8..at + 12)?.try_into().ok()?); at += 12;
            privileges.push((luid, attributes));
        }
        (at == bytes.len()).then_some(Self { user, groups, owner, primary_group, default_dacl, privileges })
    }

    /// Whether this identity (a connection's own) may act as `asserted`:
    /// any token with the trusted-computing-base privilege held (enabled or
    /// not); otherwise only a token of the same user whose groups and
    /// privileges are among this one's. # C: O(groups² + privileges²)
    pub fn may_assert(&self, asserted: &Subject) -> bool {
        if self.privileges.iter().any(|(luid, _)| *luid == SE_TCB_PRIVILEGE) { return true; }
        asserted.user == self.user
            && asserted.groups.iter().all(|group| group.sid == self.user || self.groups.iter().any(|held| held.sid == group.sid))
            && asserted.privileges.iter().all(|(luid, _)| self.privileges.iter().any(|(held, _)| held == luid))
    }
}

/// Most groups or privileges one encoded subject may carry.
const MAX_ENTRIES: usize = 1024;
