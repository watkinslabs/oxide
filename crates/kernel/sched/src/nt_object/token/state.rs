//! One NT token: the identity it names (user, groups, owner, primary group),
//! what kind of token it is (primary, or impersonation at a level), its ids,
//! privileges and default DACL. A duplicate is a deep copy; a handle names
//! the token itself, so every holder sees one token's adjustments.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use sync::{Spinlock, TaskList as TaskListClass};

/// `SECURITY_IMPERSONATION_LEVEL` values.
pub const SECURITY_ANONYMOUS: u32 = 0;
pub const SECURITY_IDENTIFICATION: u32 = 1;
pub const SECURITY_IMPERSONATION: u32 = 2;
pub const SECURITY_DELEGATION: u32 = 3;
/// `TOKEN_ELEVATION_TYPE` values.
pub const TOKEN_ELEVATION_TYPE_DEFAULT: u32 = 1;
pub const TOKEN_ELEVATION_TYPE_FULL: u32 = 2;
pub const TOKEN_ELEVATION_TYPE_LIMITED: u32 = 3;
const SE_GROUP_ENABLED_BY_DEFAULT: u32 = ntsec::subject::SE_GROUP_ENABLED_BY_DEFAULT;
const SE_GROUP_ENABLED: u32 = ntsec::subject::SE_GROUP_ENABLED;
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = ntsec::subject::SE_GROUP_USE_FOR_DENY_ONLY;
const SE_PRIVILEGE_ENABLED_BY_DEFAULT: u32 = ntsec::subject::SE_PRIVILEGE_ENABLED_BY_DEFAULT;
const SE_PRIVILEGE_ENABLED: u32 = ntsec::subject::SE_PRIVILEGE_ENABLED;
const SE_PRIVILEGE_REMOVED: u32 = 0x4;
/// First LUID handed out is one above this value.
const FIRST_LUID_BASE: u64 = 1000;

static PREV_LUID: AtomicU64 = AtomicU64::new(FIRST_LUID_BASE);

/// Next system-unique LUID; tokens and `NtAllocateLocallyUniqueId` share the
/// one sequence. `None` once exhausted. # C: O(1)
pub fn allocate_luid() -> Option<u64> {
    let previous = PREV_LUID.fetch_add(1, Ordering::Relaxed);
    previous.checked_add(1).filter(|luid| *luid != u64::MAX)
}

fn next_luid() -> u64 { allocate_luid().unwrap_or(u64::MAX) }

/// One Windows SID and its TOKEN_GROUPS attribute mask.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtTokenGroup {
    pub sid: [u8; 16],
    pub attributes: u32,
}

/// One Windows LUID and privilege attribute mask.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtTokenPrivilege {
    pub luid: u64,
    pub attributes: u32,
}

/// Primary token, or impersonation token at a `SECURITY_*` level.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum TokenKind { Primary, Impersonation(u32) }

impl TokenKind {
    /// `TOKEN_TYPE`: 1 primary, 2 impersonation. # C: O(1)
    pub const fn token_type(self) -> u32 { match self { Self::Primary => 1, Self::Impersonation(_) => 2 } }
    /// Impersonation level; a primary token's is -1. # C: O(1)
    pub const fn level(self) -> i32 { match self { Self::Primary => -1, Self::Impersonation(level) => level as i32 } }
    /// An impersonation token at the anonymous level. # C: O(1)
    pub const fn is_anonymous(self) -> bool { matches!(self, Self::Impersonation(level) if level <= SECURITY_ANONYMOUS) }
}

/// The requested impersonation level is out of range or above the source's.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct BadImpersonationLevel;

pub struct NtToken {
    uid: u32,
    gid: u32,
    token_id: u64,
    modified_id: AtomicU64,
    kind: TokenKind,
    elevation: u32,
    owner: Vec<u8>,
    primary_group: Vec<u8>,
    groups: Spinlock<Vec<NtTokenGroup>, TaskListClass>,
    privileges: Spinlock<Vec<NtTokenPrivilege>, TaskListClass>,
    default_dacl: Spinlock<Option<Vec<u8>>, TaskListClass>,
    session_id: AtomicU32,
    /// The token object's own descriptor (`label_descriptor`).
    security: super::super::SecurityCell,
}

impl NtToken {
    /// Primary token for effective `uid`/`gid`. # C: O(1)
    pub fn new(uid: u32, gid: u32) -> Self { Self::with_groups(uid, gid, &[]) }

    /// Primary token for `uid`/`gid` and supplementary gids `extra`. Groups,
    /// privileges, owner, primary group and default DACL are the shared
    /// identity's (`ntsec::Subject::from_unix`), so the registry service's
    /// access checks decide as this token would. # C: O(extra)
    pub fn with_groups(uid: u32, gid: u32, extra: &[u32]) -> Self {
        let subject = ntsec::Subject::from_unix(uid, gid, extra);
        let privileges = subject.privileges.iter().map(|(luid, attributes)| NtTokenPrivilege { luid: *luid, attributes: *attributes }).collect();
        let mut dacl = Vec::new();
        let default_dacl = subject.default_dacl.encode_into(&mut dacl).map(|()| dacl);
        // An administrator account's token is the limited half of a linked
        // pair; the service account's and a standard user's are unsplit.
        let administrator = subject.holds(&ntsec::sid::administrators(), false) && !subject.holds(&ntsec::sid::local_system(), false);
        let elevation = if administrator { TOKEN_ELEVATION_TYPE_LIMITED } else { TOKEN_ELEVATION_TYPE_DEFAULT };
        Self { uid, gid, token_id: next_luid(), modified_id: AtomicU64::new(next_luid()), kind: TokenKind::Primary,
            elevation, owner: subject.owner.to_vec(), primary_group: subject.primary_group.to_vec(),
            groups: Spinlock::new(token_groups(&subject)), privileges: Spinlock::new(privileges),
            default_dacl: Spinlock::new(default_dacl), session_id: AtomicU32::new(syscall::nt_exec::INTERACTIVE_SESSION),
            security: super::super::SecurityCell::holding(label_descriptor(&subject)) }
    }

    /// Deep copy as a primary token or an impersonation token at `level`;
    /// `remove_privileges` are dropped and `deny_only` groups keep matching
    /// only deny entries. The modified id carries over unless the copy is an
    /// impersonation token at a different level. # C: O(groups + privileges)
    pub fn duplicate(&self, primary: bool, level: u32, remove_privileges: &[u64], deny_only: &[[u8; 16]]) -> Result<Self, BadImpersonationLevel> {
        let kind = if primary { TokenKind::Primary } else {
            let above_source = matches!(self.kind, TokenKind::Impersonation(source) if level > source);
            if level > SECURITY_DELEGATION || above_source { return Err(BadImpersonationLevel); }
            TokenKind::Impersonation(level)
        };
        let modified_id = if primary || self.kind == kind { self.modified_id() } else { next_luid() };
        let groups = self.groups().into_iter().map(|mut group| {
            if deny_only.contains(&group.sid) {
                group.attributes &= !(SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT);
                group.attributes |= SE_GROUP_USE_FOR_DENY_ONLY;
            }
            group
        }).collect();
        let privileges = self.privileges().into_iter().filter(|privilege| !remove_privileges.contains(&privilege.luid)).collect();
        let copy = Self { uid: self.uid, gid: self.gid, token_id: next_luid(), modified_id: AtomicU64::new(modified_id), kind,
            elevation: self.elevation, owner: self.owner.clone(), primary_group: self.primary_group.clone(),
            groups: Spinlock::new(groups), privileges: Spinlock::new(privileges),
            default_dacl: Spinlock::new(self.default_dacl()), session_id: AtomicU32::new(self.session_id()),
            security: super::super::SecurityCell::new() };
        let label = self.security.get().map_or_else(|| label_descriptor(&copy.subject()), |sd| (*sd).clone());
        copy.security.store(&label, ntsec::descriptor::LABEL_SECURITY_INFORMATION, Some(&copy.subject()));
        Ok(copy)
    }

    /// The other half of a linked pair: an identification-level
    /// impersonation token of the opposite elevation (full for a limited
    /// token, limited for a full one); `None` for an unsplit token.
    /// # C: O(groups + privileges)
    pub fn linked(&self) -> Option<Self> {
        let elevation = match self.elevation {
            TOKEN_ELEVATION_TYPE_LIMITED => TOKEN_ELEVATION_TYPE_FULL,
            TOKEN_ELEVATION_TYPE_FULL => TOKEN_ELEVATION_TYPE_LIMITED,
            _ => return None,
        };
        let mut linked = Self::with_groups(self.uid, self.gid, &[]);
        linked.groups = Spinlock::new(self.groups());
        linked.kind = TokenKind::Impersonation(SECURITY_IDENTIFICATION);
        linked.elevation = elevation;
        linked.set_session_id(self.session_id());
        Some(linked)
    }

    /// Set this token's elevation type. # C: O(1)
    pub fn set_elevation(&mut self, elevation: u32) { self.elevation = elevation; }

    /// The security context this token acts in, for an access check: its
    /// user, current groups, privileges, owner and default DACL.
    /// # C: O(groups + privileges)
    pub fn subject(&self) -> ntsec::Subject {
        let mut subject = ntsec::Subject::from_unix(self.uid, self.gid, &[]);
        subject.groups = self.groups().iter().filter_map(|group| Some(ntsec::Group { sid: ntsec::Sid::decode(&group.sid)?.0, attributes: group.attributes })).collect();
        subject.privileges = self.privileges().iter().map(|privilege| (privilege.luid, privilege.attributes)).collect();
        if let Some((owner, _)) = ntsec::Sid::decode(&self.owner) { subject.owner = owner; }
        if let Some(acl) = self.default_dacl().and_then(|bytes| ntsec::Acl::decode(&bytes)) { subject.default_dacl = acl; }
        subject
    }
    pub const fn uid(&self) -> u32 { self.uid }
    pub const fn gid(&self) -> u32 { self.gid }
    pub const fn kind(&self) -> TokenKind { self.kind }
    pub const fn token_id(&self) -> u64 { self.token_id }
    pub fn modified_id(&self) -> u64 { self.modified_id.load(Ordering::Acquire) }
    pub const fn elevation(&self) -> u32 { self.elevation }
    /// Elevated: a full token, or a default one holding Administrators. # C: O(groups)
    pub fn is_elevated(&self) -> bool {
        match self.elevation {
            TOKEN_ELEVATION_TYPE_DEFAULT => self.subject().holds(&ntsec::sid::administrators(), false),
            elevation => elevation == TOKEN_ELEVATION_TYPE_FULL,
        }
    }
    /// Return the stable NT SID derived from this token's Unix identity. # C: O(1)
    pub fn user_sid(&self) -> [u8; 16] { sid(5, self.uid) }
    /// Default owner SID of objects this token creates. # C: O(1)
    pub fn owner_sid(&self) -> &[u8] { &self.owner }
    /// Primary group SID. # C: O(1)
    pub fn primary_group_sid(&self) -> &[u8] { &self.primary_group }
    /// Snapshot token group membership for serialization or policy. # C: O(groups)
    pub fn groups(&self) -> Vec<NtTokenGroup> { self.groups.lock().clone() }
    /// Add one privilege while assembling a freshly opened token. # C: O(1)
    pub fn add_privilege(&self, privilege: NtTokenPrivilege) { self.privileges.lock().push(privilege); }
    /// Replace or reset NT group state and return the state replaced. # C: O(groups)
    pub fn adjust_groups(&self, reset_to_default: bool, groups: Vec<NtTokenGroup>) -> Vec<NtTokenGroup> {
        let mut current = self.groups.lock();
        let previous = current.clone();
        *current = if reset_to_default { token_groups(&ntsec::Subject::from_unix(self.uid, self.gid, &[])) } else { groups };
        drop(current);
        self.touch();
        previous
    }
    pub fn replace_groups(&self, groups: Vec<NtTokenGroup>) { *self.groups.lock() = groups; }
    pub fn has_sid(&self, sid: &[u8; 16]) -> bool {
        self.groups.lock().iter().any(|group| group.sid == *sid && group.attributes & SE_GROUP_ENABLED != 0)
    }
    /// Disable every privilege. # C: O(privileges)
    pub fn disable_privileges(&self) {
        for privilege in self.privileges.lock().iter_mut() { privilege.attributes &= !SE_PRIVILEGE_ENABLED; }
        self.touch();
    }
    /// Apply `requested`: a removal drops the privilege, anything else sets
    /// its enabled bit. Returns the prior state of each changed privilege the
    /// `capacity` holds, and whether every requested privilege was held.
    /// # C: O(requested * privileges)
    pub fn adjust_privileges(&self, requested: &[NtTokenPrivilege], capacity: usize) -> (Vec<NtTokenPrivilege>, bool) {
        let mut privileges = self.privileges.lock();
        let mut previous = Vec::new();
        let mut all_assigned = true;
        for request in requested {
            let Some(index) = privileges.iter().position(|privilege| privilege.luid == request.luid) else { all_assigned = false; continue; };
            if request.attributes & SE_PRIVILEGE_REMOVED != 0 { privileges.remove(index); continue; }
            if previous.len() < capacity { previous.push(privileges[index]); }
            let current = &mut privileges[index];
            current.attributes = (current.attributes & SE_PRIVILEGE_ENABLED_BY_DEFAULT) | (request.attributes & SE_PRIVILEGE_ENABLED);
        }
        drop(privileges);
        self.touch();
        (previous, all_assigned)
    }
    /// Number of requested privileges the token holds. # C: O(requested * privileges)
    pub fn held_count(&self, requested: &[NtTokenPrivilege]) -> usize {
        let privileges = self.privileges.lock();
        requested.iter().filter(|request| privileges.iter().any(|privilege| privilege.luid == request.luid)).count()
    }
    pub fn privileges(&self) -> Vec<NtTokenPrivilege> { self.privileges.lock().clone() }
    /// Snapshot the optional self-relative default ACL owned by this token. # C: O(ACL)
    pub fn default_dacl(&self) -> Option<Vec<u8>> { self.default_dacl.lock().clone() }
    /// Replace the token's self-relative default ACL. # C: O(ACL)
    pub fn set_default_dacl(&self, acl: Option<Vec<u8>>) { *self.default_dacl.lock() = acl; }
    pub fn session_id(&self) -> u32 { self.session_id.load(Ordering::Acquire) }
    pub fn set_session_id(&self, value: u32) { self.session_id.store(value, Ordering::Release); }
    /// The token object's descriptor cell. # C: O(1)
    pub fn security(&self) -> &super::super::SecurityCell { &self.security }
    /// A changed token gets a new modified id. # C: O(1)
    fn touch(&self) { self.modified_id.store(next_luid(), Ordering::Release); }
}

/// `SECURITY_MANDATORY_HIGH_RID`: every token's integrity level.
const MANDATORY_HIGH_RID: u32 = 0x3000;
/// `SECURITY_MANDATORY_LABEL_AUTHORITY`.
const MANDATORY_LABEL_AUTHORITY: u64 = 16;
/// `SYSTEM_MANDATORY_LABEL_NO_WRITE_UP`.
const LABEL_NO_WRITE_UP: u32 = 0x1;

/// A token's own descriptor: the high mandatory label, with owner, group
/// and DACL from the token's own defaults. # C: O(groups)
fn label_descriptor(subject: &ntsec::Subject) -> ntsec::Descriptor {
    use ntsec::{acl::SYSTEM_MANDATORY_LABEL_ACE_TYPE, descriptor::{SE_SACL_PRESENT, LABEL_SECURITY_INFORMATION}};
    let label = ntsec::Ace { kind: SYSTEM_MANDATORY_LABEL_ACE_TYPE, flags: 0, mask: LABEL_NO_WRITE_UP,
        sid: ntsec::Sid::new(MANDATORY_LABEL_AUTHORITY, &[MANDATORY_HIGH_RID]) };
    let sd = ntsec::Descriptor { control: SE_SACL_PRESENT, owner: None, group: None, sacl: Some(ntsec::Acl::new(alloc::vec![label])), dacl: None };
    ntsec::Descriptor::stored(None, &sd, LABEL_SECURITY_INFORMATION, Some(subject))
}

/// Token groups as fixed SID slots: every identity SID is at most two
/// sub-authorities, and a shorter one is zero-padded. # C: O(groups)
fn token_groups(subject: &ntsec::Subject) -> Vec<NtTokenGroup> {
    subject.groups.iter().filter_map(|group| {
        let bytes = group.sid.to_vec();
        let mut sid = [0u8; 16];
        sid.get_mut(..bytes.len())?.copy_from_slice(&bytes);
        Some(NtTokenGroup { sid, attributes: group.attributes })
    }).collect()
}

/// Encode one Unix identity as a valid NT authority SID. # C: O(1)
pub fn sid_for_id(subauthority: u32) -> [u8; 16] {
    sid(5, subauthority)
}

pub(super) fn sid(authority: u64, subauthority: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0] = 1; out[1] = 2;
    let authority = authority.to_be_bytes();
    out[2..8].copy_from_slice(&authority[2..]);
    out[8..12].copy_from_slice(&21u32.to_le_bytes());
    out[12..16].copy_from_slice(&subauthority.to_le_bytes());
    out
}
