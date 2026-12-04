//! Token identity derived from Unix credentials.
//!
//! The kernel's NT token and the registry service's peer both come from the
//! same effective uid, gid and supplementary groups, and both answer through
//! `Subject::from_unix`, so an access check reaches the same decision in
//! either place. Root is the machine's administrator and its service
//! account: it holds Administrators and LocalSystem and the privileges that
//! override object security. Every other account is a standard interactive
//! user.

use alloc::vec::Vec;
use crate::{acl::{Ace, Acl}, sid::{self, Sid}};

/// `SE_GROUP_*` attributes.
pub const SE_GROUP_MANDATORY: u32 = 0x1;
pub const SE_GROUP_ENABLED_BY_DEFAULT: u32 = 0x2;
pub const SE_GROUP_ENABLED: u32 = 0x4;
pub const SE_GROUP_OWNER: u32 = 0x8;
pub const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;
const DEFAULT_GROUP: u32 = SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED;

/// Privilege LUIDs (`SE_*_PRIVILEGE`).
pub const SE_SECURITY_PRIVILEGE: u64 = 8;
pub const SE_TAKE_OWNERSHIP_PRIVILEGE: u64 = 9;
pub const SE_BACKUP_PRIVILEGE: u64 = 17;
pub const SE_RESTORE_PRIVILEGE: u64 = 18;
pub const SE_CHANGE_NOTIFY_PRIVILEGE: u64 = 23;
/// `SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED`.
pub const SE_PRIVILEGE_ENABLED_BY_DEFAULT: u32 = 0x1;
pub const SE_PRIVILEGE_ENABLED: u32 = 0x2;
const DEFAULT_PRIVILEGE: u32 = SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED;

/// `GENERIC_ALL`, the right a token's default DACL grants.
pub const GENERIC_ALL: u32 = 0x1000_0000;
/// Uid of the account that administers the machine.
pub const ADMINISTRATOR_UID: u32 = 0;

/// One token group and its `SE_GROUP_*` attributes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Group { pub sid: Sid, pub attributes: u32 }

/// The security context one caller acts in.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Subject {
    pub user: Sid,
    pub groups: Vec<Group>,
    /// Default owner of objects this subject creates.
    pub owner: Sid,
    pub primary_group: Sid,
    pub default_dacl: Acl,
    /// `(luid, SE_PRIVILEGE_*)` pairs.
    pub privileges: Vec<(u64, u32)>,
}

impl Subject {
    /// The token for effective `uid`/`gid` and supplementary `extra` gids.
    /// # C: O(extra)
    pub fn from_unix(uid: u32, gid: u32, extra: &[u32]) -> Self {
        let user = sid::unix_id(uid);
        let primary_group = sid::unix_id(gid);
        let mut groups = alloc::vec![Group { sid: primary_group.clone(), attributes: DEFAULT_GROUP }];
        for id in extra { let sid = sid::unix_id(*id); if !groups.iter().any(|group| group.sid == sid) { groups.push(Group { sid, attributes: DEFAULT_GROUP }); } }
        groups.push(Group { sid: sid::everyone(), attributes: DEFAULT_GROUP });
        let mut privileges = alloc::vec![(SE_CHANGE_NOTIFY_PRIVILEGE, DEFAULT_PRIVILEGE)];
        let (owner, service) = if uid == ADMINISTRATOR_UID {
            groups.push(Group { sid: sid::administrators(), attributes: DEFAULT_GROUP | SE_GROUP_OWNER });
            groups.push(Group { sid: sid::local_system(), attributes: DEFAULT_GROUP });
            for luid in [SE_SECURITY_PRIVILEGE, SE_TAKE_OWNERSHIP_PRIVILEGE, SE_BACKUP_PRIVILEGE, SE_RESTORE_PRIVILEGE] { privileges.push((luid, DEFAULT_PRIVILEGE)); }
            (sid::administrators(), sid::administrators())
        } else {
            groups.push(Group { sid: sid::users(), attributes: DEFAULT_GROUP });
            groups.push(Group { sid: sid::interactive(), attributes: DEFAULT_GROUP });
            (user.clone(), user.clone())
        };
        groups.push(Group { sid: sid::authenticated_users(), attributes: DEFAULT_GROUP });
        let default_dacl = Acl::new(alloc::vec![Ace::allow(0, GENERIC_ALL, service), Ace::allow(0, GENERIC_ALL, sid::local_system())]);
        Self { user, groups, owner, primary_group, default_dacl, privileges }
    }

    /// Whether `sid` is the user or an enabled group; a deny-only group
    /// matches only a deny ACE. # C: O(groups)
    pub fn holds(&self, sid: &Sid, deny: bool) -> bool {
        if self.user == *sid { return true; }
        self.groups.iter().any(|group| group.sid == *sid && group.attributes & SE_GROUP_ENABLED != 0
            && (deny || group.attributes & SE_GROUP_USE_FOR_DENY_ONLY == 0))
    }

    /// Whether an object may be owned by `sid`: the user, an owner-capable
    /// group, or any SID when the subject may restore. # C: O(groups)
    pub fn may_own(&self, sid: &Sid) -> bool {
        self.user == *sid || self.has_privilege(SE_RESTORE_PRIVILEGE)
            || self.groups.iter().any(|group| group.sid == *sid && group.attributes & SE_GROUP_OWNER != 0)
    }

    /// Whether privilege `luid` is held and enabled. # C: O(privileges)
    pub fn has_privilege(&self, luid: u64) -> bool {
        self.privileges.iter().any(|(held, attributes)| *held == luid && attributes & SE_PRIVILEGE_ENABLED != 0)
    }
}
