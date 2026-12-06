//! Token identity derived from Unix credentials.
//!
//! Module manifest: `assert` the byte form and the may-assert rule.
//!
//! The kernel's NT token and the registry service's peer both come from the
//! same effective uid, gid and supplementary groups, and both answer through
//! `Subject::from_unix`, so an access check reaches the same decision in
//! either place. Root is the machine's service account: it holds
//! Administrators and LocalSystem. A member of the administrators group
//! (`wheel`, the group the system's authorization policy treats as
//! administrators) is an administrator account: it holds Administrators and
//! the administrator privilege set, of which notify-change, driver load,
//! impersonation and global creation are enabled. Root holds the privileges
//! that override object security enabled too. Every other account is a
//! standard interactive user with notify-change alone: the machine is shared
//! by Unix users, so an account the system does not treat as an
//! administrator gets no administrator token.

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
pub const SE_INCREASE_QUOTA_PRIVILEGE: u64 = 5;
pub const SE_TCB_PRIVILEGE: u64 = 7;
pub const SE_SECURITY_PRIVILEGE: u64 = 8;
pub const SE_TAKE_OWNERSHIP_PRIVILEGE: u64 = 9;
pub const SE_LOAD_DRIVER_PRIVILEGE: u64 = 10;
pub const SE_SYSTEM_PROFILE_PRIVILEGE: u64 = 11;
pub const SE_SYSTEMTIME_PRIVILEGE: u64 = 12;
pub const SE_PROF_SINGLE_PROCESS_PRIVILEGE: u64 = 13;
pub const SE_INC_BASE_PRIORITY_PRIVILEGE: u64 = 14;
pub const SE_CREATE_PAGEFILE_PRIVILEGE: u64 = 15;
pub const SE_BACKUP_PRIVILEGE: u64 = 17;
pub const SE_RESTORE_PRIVILEGE: u64 = 18;
pub const SE_SHUTDOWN_PRIVILEGE: u64 = 19;
pub const SE_DEBUG_PRIVILEGE: u64 = 20;
pub const SE_SYSTEM_ENVIRONMENT_PRIVILEGE: u64 = 22;
pub const SE_CHANGE_NOTIFY_PRIVILEGE: u64 = 23;
pub const SE_REMOTE_SHUTDOWN_PRIVILEGE: u64 = 24;
pub const SE_UNDOCK_PRIVILEGE: u64 = 25;
pub const SE_MANAGE_VOLUME_PRIVILEGE: u64 = 28;
pub const SE_IMPERSONATE_PRIVILEGE: u64 = 29;
pub const SE_CREATE_GLOBAL_PRIVILEGE: u64 = 30;

/// An administrator account's privileges, in order, with the four held
/// enabled: notify-change, driver load, impersonation, global creation.
pub const ADMINISTRATOR_PRIVILEGES: [(u64, u32); 21] = [
    (SE_CHANGE_NOTIFY_PRIVILEGE, SE_PRIVILEGE_ENABLED), (SE_TCB_PRIVILEGE, 0), (SE_SECURITY_PRIVILEGE, 0),
    (SE_BACKUP_PRIVILEGE, 0), (SE_RESTORE_PRIVILEGE, 0), (SE_SYSTEMTIME_PRIVILEGE, 0), (SE_SHUTDOWN_PRIVILEGE, 0),
    (SE_REMOTE_SHUTDOWN_PRIVILEGE, 0), (SE_TAKE_OWNERSHIP_PRIVILEGE, 0), (SE_DEBUG_PRIVILEGE, 0),
    (SE_SYSTEM_ENVIRONMENT_PRIVILEGE, 0), (SE_SYSTEM_PROFILE_PRIVILEGE, 0), (SE_PROF_SINGLE_PROCESS_PRIVILEGE, 0),
    (SE_INC_BASE_PRIORITY_PRIVILEGE, 0), (SE_LOAD_DRIVER_PRIVILEGE, SE_PRIVILEGE_ENABLED), (SE_CREATE_PAGEFILE_PRIVILEGE, 0),
    (SE_INCREASE_QUOTA_PRIVILEGE, 0), (SE_UNDOCK_PRIVILEGE, 0), (SE_MANAGE_VOLUME_PRIVILEGE, 0),
    (SE_IMPERSONATE_PRIVILEGE, SE_PRIVILEGE_ENABLED), (SE_CREATE_GLOBAL_PRIVILEGE, SE_PRIVILEGE_ENABLED),
];
/// Privileges the service account holds enabled on top: it overrides
/// object security without asking.
const SERVICE_ENABLED: [u64; 4] = [SE_SECURITY_PRIVILEGE, SE_TAKE_OWNERSHIP_PRIVILEGE, SE_BACKUP_PRIVILEGE, SE_RESTORE_PRIVILEGE];
/// `SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED`.
pub const SE_PRIVILEGE_ENABLED_BY_DEFAULT: u32 = 0x1;
pub const SE_PRIVILEGE_ENABLED: u32 = 0x2;
const DEFAULT_PRIVILEGE: u32 = SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED;

/// `GENERIC_ALL`, the right a token's default DACL grants.
pub const GENERIC_ALL: u32 = 0x1000_0000;
/// Uid of the account that administers the machine.
pub const ADMINISTRATOR_UID: u32 = 0;
/// Gid of the administrators group (`wheel`, reserved as gid 10 by the
/// distribution's static uid/gid table).
pub const ADMINISTRATORS_GID: u32 = 10;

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
        groups.push(Group { sid: sid::local(), attributes: DEFAULT_GROUP });
        let service = uid == ADMINISTRATOR_UID;
        let administrator = service || gid == ADMINISTRATORS_GID || extra.contains(&ADMINISTRATORS_GID);
        let mut privileges = if administrator { ADMINISTRATOR_PRIVILEGES.to_vec() } else { alloc::vec![(SE_CHANGE_NOTIFY_PRIVILEGE, DEFAULT_PRIVILEGE)] };
        if administrator { groups.push(Group { sid: sid::administrators(), attributes: DEFAULT_GROUP | SE_GROUP_OWNER }); }
        if service {
            for (luid, attributes) in privileges.iter_mut() { if SERVICE_ENABLED.contains(luid) { *attributes = DEFAULT_PRIVILEGE; } }
        }
        if service {
            groups.push(Group { sid: sid::local_system(), attributes: DEFAULT_GROUP });
        } else {
            groups.push(Group { sid: sid::users(), attributes: DEFAULT_GROUP });
            groups.push(Group { sid: sid::interactive(), attributes: DEFAULT_GROUP });
        }
        let owner = if administrator { sid::administrators() } else { user.clone() };
        let defaulted = if service { sid::administrators() } else { user.clone() };
        groups.push(Group { sid: sid::authenticated_users(), attributes: DEFAULT_GROUP });
        let default_dacl = Acl::new(alloc::vec![Ace::allow(0, GENERIC_ALL, defaulted), Ace::allow(0, GENERIC_ALL, sid::local_system())]);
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

#[path = "subject/assert.rs"]
mod assert;
