//! Key security (`31ac§3`): hive root descriptors, the hive owner's
//! identity, and the creator context a key creation is assigned under.
use super::*;
use ntsec::{acl::{Ace, Acl, CONTAINER_INHERIT_ACE, INHERIT_ONLY_ACE}, access::{KEY_ALL_ACCESS, KEY_CREATE_SUB_KEY, KEY_READ, KEY}, descriptor::*, sid, Descriptor, Subject};

/// Root descriptor of the machine hive: the Windows SOFTWARE hive root.
/// Owner Administrators; a protected DACL inherited by every key granting
/// Administrators and LocalSystem full control, the creator of a subkey full
/// control over it, and Users read. # C: O(1)
pub fn machine_root() -> Descriptor {
    Descriptor { control: SE_DACL_PRESENT | SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED,
        owner: Some(sid::administrators()), group: Some(sid::local_system()), sacl: None,
        dacl: Some(Acl::new(alloc_aces([
            Ace::allow(CONTAINER_INHERIT_ACE, KEY_ALL_ACCESS, sid::administrators()),
            Ace::allow(CONTAINER_INHERIT_ACE | INHERIT_ONLY_ACE, KEY_ALL_ACCESS, sid::creator_owner()),
            Ace::allow(CONTAINER_INHERIT_ACE, KEY_ALL_ACCESS, sid::local_system()),
            Ace::allow(CONTAINER_INHERIT_ACE, KEY_READ, sid::users()),
        ]))) }
}

/// Root descriptor of an account hive, as a user profile's hive root:
/// owned by the account; the account, LocalSystem and Administrators hold
/// full control and restricted code reads, all inherited. # C: O(1)
pub fn account_root(account: &Subject) -> Descriptor {
    Descriptor { control: SE_DACL_PRESENT | SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED,
        owner: Some(account.user.clone()), group: Some(account.primary_group.clone()), sacl: None,
        dacl: Some(Acl::new(alloc_aces([
            Ace::allow(CONTAINER_INHERIT_ACE, KEY_ALL_ACCESS, account.user.clone()),
            Ace::allow(CONTAINER_INHERIT_ACE, KEY_ALL_ACCESS, sid::local_system()),
            Ace::allow(CONTAINER_INHERIT_ACE, KEY_ALL_ACCESS, sid::administrators()),
            Ace::allow(CONTAINER_INHERIT_ACE, KEY_READ, sid::restricted()),
        ]))) }
}

fn alloc_aces<const N: usize>(aces: [Ace; N]) -> Vec<Ace> { aces.into_iter().collect() }

/// Descriptor a predefined root key of `hive` starts with. # C: O(1)
pub(crate) fn root_descriptor(hive: Option<Hive>) -> Descriptor {
    match hive { Some(Hive::Account) => account_root(&hive_owner(hive)), _ => machine_root() }
}

/// Identity the hive belongs to: the administrator for the machine hive and
/// transfer snapshots, the serving process's account for an account hive.
/// # C: O(1)
pub(crate) fn hive_owner(hive: Option<Hive>) -> Subject {
    match hive {
        // SAFETY: geteuid/getegid read the calling process's credentials and cannot fail.
        Some(Hive::Account) => unsafe { Subject::from_unix(libc::geteuid(), libc::getegid(), &[]) },
        _ => Subject::from_unix(ntsec::subject::ADMINISTRATOR_UID, ntsec::subject::ADMINISTRATOR_UID, &[]),
    }
}

impl Registry {
    /// Identity owner-level operations act as. # C: O(1)
    pub(crate) fn owner_subject(&self) -> Subject { hive_owner(self.hive) }

    /// Re-own an account hive copied from another account's: the root takes
    /// `account`'s root descriptor and every key below it the descriptor
    /// inheritance assigns, as a profile's hive is re-secured for the account
    /// it is copied to. # C: O(N_keys)
    pub(crate) fn reassign_account(&mut self, account: &Subject) -> Result<(), Error> {
        let identities: Vec<Name> = self.keys.keys().cloned().collect();
        for identity in identities {
            let security = match identity.rsplit_once_separator() {
                None => account_root(account),
                Some((parent, _)) => ntsec::assign(Some(self.security(parent)?), None, account, true, &KEY).map_err(|_| Error::InvalidOwner)?,
            };
            self.keys.get_mut(&identity).ok_or(Error::MissingKey)?.security = security;
        }
        Ok(())
    }
}

/// Who a creation is made for and how it is checked.
pub(crate) struct Creator<'a> { pub(crate) subject: &'a Subject, pub(crate) explicit: Option<&'a Descriptor>, pub(crate) checked: bool }

impl<'a> Creator<'a> {
    /// The hive owner creating unchecked (setup, load, upgrade). # C: O(1)
    pub(crate) fn owner(subject: &'a Subject) -> Self { Self { subject, explicit: None, checked: false } }

    /// Refuse unless the subject may create a subkey under `parent`. # C: O(ACEs)
    pub(crate) fn may_create_below(&self, parent: &Descriptor) -> Result<(), Error> {
        ntsec::access_check(parent, self.subject, KEY_CREATE_SUB_KEY, &KEY).map(|_| ()).map_err(denial)
    }
}

/// Registry error one access-check refusal answers with. # C: O(1)
pub(crate) fn denial(denied: ntsec::Denied) -> Error {
    match denied { ntsec::Denied::AccessDenied => Error::AccessDenied, ntsec::Denied::PrivilegeNotHeld => Error::PrivilegeNotHeld, ntsec::Denied::InvalidDescriptor => Error::InvalidSecurity }
}

#[cfg(test)]
#[path = "security/tests.rs"]
mod tests;
