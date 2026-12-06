//! Canonical per-kuid resource owner (`struct user_struct`).

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::AtomicI64;
use sync::{Spinlock, TaskList};

/// State shared by every credential carrying the same kernel uid.
pub struct UserAccount {
    uid: u32,
    pipe_pages: AtomicI64,
}

impl UserAccount {
    fn new(uid: u32) -> Self { Self { uid, pipe_pages: AtomicI64::new(0) } }

    /// Kernel uid naming this account. # C: O(1)
    pub fn uid(&self) -> u32 { self.uid }

    /// Linux `user_struct::pipe_bufs`. # C: O(1)
    pub fn pipe_pages(&self) -> &AtomicI64 { &self.pipe_pages }
}

static ACCOUNTS: Spinlock<BTreeMap<u32, Weak<UserAccount>>, TaskList> =
    Spinlock::new(BTreeMap::new());

/// Retain the one account object for `uid`, like Linux `alloc_uid`/`get_uid`.
/// The registry is touched only when credentials acquire or change owners;
/// resource operations use the retained account directly. # C: O(log N_users)
pub fn user_account(uid: u32) -> Arc<UserAccount> {
    let mut accounts = ACCOUNTS.lock();
    if let Some(account) = accounts.get(&uid).and_then(Weak::upgrade) {
        return account;
    }
    let account = Arc::new(UserAccount::new(uid));
    accounts.insert(uid, Arc::downgrade(&account));
    account
}

impl Drop for UserAccount {
    fn drop(&mut self) {
        let self_ptr = self as *const Self;
        let mut accounts = ACCOUNTS.lock();
        if accounts.get(&self.uid).is_some_and(|weak| weak.as_ptr() == self_ptr) {
            accounts.remove(&self.uid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_uid_shares_one_account_and_last_put_releases_it() {
        let first = user_account(81_001);
        let second = user_account(81_001);
        assert!(Arc::ptr_eq(&first, &second));
        drop(first);
        drop(second);
        assert!(!ACCOUNTS.lock().contains_key(&81_001));
    }

    #[test]
    fn different_uids_never_share_accounting() {
        let first = user_account(81_002);
        let second = user_account(81_003);
        assert!(!Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn credential_owner_tracks_real_uid_and_is_shared_by_fork_snapshot() {
        let creds = crate::Creds::root();
        creds.ruid.store(81_004, core::sync::atomic::Ordering::Release);
        // SAFETY: this test is the credential's only accessor.
        let owner = unsafe { creds.user_account() };
        assert_eq!(owner.uid(), 81_004);
        // SAFETY: this test is the credential's only mutator and the snapshot
        // is not published to a running task.
        let child = unsafe { creds.snapshot() };
        // SAFETY: the unpublished child has no other accessor.
        assert!(Arc::ptr_eq(&owner, &unsafe { child.user_account() }));
    }
}
