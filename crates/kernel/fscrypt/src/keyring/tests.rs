use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};
use sync::{FscryptDummy, Spinlock};

use super::{ClaimQuota, ClaimToken, InfoOwner, Keyring};
use crate::{Context, FsFacts, Info, InodeFacts, KeyId, MasterKey, Policy};

struct Owner {
    info: Spinlock<Option<Arc<Info>>, FscryptDummy>,
    evictions: AtomicU32,
}
struct Token(Arc<AtomicU32>);
impl ClaimToken for Token {}
impl Drop for Token { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::AcqRel); } }
struct Quota { live: Arc<AtomicU32>, fail: bool }
impl ClaimQuota for Quota {
    fn charge(&self, _: &[u8; crate::uapi::KEY_IDENTIFIER_SIZE], _: u32)
        -> Result<Box<dyn ClaimToken>, i32> {
        if self.fail { return Err(syscall::errno::Errno::Edquot.as_i32()); }
        self.live.fetch_add(1, Ordering::AcqRel);
        Ok(Box::new(Token(self.live.clone())))
    }
}
fn quota() -> Quota { Quota { live: Arc::new(AtomicU32::new(0)), fail: false } }
impl InfoOwner for Owner {
    fn identity(&self) -> usize { self as *const Self as usize }
    fn get(&self) -> Option<Arc<Info>> { self.info.lock().clone() }
    fn install(&self, info: Arc<Info>) -> Option<Arc<Info>> {
        let mut slot = self.info.lock();
        if let Some(current) = slot.as_ref() { return Some(current.clone()); }
        *slot = Some(info.clone()); Some(info)
    }
    fn clear(&self) { *self.info.lock() = None; }
    fn evict_dentries(&self) { self.evictions.fetch_add(1, Ordering::AcqRel); }
}

fn facts(id: KeyId) -> (Context, InodeFacts, FsFacts) {
    (Context { policy: Policy { version: crate::uapi::POLICY_V2,
        contents_mode: crate::uapi::MODE_AES_256_XTS,
        filenames_mode: crate::uapi::MODE_AES_256_CTS, flags: crate::uapi::FLAGS_PAD_4,
        log2_data_unit_size: 0, key: id }, nonce: [3; crate::uapi::FILE_NONCE_SIZE] },
     InodeFacts { is_dir: false, is_reg: true, is_symlink: false, casefolded: false },
     FsFacts { max_file_bytes: i64::MAX as u64, blkbits: 12, max_name_len: 255,
         stable_inodes: true, inodes_32bit: true, subblock_data_units: true })
}

fn attach(keys: &Arc<Keyring>, id: KeyId, ino: u32, owner: &Arc<dyn InfoOwner>) {
    let (ctx, inode, fs) = facts(id);
    let pending = keys.prepare(&id, |key| Info::prepare(&ctx, &inode, &fs, key, &[0; 16]))
        .unwrap().unwrap();
    assert!(keys.publish(pending.finish(ino), owner).is_some());
}

#[test]
fn removal_retains_prepared_and_active_inode_until_eviction() {
    let keys = Keyring::new();
    let key = MasterKey::new(&[9; 64]).unwrap();
    let id = KeyId::Identifier(key.identifier());
    assert!(keys.add(id, key, 42, &quota()).unwrap());
    let (ctx, inode, fs) = facts(id);
    let pending = keys.prepare(&id, |key| Info::prepare(&ctx, &inode, &fs, key, &[0; 16]))
        .unwrap().unwrap();
    assert_eq!(keys.remove_claim(&id, 42, false), Ok(super::Removal::Initiated));
    assert!(!keys.contains(&id));
    let owner: Arc<dyn InfoOwner> = Arc::new(Owner {
        info: Spinlock::new(None), evictions: AtomicU32::new(0),
    });
    assert!(keys.publish(pending.finish(42), &owner).is_none());
    assert!(owner.get().is_none());
    keys.forget(&owner);
    assert!(owner.get().is_none());
    assert!(keys.insert_system(id, MasterKey::new(&[9; 64]).unwrap()));
}

#[test]
fn eviction_targets_only_inodes_attached_to_removed_key() {
    let keys = Keyring::new();
    let key_a = MasterKey::new(&[1; 32]).unwrap();
    let key_b = MasterKey::new(&[2; 32]).unwrap();
    let id_a = KeyId::Identifier(key_a.identifier());
    let id_b = KeyId::Identifier(key_b.identifier());
    assert!(keys.add(id_a, key_a, 10, &quota()).unwrap());
    assert!(keys.add(id_b, key_b, 20, &quota()).unwrap());
    let a = Arc::new(Owner { info: Spinlock::new(None), evictions: AtomicU32::new(0) });
    let b = Arc::new(Owner { info: Spinlock::new(None), evictions: AtomicU32::new(0) });
    let a_owner: Arc<dyn InfoOwner> = a.clone();
    let b_owner: Arc<dyn InfoOwner> = b.clone();
    attach(&keys, id_a, 41, &a_owner);
    attach(&keys, id_b, 42, &b_owner);

    assert_eq!(keys.remove_claim(&id_a, 10, false), Ok(super::Removal::Initiated));
    keys.evict_dentries(&id_a);

    assert_eq!(a.evictions.load(Ordering::Acquire), 1);
    assert_eq!(b.evictions.load(Ordering::Acquire), 0);
}

#[test]
fn user_claims_have_one_owner_and_last_claim_starts_removal() {
    let keys = Keyring::new();
    let key = MasterKey::new(&[7; 32]).unwrap();
    let id = KeyId::Identifier(key.identifier());
    let quota = quota();
    assert!(keys.add(id, key.clone(), 11, &quota).unwrap());
    assert!(!keys.add(id, key, 22, &quota).unwrap());
    assert_eq!(quota.live.load(Ordering::Acquire), 2);
    assert_eq!(keys.status_for(&id, 11), super::KeyStatusInfo {
        status: super::KeyStatus::Present, user_count: 2, added_by_self: true,
    });
    assert_eq!(keys.remove_claim(&id, 11, false), Ok(super::Removal::OtherUsers));
    assert_eq!(quota.live.load(Ordering::Acquire), 1);
    assert!(keys.contains(&id));
    assert_eq!(keys.remove_claim(&id, 22, false), Ok(super::Removal::Initiated));
    assert_eq!(keys.status(&id), super::KeyStatus::Absent);
    assert_eq!(quota.live.load(Ordering::Acquire), 0);
}

#[test]
fn refused_claim_charge_publishes_no_master_key() {
    let keys = Keyring::new();
    let key = MasterKey::new(&[5; 32]).unwrap();
    let id = KeyId::Identifier(key.identifier());
    let quota = Quota { live: Arc::new(AtomicU32::new(0)), fail: true };
    assert_eq!(keys.add(id, key, 71, &quota), Err(syscall::errno::Errno::Edquot.as_i32()));
    assert_eq!(keys.status(&id), super::KeyStatus::Absent);
    assert_eq!(quota.live.load(Ordering::Acquire), 0);
}

#[test]
fn descriptor_keys_have_no_user_claim_and_any_privileged_remove_can_start() {
    let keys = Keyring::new();
    let id = KeyId::Descriptor([4; 8]);
    assert!(keys.add_descriptor(id, MasterKey::new(&[6; 32]).unwrap()));
    assert_eq!(keys.status_for(&id, 10).user_count, 0);
    assert_eq!(keys.remove_claim(&id, 99, false), Ok(super::Removal::Initiated));
    assert_eq!(keys.status(&id), crate::KeyStatus::Absent);
}
