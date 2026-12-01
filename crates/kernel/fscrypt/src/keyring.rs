//! One master-key registry for one mounted superblock.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use sync::{FscryptDummy, Spinlock};

use crate::{FscryptError, Info, KeyId, MasterKey, PreparedInfo};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum KeyStatus { Absent, Present, IncompletelyRemoved }

/// User-claim details reported by the key-status ioctl.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct KeyStatusInfo {
    pub status: KeyStatus,
    pub user_count: u32,
    pub added_by_self: bool,
}

/// Result of removing one or every user claim.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Removal { OtherUsers, Initiated, Retried }

/// One generic-key quota charge owned by one fsuid claim. Dropping the token
/// refunds the canonical key quota; fscrypt has no parallel quota counter.
pub trait ClaimToken: Send + Sync {}

/// Canonical generic-key service used to charge an identifier-key claim.
pub trait ClaimQuota: Send + Sync {
    /// Charge the current fsuid and return that identity with its owned token.
    /// # C: generic key allocation
    fn charge(&self, identifier: &[u8; crate::uapi::KEY_IDENTIFIER_SIZE], fsuid: u32)
        -> Result<Box<dyn ClaimToken>, i32>;
}

/// Prepared new-inode information tied to the key generation that built it.
pub struct PendingInfo {
    keyring: Weak<Keyring>,
    id: KeyId,
    generation: u64,
    prepared: Option<PreparedInfo>,
    reserved: bool,
}

/// Inode-number-finalized information not yet published into `i_crypt_info`.
pub struct ResolvedInfo {
    keyring: Weak<Keyring>,
    id: KeyId,
    generation: u64,
    info: Arc<Info>,
    reserved: bool,
}

impl PendingInfo {
    /// Fold in the allocated inode number without allocation. # C: O(1)
    pub fn finish(mut self, ino: u32) -> ResolvedInfo {
        let prepared = self.prepared.take().expect("pending fscrypt info");
        self.reserved = false;
        ResolvedInfo { keyring: self.keyring.clone(), id: self.id, generation: self.generation,
            info: Arc::new(prepared.finish(ino)), reserved: true }
    }
}

impl ResolvedInfo {
    /// Borrow the finalized information before inode publication. # C: O(1)
    pub fn info(&self) -> &Info { &self.info }
}

impl Drop for PendingInfo {
    fn drop(&mut self) {
        if self.reserved { if let Some(keys) = self.keyring.upgrade() {
            keys.release_reservation(&self.id, self.generation);
        } }
    }
}

impl Drop for ResolvedInfo {
    fn drop(&mut self) {
        if self.reserved { if let Some(keys) = self.keyring.upgrade() {
            keys.release_reservation(&self.id, self.generation);
        } }
    }
}

/// Canonical inode operations needed by the common keyring. Implementations
/// store `Info` directly in the inode's sole `i_crypt_info` slot.
pub trait InfoOwner: Send + Sync {
    /// Stable identity of the canonical inode carrying this slot. # C: O(1)
    fn identity(&self) -> usize;
    /// Snapshot `i_crypt_info`. # C: O(1)
    fn get(&self) -> Option<Arc<Info>>;
    /// Publish `i_crypt_info` once and return the canonical winner. # C: O(1)
    fn install(&self, info: Arc<Info>) -> Option<Arc<Info>>;
    /// Clear `i_crypt_info` during key removal. # C: O(1)
    fn clear(&self);
    /// Prune unused dentries that keep this decrypted inode cached. # C: VFS-dependent
    fn evict_dentries(&self);
}

struct EntryState {
    key: Option<MasterKey>,
    users: BTreeMap<u32, Box<dyn ClaimToken>>,
    system: bool,
}

struct Entry {
    generation: u64,
    present: Arc<AtomicBool>,
    state: sched::rwsem::RwSem<EntryState>,
    pending: AtomicU32,
    inodes: Spinlock<alloc::vec::Vec<Arc<dyn InfoOwner>>, FscryptDummy>,
}

struct State {
    entries: BTreeMap<KeyId, Arc<Entry>>,
    generation: u64,
}

static ADD_MUTEX: sched::live::Mutex<()> = sched::live::Mutex::new(());

/// Master keys installed on a mounted filesystem. Key bytes and the list of
/// inodes resolved from each key have no filesystem-private copy.
pub struct Keyring {
    state: Spinlock<State, FscryptDummy>,
}

impl Keyring {
    /// Observable lifecycle state of one master key. # C: O(log keys)
    pub fn status(&self, id: &KeyId) -> KeyStatus {
        let Some(entry) = self.find(id) else { return KeyStatus::Absent; };
        if entry.present.load(Ordering::Acquire) { KeyStatus::Present }
        else if Self::active(&entry) { KeyStatus::IncompletelyRemoved }
        else { KeyStatus::Absent }
    }
    /// Status and per-fsuid claims for one key. # C: O(log keys)
    pub fn status_for(&self, id: &KeyId, fsuid: u32) -> KeyStatusInfo {
        let Some(entry) = self.find(id) else { return KeyStatusInfo {
            status: KeyStatus::Absent, user_count: 0, added_by_self: false,
        }; };
        // SAFETY: ioctl callers are in process context and hold no spinlock here.
        let state = unsafe { entry.state.read() };
        KeyStatusInfo {
            status: if entry.present.load(Ordering::Acquire) { KeyStatus::Present }
                else if !Self::active(&entry) { KeyStatus::Absent }
                else { KeyStatus::IncompletelyRemoved },
            user_count: state.users.len().min(u32::MAX as usize) as u32,
            added_by_self: state.users.contains_key(&fsuid),
        }
    }
    /// Allocate an empty superblock keyring. # C: O(1)
    pub fn new() -> Arc<Self> {
        Arc::new(Self { state: Spinlock::new(State { entries: BTreeMap::new(), generation: 0 }) })
    }

    /// Install a key under the identifier a policy stores. An existing entry
    /// remains authoritative rather than changing live inode keys. # C: O(log keys)
    pub fn insert_system(&self, id: KeyId, key: MasterKey) -> bool {
        self.add_without_claim(id, key, true)
    }

    /// Add or renew a user claim to an identifier master key.
    /// # C: O(log keys)+generic key allocation
    /// # Ctx: process
    /// # Sleeps: on concurrent master-key addition
    pub fn add(&self, id: KeyId, key: MasterKey, fsuid: u32, quota: &dyn ClaimQuota)
        -> Result<bool, i32> {
        let KeyId::Identifier(identifier) = id else { return Err(syscall::errno::Errno::Einval.as_i32()); };
        // SAFETY: fscrypt ioctls run in process context with no spinlock held at this boundary.
        let _add = unsafe { ADD_MUTEX.lock() };
        if let Some(entry) = self.find(&id) {
            // SAFETY: the global add mutex is sleepable and no spinlock is held here.
            let mut state = unsafe { entry.state.write() };
            if state.users.contains_key(&fsuid) {
                let newly_present = !entry.present.load(Ordering::Acquire);
                if newly_present { state.key = Some(key); entry.present.store(true, Ordering::Release); }
                return Ok(newly_present);
            }
            let token = quota.charge(&identifier, fsuid)?;
            state.users.insert(fsuid, token);
            let newly_present = !entry.present.load(Ordering::Acquire);
            if newly_present { state.key = Some(key); entry.present.store(true, Ordering::Release); }
            return Ok(newly_present);
        }
        let token = quota.charge(&identifier, fsuid)?;
        let mut users = BTreeMap::new();
        users.insert(fsuid, token);
        self.publish_new(id, EntryState { key: Some(key), users, system: false });
        Ok(true)
    }

    /// Add or restore a privileged descriptor key without a user claim. # C: O(log keys)
    pub fn add_descriptor(&self, id: KeyId, key: MasterKey) -> bool {
        self.add_without_claim(id, key, false)
    }

    fn add_without_claim(&self, id: KeyId, key: MasterKey, system_key: bool) -> bool {
        // SAFETY: key installation runs in process context with no spinlock held here.
        let _add = unsafe { ADD_MUTEX.lock() };
        if let Some(entry) = self.find(&id) {
            // SAFETY: the global add mutex is sleepable and no spinlock is held here.
            let mut state = unsafe { entry.state.write() };
            let newly_present = !entry.present.load(Ordering::Acquire);
            if newly_present { state.key = Some(key); entry.present.store(true, Ordering::Release); }
            if system_key { state.system = true; }
            return newly_present;
        }
        self.publish_new(id, EntryState { key: Some(key), users: BTreeMap::new(), system: system_key });
        true
    }

    /// Remove one user's claim or all user claims, then initiate key removal
    /// when no claim remains. System keys are not removable through this ABI.
    /// # C: O(log keys)
    pub fn remove_claim(&self, id: &KeyId, fsuid: u32, all_users: bool)
        -> Result<Removal, ()> {
        let Some(entry) = self.find(id) else { return Err(()); };
        // SAFETY: key-removal ioctls run in process context with no spinlock held here.
        let mut state = unsafe { entry.state.write() };
        if state.system { return Err(()); }
        if !entry.present.load(Ordering::Acquire) { return Ok(Removal::Retried); }
        let removed = if all_users { core::mem::take(&mut state.users) }
        else if state.users.is_empty() { BTreeMap::new() }
        else {
            let Some(token) = state.users.remove(&fsuid) else { return Err(()); };
            let mut removed = BTreeMap::new();
            removed.insert(fsuid, token);
            removed
        };
        if !state.users.is_empty() { drop(state); drop(removed); return Ok(Removal::OtherUsers); }
        state.key = None;
        entry.present.store(false, Ordering::Release);
        drop(state);
        drop(removed);
        self.reap_removed(id);
        Ok(Removal::Initiated)
    }

    /// Reap dead inode owners after the VFS dcache eviction pass. # C: O(inodes)
    pub fn reap_removed(&self, id: &KeyId) {
        // SAFETY: dcache shrinking and its fscrypt reap run in process context without a spinlock.
        let _add = unsafe { ADD_MUTEX.lock() };
        let Some(entry) = self.find(id) else { return; };
        entry.inodes.lock().retain(|inode| inode.get().is_some());
        if entry.present.load(Ordering::Acquire) || Self::active(&entry) { return; }
        let mut map = self.state.lock();
        if map.entries.get(id).is_some_and(|held| Arc::ptr_eq(held, &entry)) {
            map.entries.remove(id);
        }
    }

    /// Whether active inode state still pins a removed key. # C: O(log keys)
    pub fn files_busy(&self, id: &KeyId) -> bool {
        let Some(entry) = self.find(id) else { return false; };
        !entry.present.load(Ordering::Acquire) && Self::active(&entry)
    }

    /// Try to evict only dentries attached to inodes decrypted by `id`.
    /// # C: O(attached inodes + their dentries)
    pub fn evict_dentries(&self, id: &KeyId) {
        let Some(entry) = self.find(id) else { return; };
        let owners = entry.inodes.lock().clone();
        for owner in owners { owner.evict_dentries(); }
    }

    /// Whether this superblock currently holds `id`. # C: O(log keys)
    pub fn contains(&self, id: &KeyId) -> bool {
        let Some(entry) = self.find(id) else { return false; };
        entry.present.load(Ordering::Acquire)
    }

    /// Clone a key for setup without retaining the registry lock across
    /// cipher allocation. Filesystem code must not retain the clone. # C: O(log keys)
    pub fn get(&self, id: &KeyId) -> Option<MasterKey> {
        let entry = self.find(id)?;
        // SAFETY: filesystem callers are in process context and hold no spinlock here.
        let state = unsafe { entry.state.read() };
        if entry.present.load(Ordering::Acquire) { state.key.clone() } else { None }
    }

    /// Prepare a new inode before filesystem transaction admission. A key
    /// removed while preparation runs prevents the prepared result from being
    /// returned. # C: O(log keys)+setup
    pub fn prepare(self: &Arc<Self>, id: &KeyId,
        build: impl FnOnce(&MasterKey) -> Result<PreparedInfo, FscryptError>)
        -> Result<Option<PendingInfo>, FscryptError> {
        let Some(entry) = self.find(id) else { return Ok(None); };
        let (key, generation) = {
            // SAFETY: inode creation runs in process context and holds no spinlock here.
            let state = unsafe { entry.state.read() };
            if !entry.present.load(Ordering::Acquire) { return Ok(None); }
            let Some(key) = state.key.clone() else { return Ok(None); };
            entry.pending.fetch_add(1, Ordering::AcqRel);
            (key, entry.generation)
        };
        let mut prepared = match build(&key) {
            Ok(prepared) => prepared,
            Err(error) => { self.release_reservation(id, generation); return Err(error); }
        };
        prepared.bind_master(entry.present.clone());
        let valid = self.find(id).filter(|held| Arc::ptr_eq(held, &entry)).is_some_and(|held| {
            // SAFETY: inode creation runs in process context and holds no spinlock here.
            held.present.load(Ordering::Acquire)
        });
        if !valid { self.release_reservation(id, generation); return Ok(None); }
        Ok(Some(PendingInfo { keyring: Arc::downgrade(self), id: *id, generation,
            prepared: Some(prepared), reserved: true }))
    }

    /// Publish finalized new-inode information into the canonical slot if its
    /// master key generation is still present. # C: O(log keys)
    pub fn publish(&self, mut resolved: ResolvedInfo, inode: &Arc<dyn InfoOwner>)
        -> Option<Arc<Info>> {
        let entry = self.find(&resolved.id)?;
        if entry.generation != resolved.generation { return None; }
        // SAFETY: inode publication runs in process context and holds no spinlock here.
        let _state = unsafe { entry.state.read() };
        if !entry.present.load(Ordering::Acquire) { return None; }
        let info = inode.install(resolved.info.clone())?;
        let mut inodes = entry.inodes.lock();
        if !inodes.iter().any(|held| held.identity() == inode.identity()) {
            inodes.push(inode.clone());
        }
        drop(inodes);
        entry.pending.fetch_sub(1, Ordering::AcqRel);
        resolved.reserved = false;
        Some(info)
    }

    /// Build and attach one inode's information from its named master key.
    /// Key removal racing setup wins: the generation is rechecked before
    /// publication, so removed key material cannot become newly reachable.
    /// # C: O(log keys)+setup
    pub fn setup(&self, id: &KeyId, inode: &Arc<dyn InfoOwner>,
        build: impl FnOnce(&MasterKey) -> Result<Info, FscryptError>)
        -> Result<Option<Arc<Info>>, FscryptError>
    {
        if let Some(info) = inode.get() { return Ok(Some(info)); }
        let Some(entry) = self.find(id) else { return Ok(None); };
        // SAFETY: inode setup runs in process context and holds no spinlock here.
        let state = unsafe { entry.state.read() };
        if !entry.present.load(Ordering::Acquire) { return Ok(None); }
        let Some(key) = state.key.clone() else { return Ok(None); };
        let mut built = build(&key)?;
        built.bind_master(entry.present.clone());
        let info = Arc::new(built);
        let Some(info) = inode.install(info) else { return Ok(None); };
        let mut inodes = entry.inodes.lock();
        if !inodes.iter().any(|held| held.identity() == inode.identity()) {
            inodes.push(inode.clone());
        }
        Ok(Some(info))
    }

    /// Detach an inode from every key list during eviction or policy change,
    /// then clear its sole information slot. # C: O(keys + attached inodes)
    pub fn forget(&self, inode: &Arc<dyn InfoOwner>) {
        self.forget_identity(inode.identity());
        inode.clear();
    }

    /// Detach the inode already entering final VFS eviction. # C: O(keys + attached inodes)
    pub fn forget_identity(&self, identity: usize) {
        let entries: alloc::vec::Vec<Arc<Entry>> = self.state.lock().entries.values().cloned().collect();
        for entry in entries {
            entry.inodes.lock().retain(|held| held.identity() != identity);
        }
    }

    fn release_reservation(&self, id: &KeyId, generation: u64) {
        let Some(entry) = self.find(id) else { return; };
        if entry.generation != generation { return; }
        let _ = entry.pending.fetch_update(Ordering::AcqRel, Ordering::Acquire,
                                           |value| Some(value.saturating_sub(1)));
    }

    fn find(&self, id: &KeyId) -> Option<Arc<Entry>> {
        self.state.lock().entries.get(id).cloned()
    }

    fn active(entry: &Entry) -> bool {
        entry.pending.load(Ordering::Acquire) != 0 || !entry.inodes.lock().is_empty()
    }

    fn publish_new(&self, id: KeyId, inner: EntryState) {
        let mut state = self.state.lock();
        state.generation = state.generation.wrapping_add(1);
        let generation = state.generation;
        state.entries.insert(id, Arc::new(Entry { generation, present: Arc::new(AtomicBool::new(true)),
            state: sched::rwsem::RwSem::new(inner), pending: AtomicU32::new(0),
            inodes: Spinlock::new(alloc::vec::Vec::new()) }));
    }
}

#[cfg(test)]
#[path = "keyring/tests.rs"]
mod tests;
