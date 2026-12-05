//! One binfmt_misc instance per user namespace: the handler list, the global
//! enable switch, and the exec-time search.
//!
//! The initial user namespace's instance always exists. Another namespace gets
//! its own on its first binfmt_misc mount; until then, and for every namespace
//! that never mounts one, exec uses the nearest ancestor's handlers.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use namespace_identity::{NamespaceId, NamespaceKind};
use sync::{Spinlock, TaskList as LockClass};

use super::entry::Entry;
use super::uapi::BINPRM_BUF_SIZE;

/// Linux `struct binfmt_misc`.
pub struct Instance {
    enabled: AtomicBool,
    /// Newest registration first: a later handler shadows an earlier one that
    /// matches the same binary.
    entries: Spinlock<Vec<Arc<Entry>>, LockClass>,
}

impl Instance {
    /// # C: O(1)
    pub fn new() -> Self { Self { enabled: AtomicBool::new(true), entries: Spinlock::new(Vec::new()) } }
    /// # C: O(1)
    pub fn enabled(&self) -> bool { self.enabled.load(Ordering::Acquire) }
    /// # C: O(1)
    pub fn set_enabled(&self, on: bool) { self.enabled.store(on, Ordering::Release) }

    /// Add a handler unless its name is taken. Control-file names are taken.
    /// # C: O(N)
    pub fn add(&self, entry: Arc<Entry>, reserved: &[&str]) -> Result<(), vfs::VfsError> {
        let mut entries = self.entries.lock();
        if reserved.contains(&entry.name.as_str()) || entries.iter().any(|e| e.name == entry.name) {
            return Err(vfs::VfsError::Eexist);
        }
        entries.insert(0, entry);
        Ok(())
    }

    /// Unlink one handler if it is still listed. # C: O(N)
    pub fn remove(&self, entry: &Arc<Entry>) {
        self.entries.lock().retain(|e| !Arc::ptr_eq(e, entry));
    }

    /// Unlink every handler. # C: O(N)
    pub fn clear(&self) { self.entries.lock().clear(); }

    /// # C: O(N)
    pub fn lookup(&self, name: &str) -> Option<Arc<Entry>> {
        self.entries.lock().iter().find(|e| e.name == name).cloned()
    }

    /// Snapshot of the listed handlers, newest first. # C: O(N)
    pub fn snapshot(&self) -> Vec<Arc<Entry>> { self.entries.lock().clone() }

    /// The handler for a binary whose head is `buf`, asked for as `interp`.
    /// The returned reference keeps the handler alive across a concurrent
    /// removal. `None` when the instance is disabled or nothing matches.
    /// # C: O(N * magic size)
    pub fn search(&self, buf: &[u8; BINPRM_BUF_SIZE], interp: &[u8]) -> Option<Arc<Entry>> {
        if !self.enabled() { return None; }
        self.entries.lock().iter().find(|e| e.matches(buf, interp)).cloned()
    }
}

impl Default for Instance { fn default() -> Self { Self::new() } }

/// The initial user namespace's instance and every other namespace's.
static INITIAL: Spinlock<Option<Arc<Instance>>, LockClass> = Spinlock::new(None);
static BY_NAMESPACE: Spinlock<BTreeMap<u64, Arc<Instance>>, LockClass> = Spinlock::new(BTreeMap::new());

/// # C: O(1)
pub fn initial() -> Arc<Instance> {
    INITIAL.lock().get_or_insert_with(|| Arc::new(Instance::new())).clone()
}

/// The instance a namespace owns, if it has one. # C: O(log N)
pub fn owned_by(ns: &namespace_identity::Namespace) -> Option<Arc<Instance>> {
    if ns.is_initial() { return Some(initial()); }
    BY_NAMESPACE.lock().get(&ns.id().as_u64()).cloned()
}

/// The instance a namespace's first mount creates; later mounts share it.
/// # C: O(log N)
pub fn get_or_create(ns: &namespace_identity::Namespace) -> Arc<Instance> {
    if ns.is_initial() { return initial(); }
    let mut map = BY_NAMESPACE.lock();
    if let Some(found) = map.get(&ns.id().as_u64()) { return found.clone(); }
    let made = Arc::new(Instance::new());
    map.insert(ns.id().as_u64(), made.clone());
    drop(map);
    ns.register_finalizer(forget);
    made
}

/// Namespace finalizer: the instance dies with its user namespace. # C: O(log N)
fn forget(kind: NamespaceKind, id: NamespaceId) {
    if kind == NamespaceKind::User { BY_NAMESPACE.lock().remove(&id.as_u64()); }
}

/// The instance exec consults for a task in `ns`: its own, else the nearest
/// ancestor's, else the initial one (Linux `load_binfmt_misc`).
/// # C: O(namespace depth * log N)
pub fn for_exec(ns: &namespace_identity::Namespace) -> Arc<Instance> {
    if let Some(own) = owned_by(ns) { return own; }
    let mut parent = ns.parent();
    while let Some(p) = parent {
        if let Some(own) = owned_by(&p) { return own; }
        parent = p.parent();
    }
    initial()
}

/// The instance for the calling task's user namespace. # C: O(namespace depth)
pub fn current_for_exec() -> Arc<Instance> {
    match current_user_ns() {
        Some(ns) => for_exec(&ns),
        None => initial(),
    }
}

/// The calling task's user namespace. # C: O(1)
pub(crate) fn current_user_ns() -> Option<namespace_identity::NamespaceRef> {
    sched::live::current().and_then(|task| task.namespace_owner(NamespaceKind::User))
}
