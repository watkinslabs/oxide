//! Object-directory tree: a name pins its parent directory, a directory
//! holds its children weakly, and a permanent child is also held strongly.
//!
//! An object's name lives exactly as long as the object: a temporary name
//! disappears when the last reference to the object goes, whoever held it,
//! and a directory cannot die while a named child still references it.
//! All of this state is read and written only under the namespace lock.
use super::*;
use alloc::sync::Weak;
use core::cell::UnsafeCell;

/// Where one object is linked: its parent directory (a counted reference) and
/// its leaf name inside it.
pub(in super::super) struct ObjectName { pub(super) parent: Arc<NtObject>, pub(super) leaf: String }

/// One directory entry. `pin` is the permanence reference.
pub(super) struct Child { pub(super) leaf: String, pub(super) object: Weak<NtObject>, pub(super) pin: Option<Arc<NtObject>> }

#[derive(Default)]
pub(in super::super) struct NsData { pub(super) name: Option<ObjectName>, pub(super) children: Vec<Child> }

/// Per-object namespace state, reachable only through the namespace lock.
pub(in super::super) struct NsCell(UnsafeCell<NsData>);

// SAFETY: NsCell contents are only touched through `with`, which requires the
// held namespace guard, or by the object's own drop, which runs once no other
// reference to the object exists.
unsafe impl Sync for NsCell {}
// SAFETY: NsData holds only Arc/Weak/String values, all Send; access is
// serialized by the namespace lock as documented on `with`.
unsafe impl Send for NsCell {}

impl NsCell {
    pub(in super::super) fn new() -> Self { Self(UnsafeCell::new(NsData { name: None, children: Vec::new() })) }
    /// Run `f` on this object's namespace state. The guard proves the
    /// namespace lock is held, and `f` cannot reach another cell. # C: O(f)
    pub(super) fn with<R>(&self, _guard: &mut Namespace, f: impl FnOnce(&mut NsData) -> R) -> R {
        // SAFETY: the caller holds the namespace lock (the `&mut Namespace`
        // guard), the only path to any NsCell besides final drop, and `f`
        // receives no guard so it cannot open a second cell while this
        // exclusive borrow is live.
        f(unsafe { &mut *self.0.get() })
    }
}

/// Whether objects of `kind` hold named children a path walk descends into.
pub(super) fn is_container(kind: NtObjectType) -> bool { matches!(kind, NtObjectType::Directory | NtObjectType::WindowStation) }

/// Live child of `dir` named `leaf`; dead weak entries are pruned. # C: O(children)
pub(super) fn child(ns: &mut Namespace, dir: &NtObject, leaf: &str, insensitive: bool) -> Option<Arc<NtObject>> {
    dir.ns.with(ns, |data| {
        data.children.retain(|entry| entry.object.strong_count() != 0);
        let entry = if insensitive {
            data.children.iter().find(|entry| entry.leaf == leaf)
                .or_else(|| data.children.iter().rev().find(|entry| same_name(&entry.leaf, leaf, true)))
        } else {
            data.children.iter().find(|entry| entry.leaf == leaf)
        }?;
        entry.object.upgrade()
    })
}

/// Link `object` as `leaf` below `dir`, pinning `dir` and, when
/// `permanent`, the object. # C: O(1)
pub(super) fn link(ns: &mut Namespace, dir: &Arc<NtObject>, leaf: String, object: &Arc<NtObject>, permanent: bool) {
    let pin = permanent.then(|| Arc::clone(object));
    dir.ns.with(ns, |data| data.children.push(Child { leaf: leaf.clone(), object: Arc::downgrade(object), pin }));
    object.ns.with(ns, |data| data.name = Some(ObjectName { parent: Arc::clone(dir), leaf }));
}

/// References an unlink released; the caller drops them after the lock.
pub(super) type Released = (Option<ObjectName>, Option<Arc<NtObject>>);

/// Remove `object`'s name. # C: O(siblings)
pub(super) fn unlink(ns: &mut Namespace, object: &NtObject) -> Released {
    let Some(name) = object.ns.with(ns, |data| data.name.take()) else { return (None, None); };
    let pin = name.parent.ns.with(ns, |data| {
        let index = data.children.iter().position(|entry| core::ptr::eq(entry.object.as_ptr(), object))?;
        data.children.remove(index).pin
    });
    (Some(name), pin)
}

/// Set or clear `object`'s permanence reference; returns a released one. # C: O(siblings)
pub(super) fn set_permanent(ns: &mut Namespace, object: &Arc<NtObject>, permanent: bool) -> Option<Arc<NtObject>> {
    let parent = object.ns.with(ns, |data| data.name.as_ref().map(|name| Arc::clone(&name.parent)))?;
    let released = parent.ns.with(ns, |data| {
        let entry = data.children.iter_mut().find(|entry| core::ptr::eq(entry.object.as_ptr(), Arc::as_ptr(object)))?;
        if permanent { entry.pin = Some(Arc::clone(object)); None } else { entry.pin.take() }
    });
    // The parent clone is dropped here, under the lock, but `object` still
    // pins it through its own name, so this is never its last reference.
    drop(parent);
    released
}

/// Absolute path of a linked object, `\` for the root. # C: O(depth)
pub(super) fn path_of(ns: &mut Namespace, object: &NtObject) -> Option<String> {
    let root = ns.root.clone()?;
    if core::ptr::eq(object, Arc::as_ptr(&root)) { return Some(String::from("\\")); }
    let mut leaves = Vec::new();
    let mut current = object.ns.with(ns, |data| data.name.as_ref().map(|name| (Arc::clone(&name.parent), name.leaf.clone())))?;
    loop {
        leaves.push(current.1);
        if Arc::ptr_eq(&current.0, &root) { break; }
        let next = current.0.ns.with(ns, |data| data.name.as_ref().map(|name| (Arc::clone(&name.parent), name.leaf.clone())))?;
        current = next;
    }
    let mut path = String::new();
    for leaf in leaves.iter().rev() { path.push('\\'); path.push_str(leaf); }
    Some(path)
}

/// Snapshot of the live children of `dir`. # C: O(children)
pub(super) fn children(ns: &mut Namespace, dir: &NtObject) -> Vec<(String, Arc<NtObject>)> {
    dir.ns.with(ns, |data| data.children.iter().filter_map(|entry| entry.object.upgrade().map(|object| (entry.leaf.clone(), object))).collect())
}
