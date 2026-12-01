extern crate alloc;
use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use sync::{Spinlock, Superblock as SbClass};
use super::SuperBlock;
use crate::types::KResult;

/// Anonymous block-dev minor allocator — the single VFS owner
/// minor source shared by BOTH the per-instance anon `s_dev`
/// ([`next_anon_dev`]) AND the per-pseudo-fs-identity `st_dev` registry
/// ([`crate::getattr::st_dev_for_fsid`]), so no two filesystems ever land on
/// the same `(0, minor)` regardless of which path allocated it. Minor 0 is
/// reserved, so the first fs gets `(0, 1)`. # C: O(log N_anon)
struct AnonMinors {
    next: u32,
    free: BTreeSet<u32>,
    live: BTreeSet<u32>,
}

static ANON_MINORS: Spinlock<AnonMinors, SbClass> = Spinlock::new(AnonMinors {
    next: 1,
    free: BTreeSet::new(),
    live: BTreeSet::new(),
});

/// Allocate one fresh anon-bdev minor from the shared `unnamed_dev_ida`
/// counter. # C: O(log N_anon)
pub(crate) fn alloc_anon_minor() -> u32 {
    let mut ids = ANON_MINORS.lock();
    let minor = match ids.free.iter().next().copied() {
        Some(minor) => { ids.free.remove(&minor); minor }
        None => { let minor = ids.next; ids.next += 1; minor }
    };
    ids.live.insert(minor);
    minor
}

/// Return a VFS-owned anonymous device number after the last active use. IDs
/// reserved permanently by detached pseudo-inode identities are never passed
/// here and therefore remain stable. # C: O(log N_anon)
fn free_anon_dev(dev: u64) {
    if crate::devnode::kdev_major(dev as u32) != 0 { return; }
    let minor = crate::devnode::kdev_minor(dev as u32);
    let mut ids = ANON_MINORS.lock();
    if ids.live.remove(&minor) { ids.free.insert(minor); }
}

/// Release an anonymous number when fill-super fails before publication.
pub(crate) fn discard_anon_dev(dev: u64) { free_anon_dev(dev); }

/// Allocate a fresh anonymous block-dev number for a filesystem with no real
/// backing device, as a REAL anon `dev_t`: major 0, a unique minor
/// (`MKDEV(0, minor)`). Each mounted instance
/// gets a distinct `s_dev` so two `mount -t tmpfs` report different `st_dev`
/// (what a per-fs-type constant cannot express), AND the value is now a genuine
/// `dev_t` — `huge_encode_dev(s_dev)` is the `st_dev` userspace sees, not an
/// opaque hashed number. # C: O(1)
pub fn next_anon_dev() -> u64 {
    crate::devnode::mkdev(0, alloc_anon_minor()) as u64
}

/// The one Linux-shaped superblock selection key. A real block device selects
/// by `s_dev`; a single/keyed pseudo filesystem selects by filesystem type and
/// backend key while receiving an unrelated anonymous `s_dev`; nodev mounts
/// use their already-unique anonymous device as a non-sharing key.
#[derive(Clone, PartialEq, Eq)]
enum SuperKey {
    Device(u64),
    Shared(String, String),
    Anonymous(u64),
}

/// Global registry of every live `SuperBlock` instance. Selection, publication,
/// whole-system iteration and teardown all meet here; there is no second
/// pseudo-filesystem cache beside this registry. # C: O(N_sb)
struct SuperSlot {
    key: SuperKey,
    sb: Weak<SuperBlock>,
    gate: Arc<crate::rwsem::VfsRwsem<SbClass>>,
}
static FS_SUPERS: Spinlock<Vec<SuperSlot>, SbClass> = Spinlock::new(Vec::new());

/// Pin this selection key's registry slot before sleeping in fill_super. A waiter
/// keeps the slot alive even if a preceding constructor fails.
fn selection_gate(key: &SuperKey) -> Arc<crate::rwsem::VfsRwsem<SbClass>> {
    let mut slots = FS_SUPERS.lock();
    slots.retain(|slot| slot.sb.strong_count() != 0 || Arc::strong_count(&slot.gate) > 1);
    if let Some(slot) = slots.iter().find(|slot| &slot.key == key) { return slot.gate.clone(); }
    let gate = Arc::new(crate::rwsem::VfsRwsem::new());
    slots.push(SuperSlot { key: key.clone(), sb: Weak::new(), gate: gate.clone() });
    gate
}

/// Serialize final teardown with selection of the same device/key and retire
/// the exact registry entry after shutdown. Anonymous `s_dev` ownership ends
/// here, alongside the superblock that owned it.
pub(super) fn with_super_teardown<T>(sb: &SuperBlock, f: impl FnOnce() -> T) -> T {
    let found = FS_SUPERS.lock().iter()
        .find(|slot| core::ptr::eq(slot.sb.as_ptr(), sb as *const SuperBlock))
        .map(|slot| (slot.key.clone(), slot.gate.clone()));
    let Some((key, gate)) = found else { return f(); };
    let _guard = gate.write();
    let result = f();
    if !matches!(key, SuperKey::Device(_)) { free_anon_dev(sb.s_dev); }
    let mut slots = FS_SUPERS.lock();
    if Arc::strong_count(&gate) > 2 {
        if let Some(slot) = slots.iter_mut().find(|slot| slot.key == key) { slot.sb = Weak::new(); }
    } else {
        slots.retain(|slot| slot.key != key);
    }
    result
}

/// Snapshot of the registry — every live registered superblock
/// instance (dead `Weak`s skipped). # C: O(N_sb)
pub fn fs_supers() -> Vec<Arc<SuperBlock>> {
    FS_SUPERS.lock().iter().filter_map(|slot| slot.sb.upgrade()).collect()
}

/// `iterate_supers`: run `f` over every REGISTERED superblock instance that is
/// still usable, in registration order.
///
/// This is the whole-system sweep `sync(2)` walks, and it is deliberately NOT
/// the mount table: an instance whose last mount has been lazily detached while
/// file descriptions remain open is still live, still dirty, and still owes its
/// backend a flush — walking mounts loses exactly that superblock.
///
/// The discipline is the reference's, and each part earns its place:
/// * the registry lock is held only to SNAPSHOT, never across `f`, because `f`
///   blocks on device I/O and a sweep that held the lock would serialise every
///   mount and unmount in the system behind it;
/// * upgrading the `Weak` takes the existence reference that keeps the instance
///   alive for the duration of the call, so a concurrent last-umount cannot free
///   it underneath `f`;
/// * a DYING or not-yet-published instance is skipped — no root dentry, or the
///   mounted flag already cleared by teardown — because its backend state is
///   being dismantled and a flush into it is at best wasted and at worst a use
///   of half-torn-down state;
/// * `f` runs under `s_umount` shared, the lock the per-superblock flush path
///   requires, so a remount cannot flip the instance between read-only and
///   read-write while it is being written back.
/// # C: O(N_sb x f)
pub fn iterate_supers(mut f: impl FnMut(&Arc<SuperBlock>)) {
    let live: Vec<Arc<SuperBlock>> = fs_supers();
    for sb in live.iter() {
        if !sb_iterable(sb.is_mounted(), sb.s_root().is_some()) { continue; }
        sb.with_s_umount_read(|| f(sb));
    }
}

/// Whether an instance in the registry is one a whole-system sweep may touch:
/// published (a root dentry exists) and not yet dismantled (still flagged
/// mounted). Split out from [`iterate_supers`] so the predicate is checkable on
/// its own. # C: O(1)
pub fn sb_iterable(mounted: bool, has_root: bool) -> bool { mounted && has_root }

/// Find a live superblock by backing `s_dev`. # C: O(N_sb)
pub fn sb_by_dev(dev: u64) -> Option<Arc<SuperBlock>> {
    FS_SUPERS.lock().iter().filter_map(|slot| slot.sb.upgrade()).find(|sb| sb.s_dev == dev)
}

/// Register `sb` in the global superblock registry. Prunes dead `Weak`s and
/// de-dups an already-registered live instance on the way. # C: O(N_sb)
pub fn register_super(sb: &Arc<SuperBlock>) {
    let key = SuperKey::Device(sb.s_dev);
    let gate = selection_gate(&key);
    let _guard = gate.write();
    publish_super(&key, sb);
}

fn publish_super(key: &SuperKey, sb: &Arc<SuperBlock>) {
    if let Some(slot) = FS_SUPERS.lock().iter_mut().find(|slot| &slot.key == key) {
        slot.sb = Arc::downgrade(sb);
    }
}

fn super_for_key(key: &SuperKey) -> Option<Arc<SuperBlock>> {
    FS_SUPERS.lock().iter().find(|slot| &slot.key == key)?.sb.upgrade()
}

/// Find-or-create a superblock for the backing
/// device `dev`. If a LIVE registered instance already serves `dev` AND is still
/// active ([`SuperBlock::grab_active`]), SHARE it: acquire one active reference and return it
/// (the caller owns one extra active ref to pair with `deactivate_super` at
/// umount). Otherwise `build()` a fresh instance, register it, and return it.
/// This is the dedup used by the mount table's device-backed fill-super path;
/// anonymous/pseudo filesystems still receive a fresh anon device. # C: O(N_sb)
pub fn sget_result(dev: u64, build: impl FnOnce() -> KResult<Arc<SuperBlock>>) -> KResult<Arc<SuperBlock>> {
    sget_reused(dev, build).map(|(sb, _)| sb)
}

/// [`sget_result`], plus the one fact the caller cannot recover afterwards:
/// whether the instance was REUSED or freshly built.
///
/// A caller that must not change a live instance's state — a second mount of
/// one device asking for a different read-only setting — needs the answer, and
/// inferring it from the returned flags cannot work: a fresh instance whose
/// fill-super neglected to stamp is indistinguishable from a reused one that
/// disagrees. `true` = reused. # C: O(N_sb)
pub fn sget_reused(dev: u64, build: impl FnOnce() -> KResult<Arc<SuperBlock>>)
    -> KResult<(Arc<SuperBlock>, bool)> {
    sget_checked(dev, |_| Ok(()), build)
}

/// Check a live instance before acquiring its mount reference. The same
/// sleeping device gate excludes fill, compatibility checks and final teardown.
pub(crate) fn sget_checked(dev: u64, check: impl FnOnce(&SuperBlock) -> KResult<()>,
    build: impl FnOnce() -> KResult<Arc<SuperBlock>>) -> KResult<(Arc<SuperBlock>, bool)> {
    sget_key_checked(SuperKey::Device(dev), check, build)
}

/// Linux `sget_fc` selection for a single/keyed pseudo filesystem. The key is
/// not an `s_dev`; a cache miss's fill path allocates the anonymous device.
pub(crate) fn sget_keyed_checked(fs_name: &str, key: &str,
    check: impl FnOnce(&SuperBlock) -> KResult<()>,
    build: impl FnOnce() -> KResult<Arc<SuperBlock>>) -> KResult<(Arc<SuperBlock>, bool)> {
    sget_key_checked(SuperKey::Shared(fs_name.to_string(), key.to_string()), check, build)
}

/// Publish one non-sharing nodev superblock in the canonical registry.
pub(crate) fn register_anon_super(sb: &Arc<SuperBlock>) {
    let key = SuperKey::Anonymous(sb.s_dev);
    let gate = selection_gate(&key);
    let _guard = gate.write();
    publish_super(&key, sb);
}

fn sget_key_checked(key: SuperKey, check: impl FnOnce(&SuperBlock) -> KResult<()>,
    build: impl FnOnce() -> KResult<Arc<SuperBlock>>) -> KResult<(Arc<SuperBlock>, bool)> {
    let gate = selection_gate(&key);
    let _guard = gate.write();
    if let Some(sb) = super_for_key(&key) {
        if sb.s_active() != 0 {
            check(&sb)?;
            if sb.grab_active() { return Ok((sb, true)); }
        }
    }
    match build() {
        Ok(sb) => {
            publish_super(&key, &sb);
            Ok((sb, false))
        }
        Err(error) => {
            // Retain the rendezvous if another mount is already waiting on
            // this gate. Its retry must not race a third mount on a new gate.
            let mut slots = FS_SUPERS.lock();
            if Arc::strong_count(&gate) == 2 { slots.retain(|slot| slot.key != key); }
            Err(error)
        }
    }
}

/// Infallible compatibility wrapper for callers whose fill-super cannot fail.
/// # C: O(N_sb)
pub fn sget(dev: u64, build: impl FnOnce() -> Arc<SuperBlock>) -> Arc<SuperBlock> {
    match sget_result(dev, || Ok(build())) {
        Ok(sb) => sb,
        Err(_) => unreachable!(),
    }
}

// `s_flags` bits. User-visible mount RO/option
