use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use sync::Spinlock;

use alloc::sync::Arc;

use crate::dentry::Dentry;
use crate::inode::InodeRef;
use crate::types::OpenFlags;

use super::File;

/// Kernel-side hook installed at boot. Called from `File::drop` for
/// the last-Arc-reference release (close+last-dup gone). The kernel
/// flock module installs a release fn that walks the per-inode
/// registry. `0` = no hook installed (host tests, early boot).
static FLOCK_RELEASE_HOOK: AtomicU64 = AtomicU64::new(0);

/// Install the per-File drop hook used by `flock(2)` to release any
/// held lock. Called once at kernel init. The `usize` argument the
/// hook receives is the dropped File's `&self` raw pointer cast.
/// # C: O(1)
pub fn set_drop_hook(f: fn(usize, &InodeRef)) {
    FLOCK_RELEASE_HOOK.store(f as u64, Ordering::Release);
}

/// Close-hook slot count per `16§2`. Multiple subsystems register a
/// close hook (inotify IN_CLOSE_*, pipe writer/reader-count tracking,
/// posix-lock cleanup, ext4 orphan reap); every occupied slot fires in
/// `File::Drop`. Fixed N=4 covers the in-kernel consumers; extend if a new
/// one arrives.
const CLOSE_HOOK_SLOTS: usize = 4;
const DIRENT_OBSERVER_SLOTS: usize = 4;

/// Directory-entry mutation classes delivered to generic observers.  The
/// existing inotify hooks remain separate because they own Linux event
/// encoding; observers consume the canonical VFS mutation fact.
pub const DIRENT_CREATE: u32 = 1;
pub const DIRENT_DELETE: u32 = 2;
/// The entry left this directory by a rename; the cookie pairs it with its
/// `DIRENT_MOVED_TO`.
pub const DIRENT_MOVED_FROM: u32 = 3;
/// The entry arrived in this directory by a rename.
pub const DIRENT_MOVED_TO: u32 = 4;
/// The entry's content changed (a write).
pub const DIRENT_MODIFY: u32 = 5;
/// The entry's metadata changed (attributes, times, ownership).
pub const DIRENT_ATTRIB: u32 = 6;

/// D30: typed inotify/fsnotify + pipe-accounting hook registry. Replaces the
/// old per-slot transmuted `AtomicU64` storage (every load reinterpreted a
/// `u64` as a `fn` of an assumed signature via `core::mem::transmute`). Each
/// entry is now a typed `Option<fn(..)>` carrying its exact signature, so
/// installing AND firing a hook needs NO transmute — the compiler checks the
/// call. Hooks are installed once at boot (inotify / pipe / posix-lock / ext4
/// rootfs modules); the data path copies the relevant `Option<fn>` out under
/// the registry lock, RELEASES it, then calls, so no foreign hook ever runs
/// while the lock is held. # C: O(1) per fire (+ short critical section)
#[derive(Copy, Clone)]
struct InodeHooks {
    /// IN_OPEN — fired at `File::new_at` (Linux `fsnotify_open`).
    open:  Option<fn(&InodeRef, &Arc<Dentry>)>,
    /// IN_ACCESS — fired after a `read` returns >0 (Linux `fsnotify_access`).
    read:  Option<fn(&InodeRef, &Arc<Dentry>)>,
    /// IN_MODIFY — fired after a `write` returns >0 (Linux `fsnotify_modify`).
    write: Option<fn(&InodeRef, &Arc<Dentry>)>,
    /// Per-reference clone (fork_clone / dup / dup2): pipe writer-count++.
    /// `bool` = opened-writable.
    clone: Option<fn(&InodeRef, bool)>,
    /// IN_CLOSE_* + pipe close accounting, fired in `File::Drop`. Multiple
    /// subsystems register; every occupied slot fires. `bool` = was-writable.
    close: [Option<fn(&InodeRef, bool, &Arc<Dentry>)>; CLOSE_HOOK_SLOTS],
    /// IN_CREATE — dirent created in a watched parent inode.
    /// Args: (parent, leaf, leaf-is-a-directory).
    dirent_create: Option<fn(&InodeRef, &str, bool)>,
    /// IN_DELETE — dirent removed from a watched parent inode. Same args.
    dirent_delete: Option<fn(&InodeRef, &str, bool)>,
    /// Directory-entry observers: (directory, leaf, leaf-is-a-directory,
    /// `DIRENT_*` class, rename cookie or 0).
    dirent_observers: [Option<fn(&InodeRef, &str, bool, u32, u32)>; DIRENT_OBSERVER_SLOTS],
    /// `fsnotify_inoderemove` — the inode's LAST link is gone. Args: (inode).
    delete_self: Option<fn(&InodeRef)>,
    inode_evict: Option<fn(&InodeRef)>,
    /// `fsnotify_change` — a successful `notify_change`. Args: (inode, ia_valid).
    /// The subscriber owns the `ATTR_*` → event-mask mapping, exactly as
    /// Linux's `fsnotify_change` inline does.
    setattr: Option<fn(&InodeRef, u32)>,
    /// A filesystem reported an on-disk inconsistency or an I/O failure of its
    /// own structures. Args: (`st_dev` of the filesystem, the inode the failure
    /// was discovered on when there is one, positive errno). Unlike every other
    /// hook here the object is the FILESYSTEM, which is why the inode is
    /// optional: a filesystem too damaged to name an inode still has to be able
    /// to say so.
    fs_error: Option<fn(u64, Option<&InodeRef>, i32)>,
}

impl InodeHooks {
    /// # C: O(1)
    const fn new() -> Self {
        Self { open: None, read: None, write: None, clone: None,
               close: [None; CLOSE_HOOK_SLOTS], dirent_create: None, dirent_delete: None,
               dirent_observers: [None; DIRENT_OBSERVER_SLOTS],
               delete_self: None, inode_evict: None, setattr: None, fs_error: None }
    }
}

/// Lock class for the typed hook registry. Taken standalone — the fire path
/// copies the `Option<fn>` out and releases the lock BEFORE calling, so it
/// never nests under the inode / pos / ra locks. # C: O(1)
struct HookReg;
impl sync::LockClass for HookReg { fn rank() -> u16 { 33 } fn name() -> &'static str { "HookReg" } }

static HOOKS: Spinlock<InodeHooks, HookReg> = Spinlock::new(InodeHooks::new());

/// Linux's fsnotify static-key equivalent. The callback table is installed at
/// boot, but a normal system has no live notification mark; do not take the
/// global registry lock merely to reach the callback's own zero-mark check.
static ACCESS_HOOKS_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Generic observers are also installed lazily. Keep their absent path out of
/// every successful write without coupling their lifetime to fsnotify marks.
static DIRENT_OBSERVERS_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Publish whether any fsnotify mark can consume open/read/write callbacks.
/// The fs owner updates this on the global mark-count zero transition. # C: O(1)
pub fn set_access_hooks_active(active: bool) {
    ACCESS_HOOKS_ACTIVE.store(active, Ordering::Release);
}

/// Snapshot installed close hooks before running foreign callbacks. # C: O(1)
pub(super) fn close_hooks() -> [Option<fn(&InodeRef, bool, &Arc<Dentry>)>; CLOSE_HOOK_SLOTS] {
    HOOKS.lock().close
}

/// Snapshot the flock release hook pointer for `File::Drop`. # C: O(1)
pub(super) fn flock_release_hook() -> u64 {
    FLOCK_RELEASE_HOOK.load(Ordering::Acquire)
}

/// Install the open hook (fires IN_OPEN at `File::new_at`). # C: O(1)
pub fn set_open_hook(f: fn(&InodeRef, &Arc<Dentry>))  { HOOKS.lock().open = Some(f); }

/// Install the read hook (fires IN_ACCESS after `File::read` returns >0). # C: O(1)
pub fn set_read_hook(f: fn(&InodeRef, &Arc<Dentry>))  { HOOKS.lock().read = Some(f); }

/// Install the post-write hook used by inotify(7) to fire IN_MODIFY. # C: O(1)
pub fn set_write_hook(f: fn(&InodeRef, &Arc<Dentry>)) { HOOKS.lock().write = Some(f); }

/// Install a close hook (fires at `File::Drop`; `bool` = opened-writable).
/// Takes the next free slot; panics if the table is full so a misconfiguration
/// is loud rather than silent. # C: O(N) slot scan, N=4 fixed.
pub fn set_close_hook(f: fn(&InodeRef, bool, &Arc<Dentry>)) {
    let mut h = HOOKS.lock();
    for slot in h.close.iter_mut() {
        if slot.is_none() { *slot = Some(f); return; }
    }
    hal::kassert!(false, "CLOSE_HOOKS table full");
}

/// Install the clone hook (fires when an fd-table reference to a `File` is
/// duplicated: fork_clone / dup / dup2). Every "open count++" event thus has a
/// matching close-hook "open count--". Without it, fork_clone bumps the
/// `FileRef` refcount but the pipe writer/reader counts stay at 1; closing
/// the original drops the Arc to 1 (File alive), no close hook fires, pipe
/// POLL_HUP never propagates. F205. `bool` = opened-writable. # C: O(1)
pub fn set_clone_hook(f: fn(&InodeRef, bool)) { HOOKS.lock().clone = Some(f); }

/// Fire the clone hook for a `File` reference being duplicated. The caller
/// (fork_clone / dup / dup2) has already produced the new `FileRef`
/// reference; this announces it to any subscriber tracking per-reference state
/// (e.g. the pipe writer count). # C: O(1)
pub fn fire_clone_hook(file: &File) {
    let h = HOOKS.lock().clone;
    if let Some(f) = h {
        let was_writable = {
            let bits = file.flags.load(Ordering::Acquire);
            let fl = OpenFlags::from_bits_retain(bits);
            fl.contains(OpenFlags::O_WRONLY) || fl.contains(OpenFlags::O_RDWR)
        };
        f(&file.inode, was_writable);
    }
}

/// Install the dirent-create hook (fires IN_CREATE; args (parent inode, leaf)).
/// Fired after namespace mutations so inotify watches on the resolved parent
/// directory can dispatch IN_CREATE without re-resolving a rendered path. # C: O(1)
pub fn set_dirent_create_hook(f: fn(&InodeRef, &str, bool)) { HOOKS.lock().dirent_create = Some(f); }
/// Install the dirent-delete hook (fires IN_DELETE; args (parent inode, leaf)). # C: O(1)
pub fn set_dirent_delete_hook(f: fn(&InodeRef, &str, bool)) { HOOKS.lock().dirent_delete = Some(f); }

/// Install a generic directory-entry observer. Multiple subsystems may
/// subscribe (for example inotify and the NT directory-change owner); the
/// fixed slots make ownership explicit and avoid replacing another consumer.
/// # C: O(N) slot scan, N=4 fixed.
pub fn set_dirent_observer_hook(f: fn(&InodeRef, &str, bool, u32, u32)) {
    let mut h = HOOKS.lock();
    for slot in h.dirent_observers.iter_mut() {
        if slot.is_none() {
            *slot = Some(f);
            drop(h);
            DIRENT_OBSERVERS_ACTIVE.store(true, Ordering::Release);
            return;
        }
    }
    hal::kassert!(false, "DIRENT_OBSERVERS table full");
}

/// Install the delete-self hook. Fired from the dcache, where Linux fires it:
/// the dentry-unlink path fires it exactly when the inode's link count drops
/// to zero. Firing from `unlink(2)` instead both over-reported (a file
/// with remaining hardlinks got IN_DELETE_SELF on the first name removed) and
/// under-reported (`rmdir` never sent it at all, so a watch on a removed
/// directory never learned it was gone). # C: O(1)
pub fn set_delete_self_hook(f: fn(&InodeRef)) { HOOKS.lock().delete_self = Some(f); }

/// Fire the delete-self hook (no-op when not installed). # C: O(1)
pub fn fire_delete_self_hook(inode: &InodeRef) {
    let h = HOOKS.lock().delete_self;
    if let Some(f) = h { f(inode); }
}

/// Install the inode-EVICTION hook. Distinct from the delete-self hook: that
/// one announces an inode that has ceased to exist, this one an inode merely
/// leaving the cache, which may still exist on disk and be read back later.
/// The distinction is user-visible — a notification mark that asked not to pin
/// its object goes away with the cached inode, while an ordinary mark does not.
/// # C: O(1)
pub fn set_inode_evict_hook(f: fn(&InodeRef)) { HOOKS.lock().inode_evict = Some(f); }

/// Fire the inode-eviction hook (no-op when not installed). # C: O(1)
pub fn fire_inode_evict_hook(inode: &InodeRef) {
    let h = HOOKS.lock().inode_evict;
    if let Some(f) = h { f(inode); }
}

/// Install the setattr hook. Fired from the ONE point Linux fires it: after
/// `i_op->setattr` succeeds inside `notify_change`, which then calls
/// `fsnotify_change`. Per-syscall firing cannot work — it misses every
/// caller that does not go through that syscall (`fchmod`, `fchmodat`,
/// `fchown`, `fchownat`, `truncate`, `ftruncate`, `utimensat`), and aarch64
/// has no legacy `chmod`/`chown` slots at all. # C: O(1)
pub fn set_setattr_hook(f: fn(&InodeRef, u32)) { HOOKS.lock().setattr = Some(f); }

/// Fire the setattr hook with the applied `ATTR_*` set (no-op when not
/// installed). # C: O(1)
pub fn fire_setattr_hook(inode: &InodeRef, ia_valid: u32) {
    let h = HOOKS.lock().setattr;
    if let Some(f) = h { f(inode, ia_valid); }
}

/// Install the filesystem-error hook. Fired by a filesystem that has detected
/// an on-disk inconsistency or an I/O failure of its own metadata, which is a
/// fact about the whole filesystem rather than about whichever caller happened
/// to trip over it. # C: O(1)
pub fn set_fs_error_hook(f: fn(u64, Option<&InodeRef>, i32)) { HOOKS.lock().fs_error = Some(f); }

/// Report a filesystem error: `fsid` is the filesystem's `st_dev`, `inode` the
/// object the failure was found on when one can be named, and `error` the
/// POSITIVE errno the failure surfaces as. No-op when no hook is installed.
/// # C: O(1) + subscriber
pub fn fire_fs_error(fsid: u64, inode: Option<&InodeRef>, error: i32) {
    let h = HOOKS.lock().fs_error;
    if let Some(f) = h { f(fsid, inode, error); }
}

/// Fire the dirent-create hook (no-op when not installed). # C: O(1)
pub fn fire_dirent_create(parent: &InodeRef, leaf: &str, leaf_is_dir: bool) {
    let h = HOOKS.lock().dirent_create;
    if let Some(f) = h { f(parent, leaf, leaf_is_dir); }
    fire_dirent_observers(parent, leaf, leaf_is_dir, DIRENT_CREATE, 0);
}

/// Fire the dirent-delete hook (no-op when not installed). # C: O(1)
pub fn fire_dirent_delete(parent: &InodeRef, leaf: &str, leaf_is_dir: bool) {
    let h = HOOKS.lock().dirent_delete;
    if let Some(f) = h { f(parent, leaf, leaf_is_dir); }
    fire_dirent_observers(parent, leaf, leaf_is_dir, DIRENT_DELETE, 0);
}

/// Fire all generic directory-entry observers after a namespace mutation.
/// Copying the fixed callback array before invocation prevents callbacks from
/// running under the hook registry lock.
pub fn fire_dirent_observers(parent: &InodeRef, leaf: &str, leaf_is_dir: bool, action: u32, cookie: u32) {
    if !DIRENT_OBSERVERS_ACTIVE.load(Ordering::Acquire) { return; }
    let observers = HOOKS.lock().dirent_observers;
    for observer in observers.into_iter().flatten() { observer(parent, leaf, leaf_is_dir, action, cookie); }
}

/// Fire `class` for the entry `dentry` names in its parent directory: the
/// directory-scoped leg of a change to the entry itself. # C: O(depth 1)
pub fn fire_dirent_observers_for(dentry: &Arc<Dentry>, class: u32) {
    if !DIRENT_OBSERVERS_ACTIVE.load(Ordering::Acquire) { return; }
    let (Some(parent), name) = dentry.parent_and_name() else { return };
    let Some(directory) = parent.inode() else { return };
    let is_dir = dentry.inode().is_some_and(|inode| inode.file_type() == crate::FileType::Directory);
    fire_dirent_observers(&directory, &name, is_dir, class, 0);
}

/// Fire the IN_OPEN hook (no-op when not installed). # C: O(1)
pub(crate) fn fire_open_hook(inode: &InodeRef, dentry: &Arc<Dentry>) {
    if !ACCESS_HOOKS_ACTIVE.load(Ordering::Acquire) { return; }
    let h = HOOKS.lock().open;
    if let Some(f) = h { f(inode, dentry); }
}

/// Fire the IN_ACCESS hook (no-op when not installed). # C: O(1)
pub(crate) fn fire_read_hook(inode: &InodeRef, dentry: &Arc<Dentry>) {
    if !ACCESS_HOOKS_ACTIVE.load(Ordering::Acquire) { return; }
    let h = HOOKS.lock().read;
    if let Some(f) = h { f(inode, dentry); }
}

/// Fire the IN_MODIFY hook (no-op when not installed). # C: O(1)
pub(crate) fn fire_write_hook(inode: &InodeRef, dentry: &Arc<Dentry>) {
    if ACCESS_HOOKS_ACTIVE.load(Ordering::Acquire) {
        let h = HOOKS.lock().write;
        if let Some(f) = h { f(inode, dentry); }
    }
    fire_dirent_observers_for(dentry, DIRENT_MODIFY);
}
