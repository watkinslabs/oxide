extern crate alloc;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;

use crate::dentry::Dentry;
use crate::inode::InodeRef;
use crate::superblock::SuperBlock;

use super::hash::DENTRY_HASHTABLE;
use super::lifecycle::d_drop;

/// Linux `anon_inodefs_dname`: render `anon_inode:<d_name>`. # C: O(name.len())
fn anon_inode_dname(d: &Dentry) -> String { format!("anon_inode:{}", d.name()) }

/// `d_op` for EVERY `anon_inode_getfd`-style pseudo fd, kernel-wide. One static
/// so [`d_alloc_pseudo`] can recognise the family by pointer identity and set
/// `S_ANON_INODE`; three per-crate copies of this table could not be compared.
pub static ANON_INODE_OPS: crate::dentry::DentryOps = crate::dentry::DentryOps {
    d_dname: Some(anon_inode_dname),
    d_hash: None, d_compare: None, d_revalidate: None, d_weak_revalidate: None,
    d_delete: None, d_release: None, d_iput: None, d_init: None, d_prune: None,
};

/// Allocate the root dentry for `sb`, install it as `s_root`, and record the
/// inode alias. # C: O(1)
pub fn d_make_root(inode: crate::InodeHold, sb: &Arc<SuperBlock>) -> Arc<Dentry> {
    d_make_root_ops(inode, sb, None)
}

/// [`d_make_root`] for an instance that installs its own dentry operations on
/// the whole tree (Linux `sb->s_d_op`, set by `generic_set_sb_d_ops` before the
/// root is created). A casefolded filesystem passes the vector
/// [`crate::dentry::casefold::sb_enable_casefold`] returned. # C: O(1)
pub fn d_make_root_ops(inode: crate::InodeHold, sb: &Arc<SuperBlock>, d_op: Option<&'static crate::dentry::DentryOps>) -> Arc<Dentry> {
    // `new_inode(sb)` owns this association in Linux. Pseudo filesystems build
    // their root before `fill_super` has an SB, so the one VFS root-instantiation
    // boundary supplies the same ownership instead of every backend guessing it.
    let inode = if inode.bind_superblock(sb) { inode } else { crate::InodeHold::adopt(inode.clone_for_superblock(sb)) };
    let root = Dentry::new_root_in_sb_ops(inode.inode().clone(), sb, d_op);
    // Pin the root's `d_count` for the mount's lifetime (Linux `__d_alloc` seeds
    // `d_lockref.count = 1`; the mount owns that ref via `sb->s_root`). Without
    // it the root starts at 0, so the FIRST open (dget→1) + close (dput→0) drives
    // `dentry_kill` → `mark_dead`: the root is NOT a mountpoint (`D_MOUNTED` sits
    // on the mountpoint in the PARENT fs, not the mounted-fs root), so `d_drop`
    // unhashes it — yet `resolve_path` crossing the mount keeps returning the
    // SB-pinned `s_root` Arc, now DEAD, to every later open (get/put-on-dead) →
    // eventual mount-walk #PF. `shrink_dcache_for_umount` force-detaches the
    // root regardless of `d_count` at umount, consuming this pin.
    root.adopt_initial_hold(inode);
    root.inc_count();
    sb.set_s_root(root.clone());
    let inode = root.inode().expect("positive root");
    sb.i_add_alias(&inode, &root);
    crate::namei::inode_instantiated(&root, &inode);
    root
}

/// Publish a new unnamed file under its directory without hashing a name.
/// # C: O(1)
pub fn d_tmpfile(parent: &Arc<Dentry>, inode: crate::InodeHold) -> Arc<Dentry> {
    let child = d_alloc(parent, &format!("#{}", inode.ino()));
    d_instantiate(&child, inode);
    child
}

/// Allocate a NEGATIVE child dentry under `parent` (d_inode == None),
/// inheriting `parent`'s superblock + d_op. NOT hashed (Linux `d_alloc` does
/// not hash). # C: O(name.len())
pub fn d_alloc(parent: &Arc<Dentry>, name: &str) -> Arc<Dentry> {
    Dentry::new_child(parent, name, None)
}

/// Allocate a PSEUDO dentry for an anonymous/internal inode (`d_alloc_pseudo`
/// shape) — the constructor pipefs/sockfs/anon-inodefs
/// and every `anon_inode_getfd` consumer (pipe, eventfd, signalfd, timerfd,
/// memfd, epoll, bpf, io_uring) use for an fd with no path. The dentry is
/// parentless, positive, UNHASHED (no (parent,name) key — it never enters the
/// global table or any `d_subdirs`), and carries `d_op` so `d_op->d_dname`
/// renders its displayed path dynamically (`pipe:[ino]`, `[eventfd]`). `name` is
/// the static fallback `d_name`. Records the inode alias when the inode has an
/// owning SB, mirroring the other instantiating builders. # C: O(name.len())
pub fn d_alloc_pseudo(name: &str, inode: InodeRef, d_op: &'static crate::dentry::DentryOps) -> Arc<Dentry> {
    // `alloc_anon_inode` sets `S_ANON_INODE`; the anon-inodefs `d_op` is what
    // distinguishes those fds from the pipefs/sockfs/tmpfs pseudo dentries that
    // DO have a filesystem behind them. Marking here keeps one owner for the
    // answer instead of a flag each factory could forget to pass.
    if core::ptr::eq(d_op, &ANON_INODE_OPS) { inode.mark_anon_file(); }
    let d = Dentry::new_pseudo(name, inode.clone(), d_op);
    if let Some(sb) = inode.i_sb() { sb.i_add_alias(&inode, &d); }
    d.grab_inode_hold(); // D3/D37: pseudo dentry counts its inode hold
    d
}

/// Cache read (Linux `d_lookup`): the child dentry for `name` under
/// `parent`, positive OR cached-negative, via the global hash table — RCU
/// (seqcount) read with a locked ref-walk fallback. Fires `d_op->d_revalidate`
/// on a hit and drops a stale dentry. `None` = not cached (caller must do the
/// slow `i_op->lookup`). The ordinary fast-path walk (`reval == false`);
/// `d_lookup_reval` threads Linux `LOOKUP_REVAL`. # C: O(1) expected
pub fn d_lookup(parent: &Arc<Dentry>, name: &str) -> Option<Arc<Dentry>> {
    d_lookup_reval(parent, name, false)
}

/// Drop one cached child under an already-resolved parent dentry. Callers that
/// already hold the Linux parent path must not render a string and re-walk
/// through a possibly different bind/root namespace. # C: O(1) expected
pub fn d_drop_child(parent: &Arc<Dentry>, name: &str) {
    // [NEG] which parent identity a create flushes under. A stale negative
    // surviving a flush that ran means the flush and the serve disagree on
    // the parent.
    #[cfg(feature = "debug-neg-trace")]
    if name.contains("system_bus") {
        klog::write_raw(b"[NEG drop parent=");
        klog::write_hex_u64(alloc::sync::Arc::as_ptr(parent) as u64);
        klog::write_raw(b"]\n");
    }
    match parent.cached_child(name).or_else(|| d_lookup(parent, name)) {
        Some(child) => d_drop(&child),
        None => parent.forget_child(name),
    }
}

/// `d_lookup` with the Linux `LOOKUP_REVAL` flag threaded to the
/// `d_op->d_revalidate` hook, so a forced-revalidation walk (`reval == true`,
/// the ESTALE retry) re-checks a cached dentry against its backing store
/// instead of trusting an attribute-cache timeout. # C: O(1) expected
pub fn d_lookup_reval(parent: &Arc<Dentry>, name: &str, reval: bool) -> Option<Arc<Dentry>> {
    d_lookup_reval_rcu(parent, name, reval, false)
}

/// `d_lookup_reval` with the Linux lazy-walk choice of RCU or ref lookup.
/// # C: O(bucket_len)
pub(crate) fn d_lookup_reval_rcu(parent: &Arc<Dentry>, name: &str, reval: bool, rcu: bool) -> Option<Arc<Dentry>> {
    d_lookup_reval_rcu_with_hash(parent, name, reval, rcu, Dentry::compute_hash(Some(parent), name))
}

/// Hash-aware variant used by pathname walking, where Linux's parsed qstr
/// already carries the component hash into the dcache probe.
pub(crate) fn d_lookup_reval_rcu_with_hash(
    parent: &Arc<Dentry>,
    name: &str,
    reval: bool,
    rcu: bool,
    qhash: u32,
) -> Option<Arc<Dentry>> {
    d_lookup_reval_rcu_with_hash_and_inode(parent, name, reval, rcu, qhash)
        .map(|(d, _)| d)
}

/// Probe the component hash and return owned dentry and inode snapshots.
/// A revalidation hook may replace the inode, so acquire its snapshot after
/// revalidation, under the read-side protection for that inode. # C: O(bucket_len)
pub(crate) fn d_lookup_reval_rcu_with_hash_and_inode(
    parent: &Arc<Dentry>,
    name: &str,
    reval: bool,
    rcu: bool,
    qhash: u32,
) -> Option<(Arc<Dentry>, Option<crate::inode::InodeRef>)> {
    let pptr = Arc::as_ptr(parent);
    #[cfg(feature = "debug-resolve-cost")]
    let _hash_cost = crate::resolve_cost::hash_walk();
    // Linux's ordinary __d_lookup() is already an RCU chain walk; the
    // bucket lock belongs to writers, not to the common cached-hit reader.
    // A concurrent rename/unhash may produce a false negative, which is safe:
    // the caller falls through to the serialized filesystem lookup. Keep the
    // explicit RCU argument for the walk's other semantics, but use the same
    // lockless dcache probe for both modes.
    let guard = sync::rcu_read_lock();
    let d = DENTRY_HASHTABLE.lookup_rcu(&guard, pptr, qhash, name)?;
    if rcu && !d.d_has_op_revalidate() {
        #[cfg(feature = "debug-resolve-cost")]
        let _inode_cost = crate::resolve_cost::inode_snapshot();
        let inode = d.inode_rcu_held(&guard);
        return Some((d, inode));
    }
    // Filesystem revalidation may block or replace the binding. Pin the
    // dentry across the hook and pin its currently published inode after the hook returns.
    drop(guard);
    // Linux `__d_lookup` lockref gate (`lockref_get_not_dead`): atomically
    // pin-unless-dead. `dentry_kill` stamps `LOCKREF_DEAD` BEFORE a dying dentry
    // leaves the hash table, so a probe that still found it in the bucket must
    // read it as a cache MISS and re-walk the slow `i_op->lookup`, never
    // resurrect a dentry mid-kill. The pin is released before returning: this
    // dcache hands the walker an `Arc` (which alone keeps the node alive — no
    // RCU grace period), not a counted dput-owed reference, so the bump is
    // purely the not-dead test; its `set_referenced` side effect doubles as the
    // two-hand-clock access stamp the shrinker honors.
    #[cfg(feature = "debug-resolve-cost")]
    let _pin_cost = if rcu { None } else { Some(crate::resolve_cost::ref_pin()) };
    if !rcu && !d.inc_count_not_dead() { return None; }
    #[cfg(feature = "debug-resolve-cost")]
    let _revalidate_cost = crate::resolve_cost::revalidate();
    if let Some(rev) = d.d_op().and_then(|o| o.d_revalidate) {
        if !rev(&d, reval) { if !rcu { d.dec_count(); } d_drop(&d); return None; }
    }
    if !rcu { d.dec_count(); }
    #[cfg(feature = "debug-resolve-cost")]
    let _inode_cost = crate::resolve_cost::inode_snapshot();
    let inode = d.inode();
    Some((d, inode))
}

/// One-shot WEAK revalidation of an already-resolved final dentry (Linux
/// `complete_walk` → `d_op->d_weak_revalidate`). The per-component `d_lookup`
/// fast path consults `d_revalidate`; this is the counterpart Linux fires ONCE,
/// on the LAST component, only when the walk reached it via a jump (`..` out of
/// the starting mount, a procfs magic symlink) and so skipped the ordinary
/// per-step revalidation. `true` ⇒ the result is valid; `false` ⇒ stale (the
/// caller returns `-ESTALE` and retries the walk with `LOOKUP_REVAL`, threaded
/// here as `reval`). UNLIKE [`d_lookup_reval`], a stale weak result does NOT
/// `d_drop` the dentry — it stays a valid cache node, only THIS resolution is
/// rejected (Linux `complete_walk` returns the error without unhashing). A
/// dentry without the `D_OP_WEAK_REVALIDATE` hook is always valid — the common
/// case, gated on the presence bit so no `d_op` deref happens for it.
/// # C: O(1) (+ the fs hook)
pub fn d_weak_revalidate(d: &Arc<Dentry>, reval: bool) -> bool {
    if !d.d_has_op_weak_revalidate() { return true; }
    match d.d_op().and_then(|o| o.d_weak_revalidate) {
        Some(f) => f(d, reval),
        None    => true,
    }
}

/// Attach `inode` to a negative `dentry`, making it positive (post
/// create / lookup success), and record the dentry as an alias of the inode
/// in the owning SB's icache (Linux `d_instantiate` → `inode->i_dentry`).
/// # C: O(1)
pub fn d_instantiate(dentry: &Arc<Dentry>, inode: crate::InodeHold) {
    let inode = match dentry.d_sb() {
        Some(sb) if !inode.bind_superblock(&sb) => crate::InodeHold::adopt(inode.clone_for_superblock(&sb)),
        _ => inode,
    };
    let published = inode.inode().clone();
    if dentry.install_inode(inode) {
        if let Some(sb) = published.i_sb() { sb.i_add_alias(&published, dentry); }
        crate::namei::inode_instantiated(dentry, &published);
    }
}

/// `d_alloc` + `d_instantiate` + hash-insert, race-safe: an existing
/// cached entry wins so all walkers share one dentry per (parent,name).
/// Inserts the (race-winning) dentry into the global hash table and records
/// it as an alias of `inode`. # C: O(1) expected
pub fn d_add(parent: &Arc<Dentry>, name: &str, inode: crate::InodeHold) -> Arc<Dentry> {
    d_add_with_hash(parent, name, inode, Dentry::compute_hash(Some(parent), name))
}

/// `d_add` with the pathname hash already calculated by the walker. # C: O(1) expected + name.len()
pub(crate) fn d_add_with_hash(parent: &Arc<Dentry>, name: &str, inode: crate::InodeHold, hash: u32) -> Arc<Dentry> {
    // Linux `d_add` starts from an allocated negative dentry and instantiates
    // the race-winning cache entry. Never construct the fresh child positive:
    // that skips `d_instantiate`'s inode alias and one durable dentry i_count.
    let child = Dentry::new_child_with_hash(parent, name, None, hash);
    let canon = parent.cache_child(name, child);
    // Convert a previously cached negative dentry in place, as Linux
    // d_instantiate does; leaving the negative node canonical makes later
    // lookups incorrectly return ENOENT.
    d_instantiate(&canon, inode);
    DENTRY_HASHTABLE.insert(&canon);
    canon
}

/// Cache a confirmed miss as a negative dentry under `parent`, hashed so a
/// later `d_lookup` hit returns it WITHOUT re-invoking `i_op->lookup`.
/// # C: O(1) expected
pub fn d_add_negative(parent: &Arc<Dentry>, name: &str) -> Arc<Dentry> {
    d_add_negative_with_hash(parent, name, Dentry::compute_hash(Some(parent), name))
}

/// Negative `d_add` with the walker's pathname hash. # C: O(1) expected + name.len()
pub(crate) fn d_add_negative_with_hash(parent: &Arc<Dentry>, name: &str, hash: u32) -> Arc<Dentry> {
    let child = Dentry::new_child_with_hash(parent, name, None, hash);
    let canon = parent.cache_child(name, child);
    DENTRY_HASHTABLE.insert(&canon);
    canon
}
