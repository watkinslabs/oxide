extern crate alloc;
use super::*;
use super::hash::DENTRY_HASHTABLE;
use alloc::sync::Arc;
use crate::dentry::{Dentry, DentryOps, D_HASHED, D_NEGATIVE, D_OP_WEAK_REVALIDATE};
use core::sync::atomic::{AtomicBool, Ordering};
use crate::inode::{Inode, InodeBuilder, InodeRef};
use crate::inode_ops::{mk_mode, InodeOps};
use crate::file_ops::default_file_ops;
use crate::types::{FileType, KResult, VfsError};
use crate::{FileSystemType, SimpleSuperOps, SuperBlock};
use alloc::string::String;
use alloc::format;
use alloc::vec::Vec;

struct AliasTestFs;
impl FileSystemType for AliasTestFs {
fn name(&self) -> &str { "alias-test" }
fn mount(&self, _src: Option<&str>, _opts: &str) -> KResult<Arc<SuperBlock>> { Err(VfsError::Eperm) }
}

fn alias_test_sb() -> Arc<SuperBlock> {
    SuperBlock::new(Arc::new(AliasTestFs), Arc::new(SimpleSuperOps { magic: 1, block_size: 4096, options: String::new() }), 1, 1, 4096, String::from("alias-test"), Arc::new(()))
}

fn alias_test_root(sb: &Arc<SuperBlock>) -> Arc<Dentry> {
    d_make_root(crate::InodeHold::adopt(InodeBuilder::new(1, mk_mode(FileType::Directory, 0o755), Arc::new(DirOps), default_file_ops()).build()), sb)
}

// Minimal directory inode for positive-dentry tests. `i_sb` defaults to
// None so no superblock/alias machinery is needed; `lookup` → Enoent.
struct DirOps;
impl InodeOps for DirOps {
fn lookup(&self, _inode: &Inode, _name: &str) -> KResult<crate::InodeHold> { Err(VfsError::Enoent) }
}
fn dir(ino: u64) -> InodeRef {
InodeBuilder::new(ino, mk_mode(FileType::Directory, 0o755), Arc::new(DirOps), default_file_ops()).build()
}

fn root() -> Arc<Dentry> { Dentry::new_root(dir(1)) }

// hashed == tree: every (parent,name) added is found by the global table
// and the table returns the SAME Arc as the per-parent d_subdirs index.
#[test]
fn global_hash_agrees_with_tree() {
let r = root();
let mut names: Vec<String> = Vec::new();
for i in 0..200u32 { names.push(format!("child{i}")); }
for (i, n) in names.iter().enumerate() {
        if i % 2 == 0 { d_add(&r, n, crate::InodeHold::adopt(dir(100 + i as u64))); } else { d_add_negative(&r, n); }
}
for n in &names {
        let via_table = d_lookup(&r, n).expect("table hit");
        let via_tree  = r.cached_child(n).expect("tree hit");
        assert!(Arc::ptr_eq(&via_table, &via_tree), "table != tree for {n}");
        assert!(via_table.is_hashed());
}
    // Uncached name misses.
assert!(d_lookup(&r, "absent").is_none());
}

// The locked walk and the rcu (seqcount) probe return the same dentry.
/// The bucket probe finds every published child under a parent that fills one
/// chain many times over, and finds the same dentry `d_lookup` hands out.
#[test]
fn every_published_child_is_found_by_the_bucket_walk() {
let r = root();
for i in 0..64u32 { d_add(&r, &format!("f{i}"), crate::InodeHold::adopt(dir(200 + i as u64))); }
for i in 0..64u32 {
        let n = format!("f{i}");
        let qhash = Dentry::compute_hash(Some(&r), &n);
        let pptr = Arc::as_ptr(&r);
        let found = DENTRY_HASHTABLE.lookup_locked(pptr, qhash, &n).expect("published child");
        assert_eq!(found.name(), n);
        let rcu_found = DENTRY_HASHTABLE.lookup_rcu(&sync::rcu_read_lock(), pptr, qhash, &n).expect("rcu published child");
        assert!(Arc::ptr_eq(&found, &rcu_found), "rcu lookup disagrees for {n}");
        assert!(Arc::ptr_eq(&found, &super::d_lookup(&r, &n).expect("d_lookup agrees")));
}
}

// A published dcache entry is owned by its hash bucket until d_drop. Linux
// keeps the dentry hash link live until __d_drop; using a Weak here lets a
// bucket retain an expired/non-owning control block during a lookup snapshot.
#[test]
fn hash_membership_owns_dentry_until_drop() {
let r = root();
let child = Dentry::new_child(&r, "hash-owner", None);
let weak = Arc::downgrade(&child);
let qhash = child.d_hash();
let pptr = Arc::as_ptr(&r);
DENTRY_HASHTABLE.insert(&child);
drop(child);
let published = DENTRY_HASHTABLE.lookup_locked(pptr, qhash, "hash-owner").expect("hash owns published dentry");
assert!(weak.upgrade().is_some(), "published dentry survives external references");
DENTRY_HASHTABLE.remove(&published);
drop(published);
sync::rcu_barrier();
assert!(weak.upgrade().is_none(), "d_drop releases the hash ownership reference");
}

// Exercise the pathname walker's production probe, including its own read
// protection. An acquired inode remains valid after the binding changes.
#[test]
fn rcu_inode_snapshot_survives_replacement() {
    let parent = root();
    let first = dir(11);
    let second = dir(12);
    let name = "rcu-inode";
    let d = super::d_add(&parent, name, crate::InodeHold::acquire(&first));
    let lookup = || {
        let (_, inode) = super::d_lookup_reval_rcu_with_hash_and_inode(
            &parent, name, false, true, d.d_hash(),
        ).expect("hashed dentry");
        inode
    };
    let snapshot = lookup().expect("positive inode");
    d.set_inode(Some(second.clone()));
    assert!(Arc::ptr_eq(&snapshot, &first));
    assert!(Arc::ptr_eq(&lookup().expect("replacement inode"), &second));
    d.set_inode(None);
    assert!(lookup().is_none());
}

// A filesystem release callback can re-enter the binding after replacement.
#[test]
fn replacement_hold_acquired_during_iput_belongs_to_new_inode() {
    static OPS: DentryOps = DentryOps {
        d_iput: Some(|d, _| d.grab_inode_hold()),
        ..DentryOps::empty()
    };
    let first = dir(13);
    let second = dir(14);
    let (before_first, before_second) = (first.i_count(), second.i_count());
    let d = Dentry::new_pseudo("rebind", first.clone(), &OPS);
    d.grab_inode_hold();
    d.set_inode(Some(second.clone()));
    assert_eq!(first.i_count(), before_first);
    assert!(d.holds_icount());
    assert_eq!(second.i_count(), before_second + 1);
    assert!(Arc::ptr_eq(&d.inode().unwrap(), &second));
    drop(d);
    assert_eq!(second.i_count(), before_second);
}

// O(1): with 256 buckets and 256 random keys, no bucket should hold more
// than a small constant chain (uniform hash ⇒ bounded chain length).
#[test]
fn lookup_is_o1_bounded_chains() {
let r = root();
for i in 0..256u32 { d_add_negative(&r, &format!("e{i}")); }
let max = DENTRY_HASHTABLE.buckets.iter()
        .map(super::hash::DentryHashTable::bucket_len)
        .max().unwrap_or(0);
assert!(max <= 12, "max chain {max} too long — not O(1)");
}

// d_compare / d_hash hook: case-insensitive lookup hits a lower-case entry.
static CI_OPS: DentryOps = DentryOps {
d_hash:    Some(|_dir, name| {
        let mut h: u64 = 0xcbf29ce484222325;
        for b in name.bytes() { h = (h ^ (b.to_ascii_lowercase() as u64)).wrapping_mul(0x100000001B3); }
        (h ^ (h >> 32)) as u32
}),
d_compare: Some(|name, cand| name.eq_ignore_ascii_case(&cand.name())),
d_revalidate: None, d_weak_revalidate: None, d_delete: None, d_release: None, d_iput: None, d_dname: None, d_init: None, d_prune: None,
};
#[test]
fn d_compare_case_insensitive() {
let r = Dentry::new_root(dir(1)).set_d_op(&CI_OPS);
d_add(&r, "foo", crate::InodeHold::adopt(dir(7)));
let hit = d_lookup(&r, "FOO").expect("case-insensitive hit");
assert_eq!(hit.name(), "foo");
let hit2 = d_lookup(&r, "FoO").expect("case-insensitive hit2");
assert!(Arc::ptr_eq(&hit, &hit2));
}

// d_revalidate: a stale dentry is dropped on lookup.
static STALE_OPS: DentryOps = DentryOps {
d_revalidate: Some(|_d, _reval| false), // everything is stale
d_weak_revalidate: None,
d_hash: None, d_compare: None, d_delete: None, d_release: None, d_iput: None, d_dname: None, d_init: None, d_prune: None,
};
#[test]
fn d_revalidate_drops_stale() {
let r = Dentry::new_root(dir(1)).set_d_op(&STALE_OPS);
d_add_negative(&r, "x");
assert!(d_lookup(&r, "x").is_none(), "stale dentry must be dropped");
    // and it was unhashed
let qhash = Dentry::compute_hash(Some(&r), "x");
assert!(DENTRY_HASHTABLE.lookup_locked(Arc::as_ptr(&r), qhash, "x").is_none());
}

// lockref d_count: dget/dput balance; at 0 the dentry joins the LRU.
#[test]
fn lockref_count_and_lru() {
let r = root();
let c = d_add_negative(&r, "n");
assert_eq!(c.d_count(), 0);
let g = dget(&c);
assert_eq!(c.d_count(), 1);
assert!(!c.is_on_lru());
    dput(g);
assert_eq!(c.d_count(), 0);
assert!(c.is_on_lru(), "unused dentry must be on the LRU");
}

#[test]
fn eviction_claim_is_atomic_and_single_use() {
    let r = root();
    let c = Dentry::new_child(&r, "evict-claim", None);
    assert!(c.try_mark_dead());
    assert!(!c.try_mark_dead());
    assert!(c.is_dead());
}

// shrink_dcache evicts unused negatives; referenced/in-use survive.
#[test]
fn shrink_evicts_unused_negatives() {
let r = root();
    // 100 unused negatives -> all eligible after dput-to-0.
let mut kids = Vec::new();
for i in 0..100u32 {
        let c = d_add_negative(&r, &format!("neg{i}"));
        let g = dget(&c);  // count 1
        dput(g);           // back to 0 -> LRU, referenced bit set by dget
        kids.push(c);
}
    // First shrink pass: all are referenced (dget set the bit) -> rotated,
    // bit cleared, nothing freed.
let first = shrink_dcache(100);
assert_eq!(first, 0);
    // One in-use dentry must never be evicted.
let pinned = d_add_negative(&r, "pinned");
let _hold = dget(&pinned); // count 1
    // Second pass: bits cleared -> evict unused negatives.
let freed = shrink_dcache(200);
assert!(freed >= 90, "expected most negatives evicted, got {freed}");
    // Evicted ones are unhashed + forgotten by the parent.
let mut gone = 0;
for (i, _c) in kids.iter().enumerate() {
        if r.cached_child(&format!("neg{i}")).is_none() { gone += 1; }
}
assert!(gone >= 90);
assert!(pinned.d_count() > 0);
assert!(r.cached_child("pinned").is_some(), "in-use dentry survived");
}

// d_invalidate unhashes a whole subtree.
#[test]
fn d_invalidate_subtree() {
let r = root();
let a = d_add(&r, "a", crate::InodeHold::adopt(dir(10)));
let b = d_add(&a, "b", crate::InodeHold::adopt(dir(11)));
let _c = d_add(&b, "c", crate::InodeHold::adopt(dir(12)));
assert!(d_lookup(&r, "a").is_some());
assert!(d_lookup(&a, "b").is_some());
assert!(d_lookup(&b, "c").is_some());
d_invalidate(&a);
assert!(d_lookup(&r, "a").is_none());
assert!(d_lookup(&a, "b").is_none());
assert!(d_lookup(&b, "c").is_none());
assert_eq!(a.flags() & D_HASHED, 0);
}

// d_move rehomes under a new (parent,name) key.
#[test]
fn d_move_rehomes() {
let r = root();
let p2 = d_add(&r, "dst", crate::InodeHold::adopt(dir(20)));
d_add(&r, "old", crate::InodeHold::adopt(dir(21)));
assert!(d_lookup(&r, "old").is_some());
let moved = d_move(&d_lookup(&r, "old").unwrap(), &p2, "new");
assert!(d_lookup(&r, "old").is_none());
let hit = d_lookup(&p2, "new").unwrap();
assert!(Arc::ptr_eq(&hit, &moved));
}

#[test]
fn hashed_alias_follows_rename_for_final_close() {
let sb = alias_test_sb();
let r = alias_test_root(&sb);
let inode = InodeBuilder::new(30, mk_mode(FileType::Regular, 0o644), Arc::new(DirOps), default_file_ops()).build();
let old = d_add(&r, "old", crate::InodeHold::acquire(&inode));
assert!(Arc::ptr_eq(&d_find_hashed_alias(&inode).unwrap(), &old));
let moved = d_move(&old, &r, "current");
let current = d_find_hashed_alias(&inode).expect("renamed inode retains named alias");
assert!(Arc::ptr_eq(&current, &moved));
assert_eq!(current.name(), "current");
}

#[test]
fn hashed_alias_rejects_wrong_inode() {
let sb = alias_test_sb();
let r = alias_test_root(&sb);
let victim = InodeBuilder::new(31, mk_mode(FileType::Regular, 0o644), Arc::new(DirOps), default_file_ops()).build();
let replacement = InodeBuilder::new(32, mk_mode(FileType::Regular, 0o644), Arc::new(DirOps), default_file_ops()).build();
d_add(&r, "same-name", crate::InodeHold::acquire(&replacement));
assert!(d_find_hashed_alias(&victim).is_none(), "replacement inode cannot satisfy victim recheck");
assert_eq!(d_find_hashed_alias(&replacement).unwrap().name(), "same-name");
}

// shrink_dcache_parent prunes the unused subtree but pins the path to an
// in-use descendant.
#[test]
fn shrink_dcache_parent_prunes_unused_pins_in_use() {
let r = root();
let a = d_add(&r, "a", crate::InodeHold::adopt(dir(10)));
let b = d_add(&a, "b", crate::InodeHold::adopt(dir(11)));
let c = d_add(&b, "c", crate::InodeHold::adopt(dir(12)));
let _d = d_add(&a, "d", crate::InodeHold::adopt(dir(13)));
    // Nothing held -> whole subtree under `a` pruned, `a` survives.
let r2 = root();
let a2 = d_add(&r2, "a", crate::InodeHold::adopt(dir(20)));
let b2 = d_add(&a2, "b", crate::InodeHold::adopt(dir(21)));
let _c2 = d_add(&b2, "c", crate::InodeHold::adopt(dir(22)));
assert_eq!(shrink_dcache_parent(&a2), 2);
assert!(a2.children_snapshot().is_empty());
assert!(d_lookup(&r2, "a").is_some());
    // Pin `c` -> `b` survives, sibling `d` pruned.
let hold = dget(&c);
let freed = shrink_dcache_parent(&a);
assert_eq!(freed, 1, "only unused sibling d");
assert!(a.cached_child("b").is_some());
assert!(b.cached_child("c").is_some());
assert!(a.cached_child("d").is_none());
    dput(hold);
}

// set_inode flips D_NEGATIVE and fires d_iput on disassociation.
#[test]
fn negative_to_positive_flags() {
let r = root();
let c = d_add_negative(&r, "z");
assert_ne!(c.flags() & D_NEGATIVE, 0);
    c.set_inode(Some(dir(30)));
assert_eq!(c.flags() & D_NEGATIVE, 0);
assert!(!c.is_negative());
}

// Regression for object-parent invalidation after inode-op-direct create paths
// (AF_UNIX bind mknod_child, etc.): an earlier failed lookup may leave a
// NEGATIVE child cached under the exact parent. Dropping that child must make
// d_lookup miss so the next walk re-reads the parent and instantiates the node.
#[test]
fn drop_negative_forces_relookup() {
let r = root();
let neg = d_add_negative(&r, "sock");
assert!(neg.is_negative());
assert!(d_lookup(&r, "sock").is_some(), "negative is cached and returned");
    d_drop(&neg);
assert!(d_lookup(&r, "sock").is_none(), "dropped negative no longer shadows the name");
}

// d_weak_revalidate (Linux `complete_walk` final-dentry hook): the presence
// bit is stamped, the hook fires with the `LOOKUP_REVAL` flag threaded, and a
// STALE weak result does NOT drop the dentry (unlike per-component
// d_revalidate) — only this resolution is rejected.
static WEAK_SAW_REVAL: AtomicBool = AtomicBool::new(false);
static WEAK_VALID:     AtomicBool = AtomicBool::new(true);
fn weak_rev(_d: &Arc<Dentry>, reval: bool) -> bool {
WEAK_SAW_REVAL.store(reval, Ordering::SeqCst);
WEAK_VALID.load(Ordering::SeqCst)
}
static WEAK_OPS: DentryOps = DentryOps {
d_weak_revalidate: Some(weak_rev),
d_hash: None, d_compare: None, d_revalidate: None, d_delete: None,
d_release: None, d_iput: None, d_dname: None, d_init: None, d_prune: None,
};
#[test]
fn d_weak_revalidate_hook_and_no_drop() {
    // Presence bit stamped from the non-NULL hook (d_set_d_op).
let r = Dentry::new_root(dir(1)).set_d_op(&WEAK_OPS);
assert_ne!(r.flags() & D_OP_WEAK_REVALIDATE, 0);
assert!(r.d_has_op_weak_revalidate());
let c = d_add(&r, "leaf", crate::InodeHold::adopt(dir(40))); // child inherits WEAK_OPS via new_child
assert!(c.d_has_op_weak_revalidate());
assert!(c.is_hashed());

    // Valid path: hook returns true; `reval` flag is threaded through.
WEAK_VALID.store(true, Ordering::SeqCst);
assert!(d_weak_revalidate(&c, true));
assert!(WEAK_SAW_REVAL.load(Ordering::SeqCst), "LOOKUP_REVAL threaded");
assert!(d_weak_revalidate(&c, false));
assert!(!WEAK_SAW_REVAL.load(Ordering::SeqCst));

    // Stale path: hook returns false, but the dentry stays a valid cache node
    // (still hashed, still found by d_lookup) — complete_walk rejects the
    // resolution without unhashing, unlike d_lookup_reval's d_drop.
WEAK_VALID.store(false, Ordering::SeqCst);
assert!(!d_weak_revalidate(&c, false));
assert!(c.is_hashed(), "weak-stale must NOT unhash the dentry");
assert!(d_lookup(&r, "leaf").is_some(), "dentry still cached after weak-stale");

    // A dentry with no weak hook is always valid, no deref.
let plain = root();
assert!(!plain.d_has_op_weak_revalidate());
assert!(d_weak_revalidate(&plain, true));
}
