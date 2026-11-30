//! WP1 acceptance: the Linux VFS object model (super_block / dentry /
//! inode) + dcache primitives, proved against a real in-memory ramfs
//! SuperBlock with PER-COMPONENT `i_op->lookup` and NO global path→dentry
//! map. Mirrors the spec test matrix T1-T9 (`16§2`/`16§4`).
//!
//! Resolution here is purely `d_lookup(parent,name)` → `i_op->lookup` →
//! `d_add(parent,name,inode)`. There is no whole-path string anywhere.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use vfs::inode::Inode;
use vfs::superblock::{FileSystemType, SbStatFs, SuperBlock, SuperOps};
use vfs::{default_file_ops, default_inode_ops, mk_mode, InodeBuilder, InodeOps};
use vfs::{Dentry, FileType, InodeRef, KResult, VfsError};

// ---- ramfs backend: a real SuperBlock with per-component lookup ----

struct RamFsType;
impl FileSystemType for RamFsType {
    fn name(&self) -> &str { "ramfs" }
    fn mount(&self, _src: Option<&str>, _opts: &str) -> KResult<Arc<SuperBlock>> { Ok(mount_ramfs(0x858458f6)) }
}

struct RamFsOps { magic: u64 }
impl SuperOps for RamFsOps {
    fn statfs(&self) -> KResult<SbStatFs> { Ok(SbStatFs { f_type: self.magic, f_bsize: 4096, ..Default::default() }) }
}

/// In-memory directory inode state (`i_private`). `lookup` is PER-COMPONENT
/// and counts its invocations so a test can prove the dcache shortcut fired.
struct RamDirData {
    kids:    Mutex<BTreeMap<String, InodeRef>>,
    lookups: Arc<AtomicUsize>,
}

/// `i_op->lookup` over the per-component `RamDirData` child table.
struct RamDirOps;
impl InodeOps for RamDirOps {
    fn lookup(&self, inode: &Inode, name: &str) -> KResult<vfs::InodeHold> {
        let d = inode.private::<RamDirData>().ok_or(VfsError::Enotdir)?;
        d.lookups.fetch_add(1, Ordering::SeqCst);
        d.kids.lock().unwrap().get(name).map(vfs::InodeHold::acquire).ok_or(VfsError::Enoent)
    }
}

fn dir(sb: &Arc<SuperBlock>, ino: u64, lookups: &Arc<AtomicUsize>) -> InodeRef {
    InodeBuilder::new(ino, mk_mode(FileType::Directory, 0o755), Arc::new(RamDirOps), default_file_ops())
        .sb(Arc::downgrade(sb))
        .private(Arc::new(RamDirData { kids: Mutex::new(BTreeMap::new()), lookups: lookups.clone() }))
        .build()
}
fn file(sb: &Arc<SuperBlock>, ino: u64) -> InodeRef {
    InodeBuilder::new(ino, mk_mode(FileType::Regular, 0o644), default_inode_ops(), default_file_ops())
        .sb(Arc::downgrade(sb)).build()
}
fn link(parent: &InodeRef, name: &str, child: InodeRef) {
    parent.private::<RamDirData>().unwrap().kids.lock().unwrap().insert(name.into(), child);
}

/// Build a ramfs SuperBlock with a root inode + `s_root` dentry.
fn mount_ramfs(s_dev: u64) -> Arc<SuperBlock> {
    let magic = 0x858458f6u64;
    let sb = SuperBlock::new(
        Arc::new(RamFsType),
        Arc::new(RamFsOps { magic }),
        magic, s_dev, 4096, "ramfs".into(), Arc::new(()),
    );
    let lookups = Arc::new(AtomicUsize::new(0));
    let root_inode = dir(&sb, 2, &lookups);
    vfs::d_make_root(vfs::InodeHold::adopt(root_inode), &sb); // sets sb.s_root
    sb
}

// ---- a component walker that uses ONLY d_lookup / i_op->lookup / d_add ----

fn walk(root: &Arc<Dentry>, path: &str) -> Result<Arc<Dentry>, VfsError> {
    let mut cur = root.clone();
    for comp in path.split('/').filter(|c| !c.is_empty()) {
        let child = match vfs::d_lookup(&cur, comp) {
            Some(d) if !d.is_negative() => d,           // dcache fast path
            Some(_neg) => return Err(VfsError::Enoent),  // cached miss: no i_op->lookup
            None => {
                let inode = cur.inode().ok_or(VfsError::Enotdir)?;
                match inode.lookup(comp) {
                    Ok(ci) => vfs::d_add(&cur, comp, ci),  // slow path → cache
                    Err(_) => { vfs::d_add_negative(&cur, comp); return Err(VfsError::Enoent); }
                }
            }
        };
        cur = child;
    }
    Ok(cur)
}

// ----------------------------- T1-T9 -----------------------------

#[test]
fn t1_d_alloc_is_negative() {
    let sb = mount_ramfs(1);
    let root = sb.s_root().unwrap();
    let neg = vfs::d_alloc(&root, "x");
    assert!(neg.is_negative(), "d_alloc yields a negative dentry");
    assert!(neg.inode().is_none(), "negative dentry has no inode");
    assert!(neg.flags() & vfs::D_NEGATIVE != 0, "D_NEGATIVE set");
    // d_alloc does NOT hash: parent has no cached child yet.
    assert!(vfs::d_lookup(&root, "x").is_none(), "d_alloc is unhashed");
}

#[test]
fn t2_miss_then_lookup_then_positive_shared_arc() {
    let sb = mount_ramfs(1);
    let lk = Arc::new(AtomicUsize::new(0));
    let r = dir(&sb, 2, &lk);
    link(&r, "f", file(&sb, 11));
    // Instrumented root inode so the i_op->lookup is observable.
    let rootd = Dentry::new_root_in_sb(r, &sb);

    assert!(vfs::d_lookup(&rootd, "f").is_none(), "cold cache: miss");
    let i = rootd.inode().unwrap().lookup("f").expect("i_op->lookup");
    let d1 = vfs::d_add(&rootd, "f", i);
    assert!(!d1.is_negative(), "d_add → positive");
    let d2 = vfs::d_lookup(&rootd, "f").expect("now cached");
    assert!(Arc::ptr_eq(&d1, &d2), "one dentry per (parent,name)");
    assert_eq!(d1.inode().unwrap().ino(), 11);
}

#[test]
fn t3_negative_caching_skips_inode_lookup() {
    let sb = mount_ramfs(1);
    let lk = Arc::new(AtomicUsize::new(0));
    let r = dir(&sb, 2, &lk);            // empty dir: every name absent
    let rootd = Dentry::new_root_in_sb(r, &sb);

    // First resolve: miss → i_op->lookup (count 1) → cache negative.
    assert_eq!(walk(&rootd, "ghost").err(), Some(VfsError::Enoent));
    assert_eq!(lk.load(Ordering::SeqCst), 1, "one i_op->lookup on cold miss");
    // Second resolve: d_lookup hits the cached negative; i_op->lookup NOT called.
    assert_eq!(walk(&rootd, "ghost").err(), Some(VfsError::Enoent));
    assert_eq!(lk.load(Ordering::SeqCst), 1, "negative dentry served the second miss");
}

#[test]
fn t4_per_sb_hashing_same_name_two_sbs() {
    let sb_a = mount_ramfs(0xa);
    let sb_b = mount_ramfs(0xb);
    let ra = sb_a.s_root().unwrap();
    let rb = sb_b.s_root().unwrap();
    let da = vfs::d_add(&ra, "etc", vfs::InodeHold::adopt(file(&sb_a, 100)));
    let db = vfs::d_add(&rb, "etc", vfs::InodeHold::adopt(file(&sb_b, 200)));
    assert!(!Arc::ptr_eq(&da, &db), "same name in two SBs = two distinct dentries");
    let sa = da.d_sb().expect("d_sb A");
    let sb = db.d_sb().expect("d_sb B");
    assert!(!Arc::ptr_eq(&sa, &sb), "the two dentries upgrade to different superblocks");
    assert_eq!(sa.s_dev, 0xa);
    assert_eq!(sb.s_dev, 0xb);
    // Inode fsid derives from i_sb().s_dev (no hardcoded value).
    assert_eq!(da.inode().unwrap().fsid(), 0xa);
    assert_eq!(db.inode().unwrap().fsid(), 0xb);
}

#[test]
fn t5_dget_dput_refcount() {
    let sb = mount_ramfs(1);
    let root = sb.s_root().unwrap();
    let d = vfs::d_add(&root, "f", vfs::InodeHold::adopt(file(&sb, 11)));
    let before = Arc::strong_count(&d);
    let g = vfs::dget(&d);
    assert_eq!(Arc::strong_count(&d), before + 1, "dget increments refcount");
    vfs::dput(g);
    assert_eq!(Arc::strong_count(&d), before, "dput restores refcount");
}

#[test]
fn t6_d_move_rehomes_by_parent_name() {
    let sb = mount_ramfs(1);
    let root = sb.s_root().unwrap();
    let a = vfs::d_add(&root, "a", vfs::InodeHold::adopt(dir(&sb, 3, &Arc::new(AtomicUsize::new(0)))));
    let b = vfs::d_add(&root, "b", vfs::InodeHold::adopt(dir(&sb, 4, &Arc::new(AtomicUsize::new(0)))));
    let old = vfs::d_add(&a, "old", vfs::InodeHold::adopt(file(&sb, 11)));
    assert!(vfs::d_lookup(&a, "old").is_some());

    let moved = vfs::d_move(&old, &b, "new");
    assert!(Arc::ptr_eq(&old, &moved), "rename must keep the original dentry");
    assert!(vfs::d_lookup(&a, "old").is_none(), "unhashed from old parent");
    let got = vfs::d_lookup(&b, "new").expect("hashed under new parent");
    assert!(Arc::ptr_eq(&got, &moved));
    assert_eq!(moved.name(), "new", "name updated");
    assert!(Arc::ptr_eq(&moved.parent().unwrap(), &b), "parent reparented");
    assert_eq!(moved.inode().unwrap().ino(), 11, "inode carried across");
}

#[test]
fn exchanging_directories_keeps_their_open_children_and_parent_links() {
    let sb = mount_ramfs(1);
    let root = sb.s_root().unwrap();
    let lookups = Arc::new(AtomicUsize::new(0));
    let left = vfs::d_add(&root, "left", vfs::InodeHold::adopt(dir(&sb, 3, &lookups)));
    let right = vfs::d_add(&root, "right", vfs::InodeHold::adopt(dir(&sb, 4, &lookups)));
    let a = vfs::d_add(&left, "a", vfs::InodeHold::adopt(dir(&sb, 5, &lookups)));
    let b = vfs::d_add(&right, "b", vfs::InodeHold::adopt(dir(&sb, 6, &lookups)));
    let child = vfs::d_add(&a, "child", vfs::InodeHold::adopt(file(&sb, 11)));
    vfs::dcache::d_exchange(&a, &b);
    assert!(Arc::ptr_eq(&vfs::d_lookup(&left, "a").unwrap(), &b));
    assert!(Arc::ptr_eq(&vfs::d_lookup(&right, "b").unwrap(), &a));
    assert!(Arc::ptr_eq(&child.parent().unwrap(), &a));
    assert_eq!(child.absolute_path(), b"/right/b/child");
    assert!(vfs::d_lookup(&b, "child").is_none());
}

#[test]
fn t7_component_walk_no_global_path_map() {
    let sb = mount_ramfs(1);
    let lk = Arc::new(AtomicUsize::new(0));
    // /usr/share/zoneinfo/UTC built as a per-component ramfs tree.
    let utc = file(&sb, 21);
    let zone = dir(&sb, 22, &lk); link(&zone, "UTC", utc);
    let share = dir(&sb, 23, &lk); link(&share, "zoneinfo", zone);
    let usr = dir(&sb, 24, &lk); link(&usr, "share", share);
    let root = dir(&sb, 2, &lk); link(&root, "usr", usr);
    let rootd = Dentry::new_root_in_sb(root, &sb);

    let leaf = walk(&rootd, "/usr/share/zoneinfo/UTC").expect("per-component resolve");
    assert_eq!(leaf.inode().unwrap().ino(), 21);
    // Second walk is fully dcache-served: zero new i_op->lookup calls.
    let after_first = lk.load(Ordering::SeqCst);
    let _ = walk(&rootd, "/usr/share/zoneinfo/UTC").unwrap();
    assert_eq!(lk.load(Ordering::SeqCst), after_first, "dcache served the repeat walk");
    // Each component dentry is parent-linked (no flat path key).
    assert_eq!(leaf.name(), "UTC");
    assert_eq!(leaf.parent().unwrap().name(), "zoneinfo");
}

#[test]
fn t8_d_make_root_s_root_positive_parentless() {
    let sb = mount_ramfs(0x1234);
    let root = sb.s_root().expect("s_root installed by d_make_root");
    assert!(!root.is_negative(), "root is positive");
    assert!(root.parent().is_none(), "root is parentless");
    assert!(root.is_root(), "D_ROOT set");
    assert_eq!(root.name(), "", "root has empty name");
    let rsb = root.d_sb().expect("root d_sb upgrades");
    assert!(Arc::ptr_eq(&rsb, &sb), "root.d_sb == its superblock");
    assert_eq!(sb.statfs().unwrap().f_type, sb.s_magic);
}

#[test]
fn t10_iget_returns_same_arc_builds_once() {
    // B2: per-sb inode cache. Two `iget` of the same ino return the SAME
    // `Arc` (shared inode identity); the build closure runs exactly once.
    let sb = mount_ramfs(1);
    let builds = Arc::new(AtomicUsize::new(0));
    let b = builds.clone();
    let i1 = sb.iget(11, || vfs::InodeHold::adopt({ b.fetch_add(1, Ordering::SeqCst); file(&sb, 11) }));
    let b2 = builds.clone();
    let i2 = sb.iget(11, || vfs::InodeHold::adopt({ b2.fetch_add(1, Ordering::SeqCst); file(&sb, 11) }));
    assert!(Arc::ptr_eq(&i1, &i2), "iget(same ino) → same Arc");
    assert_eq!(builds.load(Ordering::SeqCst), 1, "build ran exactly once");
    assert_eq!(sb.ilookup(11).map(|i| i.ino()), Some(11), "ilookup hits");
    // Distinct ino → distinct Arc.
    let i3 = sb.iget(12, || vfs::InodeHold::adopt(file(&sb, 12)));
    assert!(!Arc::ptr_eq(&i1, &i3), "different ino → different inode");
}

#[test]
fn t11_i_sb_s_dev_equals_mount_s_dev() {
    // B2: inode.i_sb().s_dev == its mount's s_dev; fsid() derives from it.
    let sb = mount_ramfs(0x77);
    let root_inode = sb.s_root().unwrap().inode().unwrap();
    let isb = root_inode.i_sb().expect("i_sb resolves");
    assert!(Arc::ptr_eq(&isb, &sb), "i_sb upgrades to the owning SB");
    assert_eq!(isb.s_dev, 0x77, "i_sb().s_dev == mount s_dev");
    assert_eq!(root_inode.fsid(), 0x77, "fsid() derives from s_dev (no constant)");
}

#[test]
fn t12_d_instantiate_adds_to_inode_alias_list() {
    // B2: d_instantiate / d_add record the dentry in the inode's i_dentry
    // alias list; a hardlink adds a second alias; d_drop removes one.
    let sb = mount_ramfs(1);
    let root = sb.s_root().unwrap();
    let inode = sb.iget(11, || vfs::InodeHold::adopt(file(&sb, 11))); // one shared inode
    assert_eq!(sb.i_aliases(11).len(), 0, "no aliases before instantiate");

    let d1 = vfs::d_add(&root, "a", vfs::InodeHold::acquire(&inode));
    assert_eq!(sb.i_aliases(11).len(), 1, "d_add recorded one alias");

    // Hardlink: a second dentry for the SAME inode.
    let d2 = vfs::d_add(&root, "b", vfs::InodeHold::acquire(&inode));
    let aliases = sb.i_aliases(11);
    assert_eq!(aliases.len(), 2, "hardlink → two aliases for one inode");
    assert!(aliases.iter().any(|d| Arc::ptr_eq(d, &d1)));
    assert!(aliases.iter().any(|d| Arc::ptr_eq(d, &d2)));

    // d_drop one alias → list shrinks; the inode stays (other alias holds it).
    vfs::d_drop(&d1);
    assert_eq!(sb.i_aliases(11).len(), 1, "d_drop removed one alias");

    // Idempotent: re-instantiating the same (dentry,inode) does not double-add.
    vfs::d_instantiate(&d2, vfs::InodeHold::acquire(&inode));
    assert_eq!(sb.i_aliases(11).len(), 1, "no duplicate alias on re-instantiate");
}

#[test]
fn t13_iget_clears_i_new() {
    // B2: i_state. A build-miss slot is created with I_NEW then cleared
    // (Linux unlock_new_inode), so a post-iget state read has I_NEW clear.
    let sb = mount_ramfs(1);
    assert_eq!(sb.i_state(11) & vfs::I_NEW, 0, "uncached: no state");
    let _i = sb.iget(11, || vfs::InodeHold::adopt(file(&sb, 11)));
    assert_eq!(sb.i_state(11) & vfs::I_NEW, 0, "I_NEW cleared after iget");
    sb.i_set_state(11, vfs::I_DIRTY, 0);
    assert_ne!(sb.i_state(11) & vfs::I_DIRTY, 0, "i_set_state sets bits");
}

#[test]
fn t9_unlink_flips_positive_to_negative() {
    let sb = mount_ramfs(1);
    let root = sb.s_root().unwrap();
    let d = vfs::d_add(&root, "f", vfs::InodeHold::adopt(file(&sb, 11)));
    assert!(!d.is_negative(), "created positive");
    // unlink: drop the inode (Linux d_delete → negative).
    vfs::d_instantiate(&d, vfs::InodeHold::adopt(file(&sb, 11))); // sanity: instantiate keeps positive
    assert!(!d.is_negative());
    d.set_inode(None);                      // the unlink transition
    assert!(d.is_negative(), "post-unlink: negative dentry");
    assert!(d.flags() & vfs::D_NEGATIVE != 0, "D_NEGATIVE re-set");
    // A re-stat through the dcache now reports Enoent (the Info-ZIP guard).
    assert_eq!(walk(&root, "f").err(), Some(VfsError::Enoent));
}
