//! Bounded regressions for namespace failures first observed on a desktop root
//! image. Every case owns a fresh copy of the checked-in journaled image and
//! constructs only the namespace state its contract requires.

extern crate alloc;
mod common;
use alloc::sync::Arc;
use alloc::string::String;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;

const SECTOR: u32 = 512;
const IMAGE: &[u8] = include_bytes!("mini-j.img");
const MACHINE_ID: &str = "fa52435e5fe94e5cbb8bff1a050ba889";

fn private_disk() -> Arc<MemDisk<TaskList>> {
    let bytes = IMAGE.to_vec();
    let cap = (bytes.len() as u64) / (SECTOR as u64);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest { op: BlockOp::Write, start_block: 0, len_blocks: cap as u32, buffer: bytes, ..Default::default() };
    disk.submit_sync(&mut req).unwrap();
    disk
}

fn open_raw() -> (Arc<dyn BlockDevice>, ext4::Mount) {
    let disk = private_disk();
    let dev: Arc<dyn BlockDevice> = disk;
    let m = ext4::Mount::open(dev.clone()).expect("open bounded ext4 image");
    (dev, m)
}

fn ensure_raw_dir(m: &ext4::Mount, path: &[u8], parent: u32, name: &[u8]) -> u32 {
    match m.lookup_path(path) {
        Ok(ino) => ino,
        Err(ext4::MountError::NotFound) => m.create_dir(parent, name, 0o755, 0, 0)
            .unwrap_or_else(|error| panic!("create {}: {error:?}", String::from_utf8_lossy(path))),
        Err(error) => panic!("lookup {}: {error:?}", String::from_utf8_lossy(path)),
    }
}

fn prepare_raw_journal(m: &ext4::Mount) -> u32 {
    let root = m.lookup_path(b"/").expect("root inode");
    let var = ensure_raw_dir(m, b"/var", root, b"var");
    let log = ensure_raw_dir(m, b"/var/log", var, b"log");
    ensure_raw_dir(m, b"/var/log/journal", log, b"journal")
}

fn open_vfs(dev_id: u64) -> (Arc<MemDisk<TaskList>>, Arc<ext4::rootfs::Ext4Mount>, Arc<vfs::SuperBlock>) {
    common::boot_hosted_pmm();
    let disk = private_disk();
    let m = ext4::rootfs::Ext4Mount::open(disk.clone()).expect("open bounded VFS image");
    m.state().mount.begin_batch();
    let fs: Arc<dyn vfs::fs::FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb(fs, root, dev_id, String::from("ext4"));
    (disk, m, sb)
}

fn ensure_vfs_dir(st: &Arc<ext4::rootfs::RootfsState>, path: &[u8]) {
    match st.mkdir_at(path, 0o755) {
        Ok(()) | Err(vfs::VfsError::Eexist) => {}
        Err(error) => panic!("create {}: {error:?}", String::from_utf8_lossy(path)),
    }
}

fn prepare_vfs_journal(st: &Arc<ext4::rootfs::RootfsState>) -> String {
    for path in [b"/var".as_slice(), b"/var/log", b"/var/log/journal"] { ensure_vfs_dir(st, path); }
    let path = alloc::format!("/var/log/journal/{MACHINE_ID}");
    ensure_vfs_dir(st, path.as_bytes());
    path
}

#[test]
fn real_journald_var_log_journal_mkdir() {
    let (_disk, m) = open_raw();
    let journal = prepare_raw_journal(&m);
    let leaf = m.create_dir(journal, MACHINE_ID.as_bytes(), 0o755, 0, 0)
        .unwrap_or_else(|error| panic!("mkdir journal machine directory: {error:?}"));
    assert_eq!(m.lookup_path(alloc::format!("/var/log/journal/{MACHINE_ID}").as_bytes()), Ok(leaf));
}

/// The boot's rootfs mount runs with cross-op BATCHING enabled (framecache
/// flush drains one running jbd2 transaction). The pristine-image mkdir succeeds
/// per-op; reproduce the boot by enabling batching and creating a chain +
/// siblings in ONE running transaction (read-your-writes across the batch), then
/// commit + remount and verify. If create fails or the remount can't see it,
/// that's the batching bug behind the boot's `mkdir ... err=5`.
#[test]
fn real_journal_mkdir_under_batching() {
    let (disk, m) = open_raw();
    let vlj = prepare_raw_journal(&m);
    m.begin_batch();
    let leaf = match m.create_dir(vlj, MACHINE_ID.as_bytes(), 0o755, 0, 0) {
        Ok(i) => i,
        Err(e) => panic!("REPRO (batched): mkdir /var/log/journal/{MACHINE_ID} -> {e:?}"),
    };
    // journald then creates files INSIDE the machine-id dir in the same session.
    for i in 0..8 {
        let n = alloc::format!("system@{i:016x}.journal");
        match m.create_file(leaf, n.as_bytes(), 0o640, 0, 0) {
            Ok(_) => {}
            Err(e) => panic!("REPRO (batched): create {n} in fresh dir -> {e:?}"),
        }
    }
    m.commit_batch().expect("commit_batch");
    // Remount: everything must be on disk and consistent.
    drop(m);
    let m2 = ext4::Mount::open(disk).expect("remount");
    let l2 = m2.lookup_path(alloc::format!("/var/log/journal/{MACHINE_ID}").as_bytes())
        .unwrap_or_else(|e| panic!("REPRO: journal dir lost across remount: {e:?}"));
    assert_eq!(l2, leaf, "machine-id dir persisted");
    for i in 0..8 {
        let n = alloc::format!("/var/log/journal/{MACHINE_ID}/system@{i:016x}.journal");
        m2.lookup_path(n.as_bytes()).unwrap_or_else(|e| panic!("REPRO: journal file #{i} lost: {e:?}"));
    }
}

/// Bounded metadata churn under batching, followed by the journal-directory
/// create and a remount. The fixed operation count fits the miniature image;
/// capacity errors are failures rather than accepted early exits.
#[test]
fn real_rootfs_metadata_stress_then_journal_mkdir() {
    let (disk, m) = open_raw();
    let journal = prepare_raw_journal(&m);
    let root = m.lookup_path(b"/").unwrap_or(2);
    let base = m.create_dir(root, b"stress", 0o755, 0, 0).expect("mkdir /stress");
    // A created directory must be readable before any later operation uses it
    // as a parent. This isolates a bad newly-written inode checksum from the
    // later allocator, directory-link, and batching paths.
    let base_inode = m.read_inode(base)
        .unwrap_or_else(|e| panic!("new /stress inode {base} is unreadable -> {e:?}"));
    assert_eq!(m.lookup_in_dir(&base_inode, b"missing").unwrap_err(), ext4::MountError::NotFound,
        "new /stress directory must have a valid checksum before it becomes a parent");
    let group = (base - 1) / m.sb.inodes_per_group;
    let gd = m.group_desc(group).expect("new directory group descriptor");
    let bitmap = m.read_meta_byte_range(gd.inode_bitmap * m.sb.block_size as u64, m.sb.block_size as usize)
        .expect("new directory inode bitmap");
    let dsize = ext4::gdt::desc_size_for(&m.sb) as usize;
    let gdt = m.read_meta_byte_range(m.gdt_byte_offset(), (group as usize + 1) * dsize)
        .expect("new directory group descriptor bytes");
    let slot = &gdt[group as usize * dsize..(group as usize + 1) * dsize];
    assert!(ext4::csum::verify_inode_bitmap_csum(&m.sb, slot, &bitmap),
        "new directory allocation must leave its inode bitmap checksum valid");
    m.begin_batch();
    let mut dirs: alloc::vec::Vec<u32> = alloc::vec![base];
    let mut made = 0usize;
    let mut ops = 0usize;
    for round in 0..5 {
        // Pick a parent (round-robins across the growing dir set).
        let parent = dirs[round % dirs.len().max(1)];
        for d in 0..3 {
            let name = alloc::format!("d_{round:02}_{d:02}");
            let ino = m.create_dir(parent, name.as_bytes(), 0o755, 0, 0)
                .unwrap_or_else(|error| panic!("stress mkdir {name}: {error:?}"));
            dirs.push(ino); made += 1; ops += 1;
            let dino = *dirs.last().unwrap();
            for f in 0..10 {
                let fname = alloc::format!("f_{f:02}.dat");
                m.create_file(dino, fname.as_bytes(), 0o644, 0, 0)
                    .unwrap_or_else(|error| panic!("stress create {fname}: {error:?}"));
                ops += 1;
            }
            m.create_symlink(dino, b"sl", b"../..", 0, 0).expect("fast symlink");
            let long = alloc::format!("/very/deep/{}/x", "seg/".repeat(16));
            m.create_symlink(dino, b"ln", long.as_bytes(), 0, 0).expect("slow symlink");
        }
        // Every few rounds, delete some files to churn the bitmaps.
        if round % 5 == 4 {
            if let Some(&victim_dir) = dirs.get(dirs.len().saturating_sub(3)) {
                for f in 0..10 {
                    let fname = alloc::format!("f_{f:02}.dat");
                    match m.unlink(victim_dir, fname.as_bytes()) {
                        // No VFS above this raw-`Mount` driver, so the test is
                        // the last reference and runs the eviction itself.
                        Ok(out) => if out.orphaned() { let _ = m.free_orphan_inode(out.ino); },
                        Err(ext4::MountError::NotFound) => {}
                        Err(e) => panic!("stress unlink {fname} -> {e:?}"),
                    }
                }
            }
        }
        // Periodic durability trigger (jbd2 commit), like fsync during boot.
        if round % 8 == 7 { m.commit_batch().unwrap_or_else(|e| panic!("commit_batch round {round} -> {e:?}")); }
    }
    assert_eq!((made, ops), (15, 165));

    // THE boot op, now against the churned fs: mkdir /var/log/journal/<id>.
    m.create_dir(journal, MACHINE_ID.as_bytes(), 0o755, 0, 0)
        .expect("journal machine directory after churn");
    m.commit_batch().expect("final commit_batch");

    // Integrity: remount and confirm the tree is walkable (no corruption).
    drop(m);
    let m2 = ext4::Mount::open(disk).expect("remount after stress");
    m2.lookup_path(b"/stress").unwrap_or_else(|e| panic!("REPRO: /stress lost/corrupt after remount: {e:?}"));
    m2.lookup_path(alloc::format!("/var/log/journal/{MACHINE_ID}").as_bytes())
        .expect("journal machine directory persisted");
}

/// Drive the boot's ACTUAL VFS path — `RootfsState::mkdir_at`/`write_file`/
/// `symlink_at`/`rename_at`/`unlink_at` over the framecache-backed Ext4Mount —
/// against the real rootfs, mirroring journald+tmpfiles+udev's mixed workload
/// (mkdir the journal tree, write files into it, rename, unlink), then reopen
/// and verify. This is the layer above raw Mount that the boot uses; a
/// framecache/VFS-path bug that the low-level API can't see surfaces here.
#[test]
fn real_rootfs_vfs_path_journald_workload() {
    let (disk, m, sb) = open_vfs(0xE471_0DB2);
    {
        let st = m.state();
        let jdir = prepare_vfs_journal(st);
        for sub in ["a", "b", "c"] { ensure_vfs_dir(st, alloc::format!("{jdir}/{sub}").as_bytes()); }
        st.symlink_at(b"a", alloc::format!("{jdir}/cur").as_bytes()).expect("create journal symlink");
        st.rename_at(alloc::format!("{jdir}/a").as_bytes(), alloc::format!("{jdir}/a2").as_bytes())
            .expect("rename journal directory");
        st.unlink_at(alloc::format!("{jdir}/cur").as_bytes()).expect("unlink journal symlink");

        let dir = st.lookup_inode_any(jdir.as_bytes()).expect("journal directory inode");
        let inode = dir.create_child("system.journal", 0o640, &vfs::CreateCtx::root())
            .expect("create journal file");
        let payload = b"bounded journal payload";
        assert_eq!(inode.write(0, payload), Ok(payload.len()));
        inode.i_mapping().expect("journal mapping").writeback().expect("journal writeback");
        assert_eq!(st.read_file(alloc::format!("{jdir}/system.journal").as_bytes()).as_deref(), Some(payload.as_slice()));
        sb.sync_fs(true).expect("sync VFS workload");
    }
    drop(sb);
    drop(m);
    let remount = ext4::Mount::open(disk).expect("remount VFS workload image");
    remount.lookup_path(alloc::format!("/var/log/journal/{MACHINE_ID}/a2").as_bytes()).expect("renamed directory persisted");
    remount.lookup_path(alloc::format!("/var/log/journal/{MACHINE_ID}/system.journal").as_bytes()).expect("journal file persisted");
}

/// Keep the VFS symlink walk separate from raw ext4 lookup. Relative and
/// absolute systemd-style links resolve to one target inode.
#[test]
fn real_rootfs_systemd_symlink_walk() {
    let (_disk, m, _sb) = open_vfs(0xE471_0DB3);
    let st = m.state();
    for path in [b"/usr".as_slice(), b"/usr/lib", b"/usr/lib/systemd", b"/usr/lib/systemd/system",
        b"/etc", b"/etc/systemd", b"/etc/systemd/system"] { ensure_vfs_dir(st, path); }
    let system = st.lookup_inode_any(b"/usr/lib/systemd/system").expect("systemd directory");
    let target = system.create_child("multi-user.target", 0o644, &vfs::CreateCtx::root()).expect("systemd target");
    st.symlink_at(b"multi-user.target", b"/usr/lib/systemd/system/default.target").expect("relative systemd link");
    st.symlink_at(b"/usr/lib/systemd/system/multi-user.target", b"/etc/systemd/system/default.target")
        .expect("absolute systemd link");
    let root_inode = vfs::fs::FileSystem::root(&*m).expect("root inode");
    let root = vfs::Dentry::new_root(Arc::clone(&root_inode));
    for path in ["/etc/systemd/system/default.target", "/usr/lib/systemd/system/default.target"] {
        let (inode, _) = vfs::path_lookup(root.clone(), root.clone(), path, vfs::LookupFlags::default())
            .unwrap_or_else(|error| panic!("VFS symlink walk {path}: {error:?}"));
        assert_eq!(inode.ino(), target.ino());
    }
}

#[test]
fn real_run_udev_mkdir() {
    let (disk, m) = open_raw();
    let root = m.lookup_path(b"/").expect("root inode");
    let run = ensure_raw_dir(&m, b"/run", root, b"run");
    let udev = m.create_dir(run, b"udev", 0o755, 0, 0).expect("mkdir /run/udev");
    m.commit_batch().expect("checkpoint udev mkdir");
    drop(m);
    let remount = ext4::Mount::open(disk).expect("remount udev image");
    assert_eq!(remount.lookup_path(b"/run/udev"), Ok(udev));
}

#[test]
fn real_hwdb_tmpfile_publish() {
    let (disk, m, sb) = open_vfs(0xE471_0DB0);
    let payload = alloc::vec![0x48; 64 * 1024];
    {
        let st = m.state();
        ensure_vfs_dir(st, b"/etc");
        ensure_vfs_dir(st, b"/etc/udev");
        let udev = st.lookup_inode_any(b"/etc/udev").expect("lookup /etc/udev");
        let old = udev.create_child("hwdb.bin", 0o444, &vfs::CreateCtx::root()).expect("create old hwdb");
        let tmp = udev.tmpfile(0o640, &vfs::CreateCtx::root()).expect("create hwdb tmpfile");
        tmp.set_state(vfs::I_LINKABLE, 0);
        let mut newer = alloc::vec::Vec::new();
        for _ in 0..8 { newer.push(udev.tmpfile(0o600, &vfs::CreateCtx::root()).expect("create newer orphan")); }
        tmp.setattr(&vfs::IDENTITY, &vfs::Iattr {
            valid: vfs::ATTR_MODE,
            mode: 0o444,
            ..Default::default()
        }).expect("chmod anonymous hwdb");
        let dentry = vfs::Dentry::new(None, String::from("(hwdb)"), Arc::clone(&tmp));
        let file = vfs::File::new(Arc::clone(&tmp), dentry, vfs::OpenFlags::O_WRONLY);
        assert_eq!(file.write(&payload).expect("buffer hwdb payload"), payload.len());
        tmp.i_mapping().expect("hwdb mapping").writeback().expect("write back hwdb payload");
        sb.sync_fs(true).expect("sync hwdb payload");

        assert_eq!(tmp.nlink(), 0, "anonymous hwdb starts unlinked");
        assert_eq!(udev.link_child(&tmp, "hwdb.bin", &vfs::CreateCtx::root()), Err(vfs::VfsError::Eexist));
        udev.link_child(&tmp, ".#hwdb.tmp", &vfs::CreateCtx::root()).expect("link temporary hwdb name");
        udev.rename_child(".#hwdb.tmp", &udev, "hwdb.bin", 0, &vfs::CreateCtx::root()).expect("replace hwdb.bin");
        assert_eq!(old.nlink(), 0);
        assert_eq!(udev.lookup("hwdb.bin").expect("published hwdb").ino(), tmp.ino());
        drop(newer);
        drop(file);
        sb.sync_fs(true).expect("sync published hwdb");
    }
    m.state().mount.commit_batch().expect("checkpoint published hwdb");
    drop(sb);
    drop(m);
    let remount = ext4::rootfs::Ext4Mount::open(disk).expect("remount hwdb image");
    let fs: Arc<dyn vfs::fs::FileSystem> = remount.clone();
    let root = fs.root();
    let _remount_sb = common::realize_sb(fs, root, 0xE471_0DB4, String::from("ext4"));
    let st = remount.state();
    st.mount.lookup_path(b"/etc").expect("/etc persisted");
    st.mount.lookup_path(b"/etc/udev").expect("/etc/udev persisted");
    let ino = st.mount.lookup_path(b"/etc/udev/hwdb.bin").expect("published hwdb entry persisted");
    let node = st.mount.read_inode(ino).expect("published hwdb inode");
    assert!(node.is_reg(), "published inode mode={:#o}", node.mode);
    assert_eq!(node.links_count, 1, "published inode must leave the orphan lifecycle");
    assert_eq!(node.size, payload.len() as u64);
    let actual = st.read_full_file(ino).expect("read published hwdb from durable extents");
    assert_eq!(actual.len(), payload.len());
    assert!(actual.iter().all(|&byte| byte == 0x48));
    let via_vfs = st.read_file(b"/etc/udev/hwdb.bin").expect("buffered remount read");
    assert_eq!(via_vfs.len(), payload.len());
    assert!(via_vfs.iter().all(|&byte| byte == 0x48));
}
