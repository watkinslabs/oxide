//! B232 repro: read a small .so fully through the ext4 mount path and
//! compare to the on-disk file. Targets the live-gnome 8 GB root image.
//! Skips (passes) if the image is absent so CI stays green.

extern crate alloc;
mod common;
use alloc::sync::Arc;
use std::cell::RefCell;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use block::{BlockDevice, BlockRequest, BlockOp, KResult, MemDisk};
use sync::TaskList;

const IMG: &str = "/home/nd/oxide/oxide-images/output/live-gnome-x86_64-root.img";
const LIB: &str = "/home/nd/oxide/oxide-images/work/root-live-gnome-x86_64/usr/lib64/libcap-ng.so.0.0.0";
const SECTOR: u32 = 512;

struct FileDisk { f: RefCell<File>, cap: u64 }
unsafe impl Send for FileDisk {}
unsafe impl Sync for FileDisk {}

impl BlockDevice for FileDisk {
    fn block_size(&self) -> u32 { SECTOR }
    fn capacity_blocks(&self) -> u64 { self.cap }
    fn submit_sync(&self, req: &mut BlockRequest) -> KResult<()> {
        match req.op {
            BlockOp::Read => {
                let off = req.start_block * SECTOR as u64;
                let len = (req.len_blocks * SECTOR) as usize;
                if req.buffer.len() < len { req.buffer.resize(len, 0); }
                let mut f = self.f.borrow_mut();
                f.seek(SeekFrom::Start(off)).unwrap();
                f.read_exact(&mut req.buffer[..len]).unwrap();
                Ok(())
            }
            _ => Ok(()),
        }
    }
    fn flush(&self) -> KResult<()> { Ok(()) }
}

fn read_full(m: &ext4::Mount, ino: u32) -> Vec<u8> {
    let inode = m.read_inode(ino).expect("read_inode");
    let bs = m.sb.block_size as usize;
    let total = inode.size as usize;
    let n_blocks = (total + bs - 1) / bs;
    let mut out = Vec::with_capacity(total);
    for k in 0..n_blocks {
        let blk = match m.read_file_block(&inode, k as u32) {
            Ok(b) => b,
            Err(ext4::MountError::NotFound) => std::vec![0u8; bs],
            Err(e) => panic!("read_file_block {k}: {:?}", e),
        };
        let take = std::cmp::min(bs, total - out.len());
        out.extend_from_slice(&blk[..take]);
    }
    out
}

fn check_one(m: &ext4::Mount, path: &str, disk_path: &str) {
    let ino = m.lookup_path(path.as_bytes()).expect("lookup lib");
    let got = read_full(m, ino);
    let mut want = Vec::new();
    File::open(disk_path).unwrap().read_to_end(&mut want).unwrap();
    eprintln!("[{path}] size: fs={} disk={}", got.len(), want.len());
    assert_eq!(got.len(), want.len(), "size mismatch {path}");
    let mut first = None;
    for i in 0..got.len() { if got[i] != want[i] { first = Some(i); break; } }
    if let Some(i) = first {
        let page = i & !0xfff;
        eprintln!("FIRST DIVERGENCE {path} at 0x{:x} (page 0x{:x}): fs=0x{:02x} disk=0x{:02x}",
            i, page, got[i], want[i]);
        for j in (page..(page + 0x1000).min(got.len())).step_by(16) {
            let a = &got[j..(j + 16).min(got.len())];
            let b = &want[j..(j + 16).min(want.len())];
            if a != b { eprintln!("  0x{:04x} fs={:02x?}", j, a); eprintln!("         disk={:02x?}", b); }
        }
        panic!("content mismatch {path} at 0x{:x}", i);
    }
    eprintln!("MATCH: {path} read through ext4 == on-disk");
}

/// Read each system dconf GVariant database through the same rootfs inode
/// frame store used by a private `mmap(2)` fault.  The large live image is an
/// opt-in fixture, so normal CI remains independent of a locally composed
/// Fedora root.
#[test]
fn configured_root_dconf_databases_read_through_framecache() {
    let Some(path) = std::env::var_os("OXIDE_ROOTFS_IMG") else {
        eprintln!("SKIP: set OXIDE_ROOTFS_IMG to a Fedora root image");
        return;
    };
    let file = File::open(&path).expect("open configured root image");
    let cap = file.metadata().expect("stat configured root image").len() / SECTOR as u64;
    let disk: Arc<dyn BlockDevice> = Arc::new(FileDisk { f: RefCell::new(file), cap });
    common::boot_hosted_pmm();
    let mount = ext4::rootfs::Ext4Mount::open(disk).expect("mount configured root image");
    let fs: Arc<dyn vfs::fs::FileSystem> = mount.clone();
    let root = fs.root();
    let _sb = common::realize_sb(fs, root, 0xDC0F_0001, alloc::string::String::from("ext4"));

    for path in [b"/etc/dconf/db/local".as_slice(), b"/etc/dconf/db/site", b"/etc/dconf/db/distro"] {
        let inode = mount.state().lookup_inode_any(path).expect("resolve dconf database");
        let mapping = inode.i_mapping().expect("dconf inode frame mapping");
        let mut got = alloc::vec![0u8; inode.size() as usize];
        let n = mapping.read_at(0, &mut got).expect("frame-cache dconf read");
        assert_eq!(n, got.len(), "short frame-cache read for {}", core::str::from_utf8(path).unwrap());
        assert!(got.starts_with(b"GVariant"), "{} did not retain its GVariant header", core::str::from_utf8(path).unwrap());
    }
}

/// The ext4 address space must execute a readahead hint against the real
/// backing image, not only expose the generic VFS method. Hosted execution
/// runs the queued job inline, which makes the resulting resident pages
/// observable without a long guest boot.
#[test]
fn configured_root_regular_file_readahead_populates_frames() {
    let Some(path) = std::env::var_os("OXIDE_ROOTFS_IMG") else {
        eprintln!("SKIP: set OXIDE_ROOTFS_IMG to a Fedora root image");
        return;
    };
    let file = File::open(&path).expect("open configured root image");
    let cap = file.metadata().expect("stat configured root image").len() / SECTOR as u64;
    let disk: Arc<dyn BlockDevice> = Arc::new(FileDisk { f: RefCell::new(file), cap });
    common::boot_hosted_pmm();
    let mount = ext4::rootfs::Ext4Mount::open(disk).expect("mount configured root image");
    let inode = mount.state().lookup_inode_any(b"/usr/lib/systemd/systemd")
        .expect("resolve a regular systemd file");
    let mapping = inode.i_mapping().expect("systemd inode frame mapping");
    mapping.readahead(0, 16);
    assert!(mapping.mincore_page(0), "readahead must populate the first file page");
    assert!(mapping.mincore_page(4096), "readahead must populate a later file page");
}

/// A dconf database write must travel through the regular-file frame store,
/// reach ext4 writeback and survive a remount of the same medium. This is the
/// live mutable-database boundary that the read-only dconf test cannot cover.
#[test]
fn configured_root_dconf_write_survives_remount() {
    let Some(path) = std::env::var_os("OXIDE_ROOTFS_IMG") else {
        eprintln!("SKIP: set OXIDE_ROOTFS_IMG to a Fedora root image");
        return;
    };
    let bytes = std::fs::read(&path).expect("read configured root image");
    let cap = bytes.len() as u64 / SECTOR as u64;
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
        buffer: bytes, ..Default::default()
    };
    disk.submit_sync(&mut req).expect("seed writable root image");
    common::boot_hosted_pmm();
    let mount = ext4::rootfs::Ext4Mount::open(disk.clone()).expect("mount configured root image");
    let state = mount.state();
    let path = b"/etc/dconf/db/local";
    let inode = state.lookup_inode_any(path).expect("resolve dconf database");
    let before = state.read_file(path).expect("read dconf database");
    assert!(!before.is_empty(), "dconf database must contain data");
    let dentry = vfs::Dentry::new(None, String::from("local"), Arc::clone(&inode));
    let file = vfs::File::new(Arc::clone(&inode), dentry, vfs::OpenFlags::O_WRONLY);
    let changed = before[0] ^ 0x01;
    assert_eq!(file.write(&[changed]).expect("write dconf database"), 1);

    let new_path = b"/etc/dconf/db/oxide-ext4-test";
    let new_inode = state.create_at(new_path, 0o644).expect("allocate dconf database");
    let new_name = String::from("oxide-ext4-test");
    let new_dentry = vfs::Dentry::new(None, new_name, Arc::clone(&new_inode));
    let new_file = vfs::File::new(Arc::clone(&new_inode), new_dentry, vfs::OpenFlags::O_WRONLY);
    let payload = b"GVariant\0oxide-ext4";
    assert_eq!(new_file.write(payload).expect("write allocated dconf database"), payload.len());
    inode.i_mapping().expect("existing dconf mapping").writeback().expect("write dconf database");
    new_inode.i_mapping().expect("new dconf mapping").writeback().expect("write new database");
    state.mount.commit_batch().expect("commit dconf databases");
    drop(file);
    drop(new_file);
    drop(mount);

    let remount = ext4::rootfs::Ext4Mount::open(disk).expect("remount configured root image");
    let after = remount.state().read_file(path).expect("read dconf after remount");
    assert_eq!(after.len(), before.len(), "dconf size changed across remount");
    assert_eq!(after[0], changed, "dconf write did not survive remount");
    assert_eq!(remount.state().read_file(new_path).as_deref(), Some(&payload[..]),
        "allocated dconf database did not survive remount");
}

#[test]
fn livegnome_failing_libs_match_disk() {
    let f = match File::open(IMG) { Ok(f) => f, Err(_) => { eprintln!("SKIP: no image"); return; } };
    let len = f.metadata().unwrap().len();
    let disk: Arc<dyn BlockDevice> = Arc::new(FileDisk { f: RefCell::new(f), cap: len / SECTOR as u64 });
    let m = ext4::Mount::open(disk).expect("mount");
    let base = "/home/nd/oxide/oxide-images/work/root-live-gnome-x86_64";
    let _ = LIB;
    check_one(&m, "/usr/lib64/libcap-ng.so.0.0.0", &format!("{base}/usr/lib64/libcap-ng.so.0.0.0"));
    check_one(&m, "/usr/lib64/libaudit.so.1.0.0",  &format!("{base}/usr/lib64/libaudit.so.1.0.0"));
    check_one(&m, "/usr/lib64/libpcre2-8.so.0.14.0", &format!("{base}/usr/lib64/libpcre2-8.so.0.14.0"));
}
