//! Ext4 `RWF_ATOMIC` capability, admission and complete-publication proof.

extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use block::{BlockDevice, BlockError, BlockOp, BlockRequest, MemDisk, QueueLimits};
use sync::TaskList;
use vfs::fs::FileSystem;
use vfs::{Dentry, File, Fmode, OpenFlags, VfsError, WriteIocb};

const IMAGE: &[u8] = include_bytes!("mini.img");
const SECTOR: u32 = 512;

struct AtomicDisk {
    inner: Arc<MemDisk<TaskList>>,
    atomic_max: u32,
    atomic_calls: AtomicU32,
    fail_atomic: AtomicBool,
    cut_after_atomic: AtomicBool,
    powered_off: AtomicBool,
}

impl AtomicDisk {
    fn seeded() -> Arc<Self> {
        let cap = IMAGE.len() as u64 / u64::from(SECTOR);
        let inner = MemDisk::new(SECTOR, cap);
        inner.submit_sync(&mut BlockRequest::new_write(0, cap as u32, IMAGE.to_vec())).unwrap();
        Arc::new(Self { inner, atomic_max: 4096, atomic_calls: AtomicU32::new(0), fail_atomic: AtomicBool::new(false),
            cut_after_atomic: AtomicBool::new(false), powered_off: AtomicBool::new(false) })
    }

    fn from_image(image: &[u8]) -> Arc<Self> {
        Self::from_image_with_max(image, 4096)
    }

    fn from_image_with_max(image: &[u8], atomic_max: u32) -> Arc<Self> {
        let cap = image.len() as u64 / u64::from(SECTOR);
        let inner = MemDisk::new(SECTOR, cap);
        inner.submit_sync(&mut BlockRequest::new_write(0, cap as u32, image.to_vec())).unwrap();
        Arc::new(Self { inner, atomic_max, atomic_calls: AtomicU32::new(0), fail_atomic: AtomicBool::new(false),
            cut_after_atomic: AtomicBool::new(false), powered_off: AtomicBool::new(false) })
    }

    fn snapshot(&self) -> alloc::vec::Vec<u8> {
        let mut read = BlockRequest::new_read(0, self.inner.capacity_blocks() as u32, SECTOR);
        self.inner.submit_sync(&mut read).unwrap();
        read.buffer
    }
}

impl BlockDevice for AtomicDisk {
    fn block_size(&self) -> u32 { SECTOR }
    fn queue_limits(&self) -> Result<QueueLimits, BlockError> {
        QueueLimits::for_logical_block_size(SECTOR)?.with_atomic_writes(SECTOR, self.atomic_max, 0)
    }
    fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
    fn submit_sync(&self, request: &mut BlockRequest) -> Result<(), BlockError> {
        if self.powered_off.load(Ordering::Acquire) {
            return if request.op == BlockOp::Read { self.inner.submit_sync(request) } else { Ok(()) };
        }
        if request.atomic {
            self.atomic_calls.fetch_add(1, Ordering::AcqRel);
            if request.op != BlockOp::Write { return Err(BlockError::Einval); }
            if self.fail_atomic.swap(false, Ordering::AcqRel) { return Err(BlockError::Eio); }
            self.inner.submit_sync(request)?;
            if self.cut_after_atomic.swap(false, Ordering::AcqRel) {
                self.powered_off.store(true, Ordering::Release);
            }
            return Ok(());
        }
        self.inner.submit_sync(request)
    }
    fn flush(&self) -> Result<(), BlockError> {
        if self.powered_off.load(Ordering::Acquire) { Ok(()) } else { self.inner.flush() }
    }
}

fn mounted(disk: Arc<AtomicDisk>) -> (Arc<ext4::rootfs::Ext4Mount>, Arc<vfs::SuperBlock>, vfs::FileRef, usize) {
    common::boot_hosted_pmm();
    let dev: Arc<dyn BlockDevice> = disk;
    let m = ext4::rootfs::Ext4Mount::open(dev).expect("open atomic ext4");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb(fs, root, 0xA704, String::from("ext4"));
    let st = m.state();
    let root = st.lookup_path(b"/").expect("root");
    let ino = st.mount.create_file(root, b"atomic.bin", 0o644, 0, 0).expect("create");
    let bs = st.mount.sb.block_size as usize;
    st.mount.write_at(ino, 0, &alloc::vec![0x11; bs]).expect("seed extent");
    st.mount.commit_batch().expect("publish atomic test fixture");
    let held = st.wrap_file(ino).expect("wrap file");
    let inode = held.inode().clone();
    let file = File::new(inode.clone(), Dentry::new_root(inode),
        OpenFlags::O_RDWR | OpenFlags::O_DIRECT);
    (m, sb, file, bs)
}

#[test]
fn capability_and_atomic_overwrite_share_queue_and_extent_owners() {
    let disk = AtomicDisk::seeded();
    let (_m, _sb, file, bs) = mounted(disk.clone());
    assert!(file.f_mode().contains(Fmode::CAN_ATOMIC_WRITE));
    let st = file.inode().getattr_mask(&vfs::idmap::Idmap::identity(),
        vfs::getattr::STATX_WRITE_ATOMIC, 0);
    assert_eq!((st.atomic_write_unit_min, st.atomic_write_unit_max,
        st.atomic_write_segments_max), (bs as u32, bs as u32, 1));
    assert_ne!(st.attributes & vfs::getattr::STATX_ATTR_WRITE_ATOMIC, 0);

    let new = alloc::vec![0x5a; bs];
    assert_eq!(file.pwrite_iocb(&new, 0, WriteIocb { atomic: true,
        ..WriteIocb::default() }), Ok(bs));
    assert_eq!(disk.atomic_calls.load(Ordering::Acquire), 1);
    let mut got = alloc::vec![0; bs];
    assert_eq!(file.pread(&mut got, 0), Ok(bs));
    assert_eq!(got, new);
}

#[test]
fn invalid_shapes_and_device_failure_never_partially_publish() {
    let disk = AtomicDisk::seeded();
    let (_m, _sb, file, bs) = mounted(disk.clone());
    let atomic = WriteIocb { atomic: true, ..WriteIocb::default() };
    assert_eq!(file.pwrite_iocb(&alloc::vec![0x22; bs / 2], 0, atomic), Err(VfsError::Einval));
    assert_eq!(file.pwrite_iocb(&alloc::vec![0x22; bs], (bs / 2) as i64, atomic), Err(VfsError::Einval));
    let buffered = File::new(file.inode().clone(), Dentry::new_root(file.inode().clone()), OpenFlags::O_RDWR);
    assert_eq!(buffered.pwrite_iocb(&alloc::vec![0x22; bs], 0, atomic), Err(VfsError::Eopnotsupp));

    disk.fail_atomic.store(true, Ordering::Release);
    assert_eq!(file.pwrite_iocb(&alloc::vec![0x77; bs], 0, atomic), Err(VfsError::Eio));
    let mut got = alloc::vec![0; bs];
    assert_eq!(file.pread(&mut got, 0), Ok(bs));
    assert_eq!(got, alloc::vec![0x11; bs], "failed atomic request retains the complete old range");
    let failed_image = disk.snapshot();
    let recovered = ext4::Mount::open(AtomicDisk::from_image(&failed_image)).unwrap();
    let ino = recovered.lookup_path(b"/atomic.bin").unwrap();
    assert_eq!(&recovered.read_file_block(&recovered.read_inode(ino).unwrap(), 0).unwrap()[..bs],
        &alloc::vec![0x11; bs]);
    assert_eq!(common::fsck::e2fsck_clean(&failed_image), Some(true));
}

#[test]
fn unsupported_queue_reports_known_zero_atomic_capability() {
    common::boot_hosted_pmm();
    let cap = IMAGE.len() as u64 / u64::from(SECTOR);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    disk.submit_sync(&mut BlockRequest::new_write(0, cap as u32, IMAGE.to_vec())).unwrap();
    let dev: Arc<dyn BlockDevice> = disk;
    let m = ext4::rootfs::Ext4Mount::open(dev).unwrap();
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let _sb = common::realize_sb(fs, root, 0xA707, String::from("ext4"));
    let st = m.state();
    let root = st.lookup_path(b"/").unwrap();
    let ino = st.mount.create_file(root, b"no-atomic.bin", 0o644, 0, 0).unwrap();
    let held = st.wrap_file(ino).unwrap();
    let inode = held.inode().clone();
    let file = File::new(inode.clone(), Dentry::new_root(inode), OpenFlags::O_RDWR);
    assert!(!file.f_mode().contains(Fmode::CAN_ATOMIC_WRITE));
    let stat = file.inode().getattr_mask(&vfs::idmap::Idmap::identity(),
        vfs::getattr::STATX_WRITE_ATOMIC, 0);
    assert_ne!(stat.result_mask & vfs::getattr::STATX_WRITE_ATOMIC, 0);
    assert_ne!(stat.attributes_mask & vfs::getattr::STATX_ATTR_WRITE_ATOMIC, 0);
    assert_eq!(stat.attributes & vfs::getattr::STATX_ATTR_WRITE_ATOMIC, 0);
    assert_eq!((stat.atomic_write_unit_min, stat.atomic_write_unit_max,
        stat.atomic_write_segments_max, stat.atomic_write_unit_max_opt), (0, 0, 0, 0));
}

#[test]
fn overlapping_atomic_and_ordinary_direct_writes_serialize() {
    let disk = AtomicDisk::seeded();
    let (_m, _sb, file, bs) = mounted(disk);
    for round in 0..32u8 {
        let gate = Arc::new(std::sync::Barrier::new(3));
        let atomic_file = file.clone();
        let ordinary_file = file.clone();
        let atomic_gate = gate.clone();
        let ordinary_gate = gate.clone();
        let a = alloc::vec![round.wrapping_add(0x20); bs];
        let b = alloc::vec![round.wrapping_add(0x80); bs];
        std::thread::scope(|scope| {
            let atomic = scope.spawn(|| {
                atomic_gate.wait();
                atomic_file.pwrite_iocb(&a, 0,
                    WriteIocb { atomic: true, ..WriteIocb::default() })
            });
            let ordinary = scope.spawn(|| {
                ordinary_gate.wait();
                ordinary_file.pwrite_iocb(&b, 0, WriteIocb::default())
            });
            gate.wait();
            assert_eq!(atomic.join().unwrap(), Ok(bs));
            assert_eq!(ordinary.join().unwrap(), Ok(bs));
        });
        let mut got = alloc::vec![0; bs];
        assert_eq!(file.pread(&mut got, 0), Ok(bs));
        assert!(got == a || got == b, "overlapping writers exposed a mixed block");
    }
}

#[test]
fn atomic_write_allocates_a_hole_and_publishes_eof() {
    let disk = AtomicDisk::seeded();
    common::boot_hosted_pmm();
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let m = ext4::rootfs::Ext4Mount::open(dev).expect("open atomic ext4");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let _sb = common::realize_sb(fs, root, 0xA705, String::from("ext4"));
    let st = m.state();
    let root = st.lookup_path(b"/").unwrap();
    let ino = st.mount.create_file(root, b"atomic-new.bin", 0o644, 0, 0).unwrap();
    let held = st.wrap_file(ino).unwrap();
    let inode = held.inode().clone();
    let file = File::new(inode.clone(), Dentry::new_root(inode),
        OpenFlags::O_RDWR | OpenFlags::O_DIRECT);
    let bs = st.mount.sb.block_size as usize;
    let payload = alloc::vec![0x9c; bs];
    assert_eq!(file.pwrite_iocb(&payload, 0,
        WriteIocb { atomic: true, ..WriteIocb::default() }), Ok(bs));
    assert_eq!(file.inode().size(), bs as u64);
    let mut got = alloc::vec![0; bs];
    assert_eq!(file.pread(&mut got, 0), Ok(bs));
    assert_eq!(got, payload);
}

#[test]
fn power_cut_after_device_atomic_preserves_the_published_filesystem_state() {
    let disk = AtomicDisk::seeded();
    let (m, sb, file, bs) = mounted(disk.clone());
    disk.cut_after_atomic.store(true, Ordering::Release);
    assert_eq!(file.pwrite_iocb(&alloc::vec![0x6d; bs], 0,
        WriteIocb { atomic: true, ..WriteIocb::default() }), Ok(bs));
    assert!(disk.powered_off.load(Ordering::Acquire));
    let image = disk.snapshot();
    drop(file);
    drop(sb);
    drop(m);

    let recovered_disk = AtomicDisk::from_image(&image);
    let recovered = ext4::Mount::open(recovered_disk).expect("reopen atomic overwrite");
    let ino = recovered.lookup_path(b"/atomic.bin").expect("atomic file after reopen");
    let raw = recovered.read_inode(ino).unwrap();
    assert_eq!(&recovered.read_file_block(&raw, 0).unwrap()[..bs], &alloc::vec![0x6d; bs]);
    assert_eq!(common::fsck::e2fsck_clean(&image), Some(true));
}

#[test]
fn power_cut_before_unwritten_conversion_does_not_publish_new_eof() {
    let disk = AtomicDisk::seeded();
    common::boot_hosted_pmm();
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let m = ext4::rootfs::Ext4Mount::open(dev).expect("open atomic ext4");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb(fs, root, 0xA706, String::from("ext4"));
    let st = m.state();
    let root = st.lookup_path(b"/").unwrap();
    let ino = st.mount.create_file(root, b"atomic-cut.bin", 0o644, 0, 0).unwrap();
    st.mount.commit_batch().expect("publish empty atomic test file");
    let held = st.wrap_file(ino).unwrap();
    let inode = held.inode().clone();
    let file = File::new(inode.clone(), Dentry::new_root(inode),
        OpenFlags::O_RDWR | OpenFlags::O_DIRECT);
    let bs = st.mount.sb.block_size as usize;
    disk.cut_after_atomic.store(true, Ordering::Release);
    assert_eq!(file.pwrite_iocb(&alloc::vec![0xa7; bs], 0,
        WriteIocb { atomic: true, ..WriteIocb::default() }), Ok(bs));
    assert!(disk.powered_off.load(Ordering::Acquire));
    let image = disk.snapshot();
    drop(file);
    drop(sb);
    drop(m);

    let recovered_disk = AtomicDisk::from_image(&image);
    let recovered = ext4::Mount::open(recovered_disk).expect("reopen cut atomic allocation");
    let ino = recovered.lookup_path(b"/atomic-cut.bin").expect("created file is durable");
    assert_eq!(recovered.read_inode(ino).unwrap().size, 0,
        "unpublished conversion and EOF remain invisible after recovery");
    assert_eq!(common::fsck::e2fsck_clean(&image), Some(true));
}

#[test]
fn stock_bigalloc_cluster_is_one_atomic_request_and_reopens_cleanly() {
    use std::io::Read;
    use std::process::Command;

    let mut path = std::env::temp_dir();
    path.push(std::format!("oxide-atomic-bigalloc-{}.img", std::process::id()));
    let _ = std::fs::remove_file(&path);
    std::fs::File::create_new(&path).unwrap().set_len(16 * 1024 * 1024).unwrap();
    let made = Command::new("mke2fs").args([
        "-q", "-F", "-t", "ext4", "-b", "4096", "-C", "16384", "-g", "4096",
        "-N", "256", "-I", "256", "-m", "0", "-O",
        "none,extent,64bit,filetype,bigalloc,metadata_csum,has_journal", "-E",
        "lazy_itable_init=0,lazy_journal_init=0",
    ]).arg(&path).output().expect("mke2fs required for atomic BIGALLOC proof");
    assert!(made.status.success(), "mke2fs: {}", String::from_utf8_lossy(&made.stderr));
    let mut image = alloc::vec::Vec::new();
    std::fs::File::open(&path).unwrap().read_to_end(&mut image).unwrap();
    let _ = std::fs::remove_file(&path);

    let disk = AtomicDisk::from_image_with_max(&image, 16384);
    common::boot_hosted_pmm();
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let m = ext4::rootfs::Ext4Mount::open(dev).unwrap();
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb(fs, root, 0xA708, String::from("ext4"));
    let st = m.state();
    assert_eq!(st.mount.sb.cluster_size, 16384);
    let root = st.lookup_path(b"/").unwrap();
    let ino = st.mount.create_file(root, b"atomic-cluster.bin", 0o644, 0, 0).unwrap();
    st.mount.commit_batch().unwrap();
    let held = st.wrap_file(ino).unwrap();
    let inode = held.inode().clone();
    let file = File::new(inode.clone(), Dentry::new_root(inode),
        OpenFlags::O_RDWR | OpenFlags::O_DIRECT);
    let payload = alloc::vec![0x3c; 16384];
    assert_eq!(file.pwrite_iocb(&payload, 0,
        WriteIocb { atomic: true, ..WriteIocb::default() }), Ok(payload.len()));
    assert_eq!(disk.atomic_calls.load(Ordering::Acquire), 1);
    st.mount.commit_batch().expect("synchronize atomic conversion and EOF");
    let final_image = disk.snapshot();
    drop(file);
    drop(sb);
    drop(m);

    let recovered_disk = AtomicDisk::from_image_with_max(&final_image, 16384);
    let recovered = ext4::Mount::open(recovered_disk).unwrap();
    let ino = recovered.lookup_path(b"/atomic-cluster.bin").unwrap();
    let raw = recovered.read_inode(ino).unwrap();
    assert_eq!(raw.size, payload.len() as u64);
    for block in 0..4 {
        assert_eq!(recovered.read_file_block(&raw, block).unwrap(),
            payload[block as usize * 4096..(block as usize + 1) * 4096]);
    }
    assert_eq!(common::fsck::e2fsck_clean(&final_image), Some(true));

    let cap = final_image.len() as u64 / u64::from(SECTOR);
    let unsupported: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    unsupported.submit_sync(&mut BlockRequest::new_write(0, cap as u32, final_image)).unwrap();
    let dev: Arc<dyn BlockDevice> = unsupported;
    let no_atomic = ext4::rootfs::Ext4Mount::open(dev).unwrap();
    let fs: Arc<dyn FileSystem> = no_atomic.clone();
    let root = fs.root();
    let _sb = common::realize_sb(fs, root, 0xA709, String::from("ext4"));
    let st = no_atomic.state();
    let ino = st.lookup_path(b"/atomic-cluster.bin").unwrap();
    let held = st.wrap_file(ino).unwrap();
    let inode = held.inode().clone();
    let file = File::new(inode.clone(), Dentry::new_root(inode), OpenFlags::O_RDWR);
    assert!(!file.f_mode().contains(Fmode::CAN_ATOMIC_WRITE));
    let stat = file.inode().getattr_mask(&vfs::idmap::Idmap::identity(),
        vfs::getattr::STATX_WRITE_ATOMIC, 0);
    assert_eq!((stat.atomic_write_unit_min, stat.atomic_write_unit_max,
        stat.atomic_write_segments_max), (0, 0, 0));
}
