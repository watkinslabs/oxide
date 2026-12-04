//! Ext4 polled direct-I/O completion against a device that genuinely defers.

extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use block::{BlockCompletion, BlockDevice, BlockError, BlockOp, BlockRequest, MemDisk};
use sync::{Spinlock, TaskList};
use vfs::fs::FileSystem;
use vfs::file_ops::{DirectIo, DirectSubmit};
use vfs::{Dentry, File, OpenFlags, SuperBlock, SyncMode, VfsError};

const IMAGE: &[u8] = include_bytes!("mini.img");
const SECTOR: u32 = 512;

struct PollDisk {
    inner: Arc<MemDisk<TaskList>>,
    parked: Spinlock<Vec<(BlockRequest, BlockCompletion)>, TaskList>,
    fail: AtomicBool,
    flushes: AtomicU32,
    flushes_at_commit: AtomicU32,
}

impl PollDisk {
    fn from_image() -> Arc<Self> {
        Self::seed(IMAGE)
    }

    fn seed(image: &[u8]) -> Arc<Self> {
        let cap = image.len() as u64 / SECTOR as u64;
        let inner = MemDisk::new(SECTOR, cap);
        let mut seed = BlockRequest {
            op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
            buffer: image.to_vec(), ..Default::default()
        };
        inner.submit_sync(&mut seed).expect("seed poll disk");
        Arc::new(Self { inner, parked: Spinlock::new(Vec::new()), fail: AtomicBool::new(false),
            flushes: AtomicU32::new(0), flushes_at_commit: AtomicU32::new(0) })
    }

    fn fail_next(&self) { self.fail.store(true, Ordering::Release); }

    fn flush_count(&self) -> u32 { self.flushes.load(Ordering::Acquire) }
}

impl BlockDevice for PollDisk {
    fn block_size(&self) -> u32 { self.inner.block_size() }
    fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
    fn submit(&self, request: BlockRequest, completion: BlockCompletion) {
        if request.polled {
            self.parked.lock().push((request, completion));
        } else {
            let mut request = request;
            let result = self.submit_sync(&mut request);
            completion(request, result);
        }
    }
    fn submit_sync(&self, request: &mut BlockRequest) -> Result<(), BlockError> {
        if request.op == BlockOp::Write && ext4::jbd2::BlockHeader::parse(&request.buffer)
            .is_ok_and(|h| h.block_type == ext4::jbd2::BlockType::Commit) {
            self.flushes_at_commit.store(self.flush_count(), Ordering::Release);
        }
        self.inner.submit_sync(request)
    }
    fn flush(&self) -> Result<(), BlockError> {
        self.flushes.fetch_add(1, Ordering::AcqRel);
        self.inner.flush()
    }
    fn can_poll(&self) -> bool { true }
    fn poll_completions(&self) -> usize {
        let parked = core::mem::take(&mut *self.parked.lock());
        let count = parked.len();
        for (mut request, done) in parked {
            let result = if self.fail.swap(false, Ordering::AcqRel) {
                Err(BlockError::Eio)
            } else { self.inner.submit_sync(&mut request) };
            done(request, result);
        }
        count
    }
}

#[path = "dio_polled_image/ordered.rs"]
mod ordered;
#[path = "dio_polled_image/swap.rs"]
mod swap;

fn mount(disk: Arc<dyn BlockDevice>) -> (Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>) {
    common::boot_hosted_pmm();
    let m = ext4::rootfs::Ext4Mount::open(disk).expect("open ext4");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb(fs, root, 0xD10, String::from("ext4"));
    (m, sb)
}

fn seeded_file(m: &Arc<ext4::rootfs::Ext4Mount>, bs: usize) -> vfs::FileRef {
    let st = m.state();
    let root = st.lookup_path(b"/").expect("root");
    let ino = st.mount.create_file(root, b"polled.bin", 0o644, 0, 0).expect("create");
    st.mount.write_at(ino, 0, &alloc::vec![0x31u8; bs]).expect("seed file");
    let inode = st.wrap_file(ino).expect("wrap file");
    File::new(Arc::clone(&inode), Dentry::new_root(Arc::clone(&inode)), OpenFlags::O_RDWR)
}

fn preallocated_file(m: &Arc<ext4::rootfs::Ext4Mount>, bs: usize, blocks: usize)
    -> (vfs::FileRef, u32) {
    let st = m.state();
    let root = st.lookup_path(b"/").expect("root");
    let ino = st.mount.create_file(root, b"polled-prealloc.bin", 0o644, 0, 0).expect("create");
    st.mount.fallocate_inode(ino, 0, (bs * blocks) as u64, false).expect("preallocate");
    let inode = st.wrap_file(ino).expect("wrap file");
    (File::new(Arc::clone(&inode), Dentry::new_root(Arc::clone(&inode)), OpenFlags::O_RDWR), ino)
}

fn hole_file(m: &Arc<ext4::rootfs::Ext4Mount>, bs: usize) -> (vfs::FileRef, u32) {
    let st = m.state();
    let root = st.lookup_path(b"/").expect("root");
    let ino = st.mount.create_file(root, b"polled-hole.bin", 0o644, 0, 0).expect("create");
    st.mount.set_inode_size(ino, (3 * bs) as u64).expect("size");
    let inode = st.wrap_file(ino).expect("wrap file");
    let file = File::new(Arc::clone(&inode), Dentry::new_root(Arc::clone(&inode)),
                         OpenFlags::O_RDWR | OpenFlags::O_DIRECT);
    for block in [0, 2] {
        st.mount.fallocate_inode(ino, (block * bs) as u64, bs as u64, true)
            .expect("preallocate mapped block");
        file.pwrite(&vec![0x11; bs], (block * bs) as i64)
            .expect("initialize mapped block");
    }
    (file, ino)
}

#[test]
fn polled_write_completes_only_after_device_poll_and_invalidates_cache() {
    let disk = PollDisk::from_image();
    let (m, _sb) = mount(disk.clone());
    let bs = m.state().mount.sb.block_size as usize;
    let inode = seeded_file(&m, bs);
    let mut cached = alloc::vec![0u8; bs];
    inode.read(&mut cached).expect("fault cache");

    let result = Arc::new(Spinlock::<Option<(Vec<u8>, Result<usize, VfsError>, SyncMode)>, TaskList>::new(None));
    let slot = result.clone();
    let direct = File::new(inode.inode().clone(), Dentry::new_root(inode.inode().clone()), OpenFlags::O_RDWR | OpenFlags::O_DIRECT);
    let completion_file = direct.clone();
    let replacement = alloc::vec![0xE7u8; bs];
    assert!(matches!(direct.submit_direct(DirectIo {
        write: true, off: 0, buf: replacement.clone(),
        sync_mode: SyncMode { dsync: true, sync: false },
        done: alloc::boxed::Box::new(move |buf, res, sync| {
            let res = match res {
                Ok(n) => completion_file.complete_direct_write(0, n, sync).map(|()| n),
                Err(e) => Err(e),
            };
            *slot.lock() = Some((buf, res, sync));
        }),
    }), DirectSubmit::Queued));
    assert!(result.lock().is_none(), "device completion is deferred until poll");
    assert_eq!(direct.iopoll(), Some(1));
    assert_eq!(result.lock().as_ref().expect("completion").1, Ok(bs));
    assert_eq!(result.lock().as_ref().expect("completion").2,
        SyncMode { dsync: true, sync: false });
    assert!(disk.flush_count() > 0, "RWF_DSYNC completion must flush the device");

    inode.set_pos(0);
    let mut got = alloc::vec![0u8; bs];
    inode.read(&mut got).expect("read after polled write");
    assert_eq!(got, replacement, "polled DIO invalidates the resident cache");
}

#[test]
fn polled_write_honors_device_aligned_subfilesystem_offset() {
    let disk = PollDisk::from_image();
    let (m, _sb) = mount(disk.clone());
    let bs = m.state().mount.sb.block_size as usize;
    let file = seeded_file(&m, bs);
    let direct = File::new(file.inode().clone(), Dentry::new_root(file.inode().clone()),
                           OpenFlags::O_RDWR | OpenFlags::O_DIRECT);
    let replacement = alloc::vec![0xD4u8; 512];
    let result = Arc::new(Spinlock::<Option<Result<usize, VfsError>>, TaskList>::new(None));
    let slot = result.clone();
    let completion_file = direct.clone();
    assert!(matches!(direct.submit_direct(DirectIo {
        write: true, off: 512, buf: replacement,
        sync_mode: SyncMode::default(),
        done: alloc::boxed::Box::new(move |_buf, res, sync| {
            let res = match res {
                Ok(n) => completion_file.complete_direct_write(512, n, sync).map(|()| n),
                Err(e) => Err(e),
            };
            *slot.lock() = Some(res);
        }),
    }), DirectSubmit::Queued));
    assert_eq!(direct.iopoll(), Some(1));
    assert_eq!(*result.lock().as_ref().expect("partial completion"), Ok(512));

    direct.set_pos(0);
    let mut got = alloc::vec![0u8; bs];
    direct.inode().read(0, &mut got).expect("read partial result");
    assert!(got[..512].iter().all(|&b| b == 0x31));
    assert!(got[512..1024].iter().all(|&b| b == 0xD4));
    assert!(got[1024..].iter().all(|&b| b == 0x31));
}

#[test]
fn polled_write_persists_completion_timestamp_across_remount() {
    let disk = PollDisk::from_image();
    let (m, sb) = mount(disk.clone());
    let bs = m.state().mount.sb.block_size as usize;
    let file = seeded_file(&m, bs);
    let inode = file.inode().clone();
    let before_mtime = inode.mtime().expect("initial mtime");
    let before_ctime = inode.ctime().expect("initial ctime");
    let result = Arc::new(Spinlock::<Option<Result<usize, VfsError>>, TaskList>::new(None));
    let slot = result.clone();
    let completion_file = file.clone();
    assert!(matches!(file.submit_direct(DirectIo {
        write: true, off: 0, buf: alloc::vec![0xA9u8; bs],
        sync_mode: SyncMode { dsync: true, sync: true },
        done: alloc::boxed::Box::new(move |_buf, res, sync| {
            let res = match res {
                Ok(n) => completion_file.complete_direct_write(0, n, sync).map(|()| n),
                Err(e) => Err(e),
            };
            *slot.lock() = Some(res);
        }),
    }), DirectSubmit::Queued));
    assert!(result.lock().is_none());
    assert_eq!(file.iopoll(), Some(1));
    assert_eq!(*result.lock().as_ref().expect("completion"), Ok(bs));
    assert!(disk.flush_count() > 0, "RWF_SYNC completion must flush the device");
    let after_mtime = inode.mtime().expect("completed mtime");
    let after_ctime = inode.ctime().expect("completed ctime");
    assert!(after_mtime >= before_mtime, "direct write must not move mtime backwards");
    assert!(after_ctime >= before_ctime, "direct write must not move ctime backwards");
    let ino = inode.ino() as u32;
    drop(file);
    drop(sb);
    drop(m);
    let (m2, _sb2) = mount(disk);
    let persisted = m2.state().mount.read_inode(ino).expect("inode after remount");
    assert_eq!(persisted.mtime, after_mtime, "direct-write mtime survives remount");
    assert_eq!(persisted.ctime, after_ctime, "direct-write ctime survives remount");
}

#[test]
fn polled_write_error_reaches_the_completion_owner() {
    let disk = PollDisk::from_image();
    let (m, _sb) = mount(disk.clone());
    let bs = m.state().mount.sb.block_size as usize;
    let inode = seeded_file(&m, bs);
    let result = Arc::new(Spinlock::<Option<Result<usize, VfsError>>, TaskList>::new(None));
    let slot = result.clone();
    let direct = File::new(inode.inode().clone(), Dentry::new_root(inode.inode().clone()), OpenFlags::O_RDWR | OpenFlags::O_DIRECT);
    disk.fail_next();
    assert!(matches!(direct.submit_direct(DirectIo {
        write: true, off: 0, buf: alloc::vec![0xF4u8; bs],
        sync_mode: SyncMode::default(),
        done: alloc::boxed::Box::new(move |_buf, res, _sync| { *slot.lock() = Some(res); }),
    }), DirectSubmit::Queued));
    assert!(result.lock().is_none());
    assert_eq!(direct.iopoll(), Some(1));
    assert_eq!(*result.lock().as_ref().expect("error completion"), Err(VfsError::Eio));
}

#[test]
fn polled_write_converts_only_the_completed_unwritten_range() {
    let disk = PollDisk::from_image();
    let (m, _sb) = mount(disk.clone());
    let bs = m.state().mount.sb.block_size as usize;
    let (file, ino) = preallocated_file(&m, bs, 3);
    let result = Arc::new(Spinlock::<Option<Result<usize, VfsError>>, TaskList>::new(None));
    let slot = result.clone();
    assert!(matches!(file.submit_direct(DirectIo {
        write: true, off: bs as u64, buf: alloc::vec![0xB6u8; bs],
        sync_mode: SyncMode::default(),
        done: alloc::boxed::Box::new(move |_buf, res, _sync| { *slot.lock() = Some(res); }),
    }), DirectSubmit::Queued));
    assert!(result.lock().is_none());
    assert_eq!(file.iopoll(), Some(1));
    assert_eq!(*result.lock().as_ref().expect("completion"), Ok(bs));
    let runs = m.state().mount.extent_map(ino).expect("extent map");
    assert!(runs.iter().any(|&(logical, _phys, len, unwritten)|
        logical == 0 && len >= 1 && unwritten));
    assert!(runs.iter().any(|&(logical, _phys, len, unwritten)|
        logical == 1 && len >= 1 && !unwritten));
    assert!(runs.iter().any(|&(logical, _phys, len, unwritten)|
        logical == 2 && len >= 1 && unwritten));
}

#[test]
fn polled_write_allocates_and_converts_an_in_file_hole() {
    let disk = PollDisk::from_image();
    let (m, _sb) = mount(disk.clone());
    let bs = m.state().mount.sb.block_size as usize;
    let (file, ino) = hole_file(&m, bs);
    let result = Arc::new(Spinlock::<Option<Result<usize, VfsError>>, TaskList>::new(None));
    let slot = result.clone();
    assert!(matches!(file.submit_direct(DirectIo {
        write: true, off: bs as u64, buf: alloc::vec![0xC7u8; bs],
        sync_mode: SyncMode::default(),
        done: alloc::boxed::Box::new(move |_buf, res, _sync| { *slot.lock() = Some(res); }),
    }), DirectSubmit::Queued));
    assert!(result.lock().is_none());
    assert_eq!(file.iopoll(), Some(1));
    assert_eq!(*result.lock().as_ref().expect("completion"), Ok(bs));
    let runs = m.state().mount.extent_map(ino).expect("extent map");
    assert!(runs.iter().any(|&(logical, _phys, len, unwritten)|
        logical == 0 && len >= 1 && !unwritten));
    assert!(runs.iter().any(|&(logical, _phys, len, unwritten)|
        logical == 1 && len >= 1 && !unwritten));
    assert!(runs.iter().any(|&(logical, _phys, len, unwritten)|
        logical == 2 && len >= 1 && !unwritten));
}

#[test]
fn journal_data_regular_inode_falls_back_at_each_direct_io_entry() {
    common::boot_hosted_pmm();
    let disk = PollDisk::seed(include_bytes!("mini-j.img"));
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk.clone(), None, "data=writeback,nodelalloc").unwrap();
    let st = fs.state();
    let ino = st.mount.create_file(2, b"journal-direct", 0o600, 0, 0).unwrap();
    let raw = st.mount.read_inode(ino).unwrap();
    st.mount.persist_inode_flags(ino, raw.i_flags | ext4::inode::flags::EXT4_JOURNAL_DATA_FL,
        vfs::Timespec64::ZERO).unwrap();
    let inode = st.wrap_file(ino).unwrap();
    let file = File::new(Arc::clone(&inode), Dentry::new_root(Arc::clone(&inode)), OpenFlags::O_RDWR | OpenFlags::O_DIRECT);
    let mut buf = alloc::vec![0; SECTOR as usize];
    assert!(file.f_op().direct_read_file(&file, 0, &mut buf).is_none());
    assert!(file.f_op().direct_write_file(&file, 0, &buf).is_none());
    assert!(matches!(file.f_op().submit_direct(&file, DirectIo {
        write: true, off: 0, buf, sync_mode: SyncMode { dsync: false, sync: false },
        done: alloc::boxed::Box::new(|_, _, _| panic!("buffered fallback must retain the request")),
    }), DirectSubmit::Unsupported(_)));
    assert!(disk.parked.lock().is_empty());
}

#[test]
fn per_file_journal_mode_waits_for_submitted_direct_write() {
    use std::sync::mpsc;
    use std::time::Duration;

    common::boot_hosted_pmm();
    let disk = PollDisk::seed(include_bytes!("mini-j.img"));
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk.clone(), None, "data=writeback,nodelalloc").unwrap();
    let mounted: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(mounted.clone(), mounted.root(), 0xd10, String::from("ext4"));
    let bs = fs.state().mount.sb.block_size as usize;
    let file = seeded_file(&fs, bs);
    let inode = file.inode().clone();
    let direct = File::new(Arc::clone(&inode), Dentry::new_root(Arc::clone(&inode)), OpenFlags::O_RDWR | OpenFlags::O_DIRECT);
    let (io_tx, io_done) = mpsc::channel();
    assert!(matches!(direct.submit_direct(DirectIo {
        write: true, off: 0, buf: vec![0xe7; bs], sync_mode: SyncMode { dsync: false, sync: false },
        done: Box::new(move |_, r, _| io_tx.send(r).unwrap()),
    }), DirectSubmit::Queued));

    let bit = ext4::inode::flags::EXT4_JOURNAL_DATA_FL;
    let node = inode.clone();
    let flags = node.fileattr_get().unwrap().flags;
    let (started_tx, started) = mpsc::channel();
    let (changed_tx, changed) = mpsc::channel();
    let setter = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        changed_tx.send(node.fileattr_set(&vfs::FileAttr { flags: flags | bit, ..Default::default() })).unwrap();
    });
    started.recv().unwrap();
    assert_eq!(changed.recv_timeout(Duration::from_millis(40)), Err(mpsc::RecvTimeoutError::Timeout));
    assert_eq!(inode.fileattr_get().unwrap().flags & bit, 0);
    assert!(disk.poll_completions() > 0);
    assert_eq!(io_done.recv_timeout(Duration::from_secs(2)).unwrap(), Ok(bs));
    assert_eq!(changed.recv_timeout(Duration::from_secs(2)).unwrap(), Ok(()));
    setter.join().unwrap();
    assert_ne!(inode.fileattr_get().unwrap().flags & bit, 0);
    let mut buf = vec![0; bs];
    inode.read(0, &mut buf).unwrap();
    assert_eq!(buf, vec![0xe7; bs]);
    assert!(direct.f_op().direct_read_file(&direct, 0, &mut buf).is_none());
}

#[test]
fn polled_read_sees_the_unflushed_buffered_eof() {
    let disk = PollDisk::from_image();
    let (m, _sb) = mount(disk);
    let bs = m.state().mount.sb.block_size as usize;
    let file = seeded_file(&m, bs);
    let payload = vec![0xab; bs];
    assert_eq!(file.pwrite(&payload, bs as i64), Ok(bs));
    let inode = file.inode().clone();
    let direct = File::new(Arc::clone(&inode), Dentry::new_root(Arc::clone(&inode)), OpenFlags::O_RDWR | OpenFlags::O_DIRECT);
    let (tx, rx) = std::sync::mpsc::channel();
    assert!(matches!(direct.submit_direct(DirectIo {
        write: false, off: bs as u64, buf: vec![0; bs], sync_mode: SyncMode { dsync: false, sync: false },
        done: Box::new(move |buf, r, _| tx.send((buf, r)).unwrap()),
    }), DirectSubmit::Queued));
    direct.iopoll();
    let (data, result) = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    assert_eq!(result, Ok(bs));
    assert_eq!(data, payload);
}

#[test]
fn punch_hole_waits_for_a_submitted_direct_write() {
    use std::{sync::mpsc, time::Duration};
    let disk = PollDisk::from_image();
    let (m, _sb) = mount(disk.clone());
    let bs = m.state().mount.sb.block_size as usize;
    let file = seeded_file(&m, bs);
    let inode = file.inode().clone();
    let direct = File::new(Arc::clone(&inode), Dentry::new_root(Arc::clone(&inode)), OpenFlags::O_RDWR | OpenFlags::O_DIRECT);
    let (io_tx, io_done) = mpsc::channel();
    assert!(matches!(direct.submit_direct(DirectIo {
        write: true, off: 0, buf: vec![0xe7; bs], sync_mode: SyncMode { dsync: false, sync: false },
        done: Box::new(move |_, r, _| io_tx.send(r).unwrap()),
    }), DirectSubmit::Queued));
    let (started_tx, started) = mpsc::channel();
    let (finish_tx, finished) = mpsc::channel();
    let changer = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        finish_tx.send(inode.fallocate(vfs::uapi::FALLOC_FL_PUNCH_HOLE | vfs::uapi::FALLOC_FL_KEEP_SIZE, 0, bs as u64)).unwrap();
    });
    started.recv().unwrap();
    let early = finished.recv_timeout(Duration::from_millis(40));
    assert_eq!(disk.poll_completions(), 1);
    assert_eq!(io_done.recv_timeout(Duration::from_secs(2)).unwrap(), Ok(bs));
    assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
    assert_eq!(finished.recv_timeout(Duration::from_secs(2)).unwrap(), Ok(()));
    changer.join().unwrap();
    let mut got = vec![0xcc; bs];
    assert_eq!(file.pread(&mut got, 0), Ok(bs));
    assert_eq!(got, vec![0; bs]);
}

#[test]
fn polled_sparse_read_zeroes_holes_and_leaves_bytes_after_eof_alone() {
    let disk = PollDisk::from_image();
    let (m, _sb) = mount(disk);
    let bs = m.state().mount.sb.block_size as usize;
    let file = seeded_file(&m, bs);
    let offset = 3 * hal::PAGE_SIZE_BYTES as usize;
    assert_eq!(file.pwrite(&[0x38; 17], offset as i64), Ok(17));
    let inode = file.inode().clone();
    let direct = File::new(Arc::clone(&inode), Dentry::new_root(Arc::clone(&inode)), OpenFlags::O_RDWR | OpenFlags::O_DIRECT);
    for (at, expected) in [(offset - bs, vec![0; bs]), (offset, vec![0x38; 17])] {
        let (tx, rx) = std::sync::mpsc::channel();
        assert!(matches!(direct.submit_direct(DirectIo {
            write: false, off: at as u64, buf: vec![0xdd; bs],
            sync_mode: SyncMode { dsync: false, sync: false },
            done: Box::new(move |buf, r, _| tx.send((buf, r)).unwrap()),
        }), DirectSubmit::Queued));
        direct.iopoll();
        let (bytes, result) = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        assert_eq!(result, Ok(expected.len()));
        assert_eq!(&bytes[..expected.len()], expected.as_slice());
        assert!(bytes[expected.len()..].iter().all(|&b| b == 0xdd));
    }
}
