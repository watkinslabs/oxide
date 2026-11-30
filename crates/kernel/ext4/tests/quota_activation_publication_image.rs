extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::FileSystem;
use vfs::{Kqid, MemDqblk, SuperBlock};

const IMAGE: &[u8] = include_bytes!("mini-j.img");
const SECTOR: u32 = 512;
const EXT4_SUPERBLOCK_OFFSET: usize = 1024;
const EXT4_RO_COMPAT_OFF: usize = EXT4_SUPERBLOCK_OFFSET + 0x64;
const EXT4_PRJ_QUOTA_INUM_OFF: usize = EXT4_SUPERBLOCK_OFFSET + ext4::superblock::SB_OFF_PRJ_QUOTA_INUM;
const EXT4_FEATURE_RO_COMPAT_QUOTA: u32 = 0x0100;
const EXT4_FEATURE_RO_COMPAT_PROJECT: u32 = ext4::superblock::RO_COMPAT_PROJECT;
const HELLO_INO: u32 = 12;
const PRJ_MAGIC: u32 = 0xd9c0_3f14;
const V2_VERSION_V1: u32 = 1;

fn shared_disk_from(image: Vec<u8>) -> Arc<dyn BlockDevice> {
    let cap = (image.len() as u64) / (SECTOR as u64);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32, buffer: image, ..Default::default() };
    disk.submit_sync(&mut req).expect("seed memdisk");
    disk
}

fn patch_u32(disk: &Arc<dyn BlockDevice>, offset: usize, value: u32) {
    let start_block = (offset / SECTOR as usize) as u64;
    let in_block = offset % SECTOR as usize;
    let mut buffer = vec![0u8; SECTOR as usize];
    let mut req = BlockRequest { op: BlockOp::Read, start_block, len_blocks: 1, buffer, ..Default::default() };
    disk.submit_sync(&mut req).expect("read fixture sector");
    buffer = req.buffer;
    buffer[in_block..in_block + 4].copy_from_slice(&value.to_le_bytes());
    let mut req = BlockRequest { op: BlockOp::Write, start_block, len_blocks: 1, buffer, ..Default::default() };
    disk.submit_sync(&mut req).expect("write fixture sector");
}

fn empty_project_quota_file() -> Vec<u8> {
    let mut q = vec![0u8; 2048];
    q[0..4].copy_from_slice(&PRJ_MAGIC.to_le_bytes());
    q[4..8].copy_from_slice(&V2_VERSION_V1.to_le_bytes());
    q[20..24].copy_from_slice(&2u32.to_le_bytes());
    q
}

fn seeded_quota_disk() -> Arc<dyn BlockDevice> {
    let disk = shared_disk_from(IMAGE.to_vec());
    let m = ext4::rootfs::Ext4Mount::open(disk.clone()).expect("seed Ext4Mount::open");
    m.state().mount.write_at(HELLO_INO, 0, &empty_project_quota_file()).expect("seed quota file");
    drop(m);
    patch_u32(&disk, EXT4_RO_COMPAT_OFF, EXT4_FEATURE_RO_COMPAT_QUOTA | EXT4_FEATURE_RO_COMPAT_PROJECT);
    patch_u32(&disk, EXT4_PRJ_QUOTA_INUM_OFF, HELLO_INO);
    disk
}

fn mount_result(disk: Arc<dyn BlockDevice>) -> vfs::KResult<(Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>)> {
    let m = ext4::rootfs::Ext4Mount::open(disk).expect("Ext4Mount::open");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb_result(fs, root, 0xE471_F1A6, String::from("ext4"))?;
    Ok((m, sb))
}

#[test]
fn preparation_keeps_real_backend_records_hidden_until_publication() {
    common::boot_hosted_pmm();
    let (m, sb) = mount_result(seeded_quota_disk()).unwrap();
    let kind = vfs::QuotaType::Project;
    sb.with_s_umount_write(|| {
        vfs::quota_suspend_sysfiles(&sb).unwrap();
        let ops = sb.s_dquot.operations(kind).unwrap();
        let info = sb.s_dquot.info(kind);
        vfs::quota::quota_on_prepared(&sb, kind, vfs::QFMT_VFS_V1, ops.clone(), info, |activation| {
            let dq = activation.acquire(81)?;
            assert!(!sb.s_dquot.is_enabled(kind));
            assert_eq!(vfs::quota_getquota(&sb, Kqid::project(81)), Err(vfs::VfsError::Esrch));
            dq.set_dqblk(MemDqblk { dqb_curspace: 4096, ..MemDqblk::new() });
            let result = ops.mark_dirty(&dq);
            sb.s_dquot.dqput(dq);
            result
        }).unwrap();
    });
    assert_eq!(vfs::quota_getquota(&sb, Kqid::project(81)).unwrap().dqb_curspace, 4096);
    assert_eq!(sb.s_dquot.active_refs_for_tests(Kqid::project(81)), 0);
    drop(sb); drop(m);
}

#[test]
fn failed_resident_hydration_stays_disabled_and_retries_without_double_charge() {
    common::boot_hosted_pmm();
    let (m, sb) = mount_result(seeded_quota_disk()).unwrap();
    let kind = vfs::QuotaType::Project;
    sb.with_s_umount_write(|| vfs::quota_off(&sb, kind)).unwrap();
    let file = m.state().create_at(b"/pending-activation", 0o600).unwrap();
    file.write(0, &[0x42]).unwrap();
    let bytes = u64::from(m.state().mount.sb.block_size);
    m.state().mount.fail_next_quota_info_write_for_tests();
    assert_eq!(sb.with_s_umount_write(|| sb.s_op.quota_on(&sb, kind, vfs::QFMT_VFS_V1, None)),
        Err(vfs::VfsError::Eio));
    assert!(!sb.s_dquot.is_enabled(kind));
    assert_eq!(sb.s_dquot.active_refs_for_tests(Kqid::project(0)), 0);
    sb.with_s_umount_write(|| sb.s_op.quota_on(&sb, kind, vfs::QFMT_VFS_V1, None)).unwrap();
    assert_eq!(vfs::quota_getquota(&sb, Kqid::project(0)).unwrap().dqb_rsvspace, bytes);
    file.i_mapping().unwrap().writeback().unwrap();
    assert_eq!(vfs::quota_getquota(&sb, Kqid::project(0)).unwrap().dqb_rsvspace, 0);
}

struct BitmapGate {
    base: Arc<dyn BlockDevice>,
    pause: std::sync::Mutex<Option<(u64, std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
}
impl BlockDevice for BitmapGate {
    fn block_size(&self) -> u32 { self.base.block_size() }
    fn capacity_blocks(&self) -> u64 { self.base.capacity_blocks() }
    fn queue_limits(&self) -> block::KResult<block::QueueLimits> { self.base.queue_limits() }
    fn flush(&self) -> block::KResult<()> { self.base.flush() }
    fn submit_sync(&self, req: &mut BlockRequest) -> block::KResult<()> {
        let pause = if req.op == BlockOp::Read {
            self.pause.lock().unwrap().take_if(|(sector, _, _)|
                req.start_block <= *sector && *sector < req.start_block + u64::from(req.len_blocks))
        } else { None };
        if let Some((_, entered, release)) = pause {
            entered.send(()).unwrap();
            release.recv_timeout(std::time::Duration::from_secs(10)).expect("release allocator bitmap IO");
        }
        self.base.submit_sync(req)
    }
}

#[test]
fn ordinary_create_retains_activation_read_through_allocator_publication() {
    common::boot_hosted_pmm();
    let gate = Arc::new(BitmapGate { base: seeded_quota_disk(), pause: std::sync::Mutex::new(None) });
    let (m, sb) = mount_result(gate.clone()).unwrap();
    let mount = &m.state().mount;
    assert_eq!(mount.sb.block_size, 1024, "fixture descriptor location");
    assert_eq!(IMAGE[2048 + ext4::gdt::GD_OFF_FLAGS] & 1, 0, "group0 bitmap is initialized");
    let bitmap = mount.group_desc(0).unwrap().inode_bitmap * 2;
    let qid = Kqid::project(0);
    let before = vfs::quota_getquota(&sb, qid).unwrap().dqb_curinodes;
    mount.commit_batch().unwrap();
    mount.drop_metadata_cache_for_tests();
    let root = m.state().lookup_inode_any(b"/").unwrap();
    let (entered, ready) = std::sync::mpsc::channel();
    let (release, continue_io) = std::sync::mpsc::channel();
    *gate.pause.lock().unwrap() = Some((bitmap, entered, continue_io));
    let creator = std::thread::spawn(move ||
        root.create_child("activation-serialized", 0o600, &vfs::CreateCtx::root()));
    let reached = ready.recv_timeout(std::time::Duration::from_secs(10));
    let writer_available = mount.quota_activation_write_available_for_tests();
    // Always release before assertions so a negative control cannot strand IO.
    release.send(()).ok();
    let inode = creator.join().unwrap().expect("actual VFS create");
    reached.expect("actual group0 inode bitmap read reached");
    assert!(!writer_available, "create lost activation ownership before publication");
    assert_eq!(mount.read_inode(inode.ino() as u32).unwrap().ino, inode.ino() as u32);
    assert_eq!(vfs::quota_getquota(&sb, qid).unwrap().dqb_curinodes, before + 1);
    mount.commit_batch().unwrap();
    let disk = gate.base.clone();
    drop(inode); drop(sb); drop(m);
    let (reopened, sb) = mount_result(disk).unwrap();
    assert!(reopened.state().lookup_inode_any(b"/activation-serialized").is_some());
    assert_eq!(vfs::quota_getquota(&sb, qid).unwrap().dqb_curinodes, before + 1);
}
