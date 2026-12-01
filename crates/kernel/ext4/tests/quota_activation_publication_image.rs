extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;

use block::{BlockDevice, BlockOp, BlockRequest};
use vfs::fs::FileSystem;
use vfs::{Kqid, MemDqblk, SuperBlock};

fn seeded_quota_disk() -> Arc<dyn BlockDevice> {
    common::project_quota::disk()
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
    let flags = file.fileattr_get().unwrap().flags;
    // Use an ID absent from the formatted quota tree so activation must
    // provision its record while hydrating this live delayed reservation.
    file.fileattr_set(&vfs::FileAttr { flags, fsx_projid: 81, ..Default::default() }).unwrap();
    file.write(0, &[0x42]).unwrap();
    let bytes = u64::from(m.state().mount.sb.block_size);
    m.state().mount.fail_next_quota_info_write_for_tests();
    assert_eq!(sb.with_s_umount_write(|| sb.s_op.quota_on(&sb, kind, vfs::QFMT_VFS_V1, None)),
        Err(vfs::VfsError::Eio));
    assert!(!sb.s_dquot.is_enabled(kind));
    assert_eq!(sb.s_dquot.active_refs_for_tests(Kqid::project(81)), 0);
    sb.with_s_umount_write(|| sb.s_op.quota_on(&sb, kind, vfs::QFMT_VFS_V1, None)).unwrap();
    assert_eq!(vfs::quota_getquota(&sb, Kqid::project(81)).unwrap().dqb_rsvspace, bytes);
    file.i_mapping().unwrap().writeback().unwrap();
    assert_eq!(vfs::quota_getquota(&sb, Kqid::project(81)).unwrap().dqb_rsvspace, 0);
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
    let formatted = common::project_quota::image();
    assert_eq!(
        formatted[2048 + ext4::gdt::GD_OFF_FLAGS] & 1,
        0,
        "group0 bitmap is initialized",
    );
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
