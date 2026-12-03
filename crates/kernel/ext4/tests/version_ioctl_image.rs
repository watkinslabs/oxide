//! `EXT4_IOC_GETVERSION` / `EXT4_IOC_SETVERSION` backend coverage over a real
//! ext4 image. Usercopy lives in the syscall crate; this proves the filesystem
//! `file_operations->unlocked_ioctl` side.

extern crate alloc;
mod common;
use alloc::string::String;
use alloc::sync::Arc;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::FileSystem;
use vfs::{Dentry, File, FileIoctlCmd, FileIoctlReply, OpenFlags, SuperBlock, VfsError};
use vfs::{Ext4TuneParams, EXT4_TUNE_FL_EDIT_FEATURES, EXT4_TUNE_FL_RESERVED_BLOCKS,
          EXT4_TUNE_OPS_SUPPORTED};

const IMAGE: &[u8] = include_bytes!("mini-j.img");
const MINI: &[u8] = include_bytes!("mini.img");
const SECTOR: u32 = 512;
const EXT4_SUPERBLOCK_OFFSET: usize = 1024;
const EXT4_RO_COMPAT_OFF: usize = EXT4_SUPERBLOCK_OFFSET + 0x64;
const EXT4_INCOMPAT_OFF: usize = EXT4_SUPERBLOCK_OFFSET + 0x60;
const EXT4_LABEL_OFF: usize = EXT4_SUPERBLOCK_OFFSET + 0x78;
const EXT4_UUID_OFF: usize = EXT4_SUPERBLOCK_OFFSET + 0x68;
const EXT4_LABEL_MAX: usize = 16;
const RO_COMPAT_METADATA_CSUM: u32 = ext4::superblock::RO_COMPAT_METADATA_CSUM;
const RO_COMPAT_GDT_CSUM: u32 = ext4::superblock::RO_COMPAT_GDT_CSUM;
const INCOMPAT_CSUM_SEED: u32 = ext4::superblock::INCOMPAT_CSUM_SEED;

fn shared_disk_from(image: Vec<u8>) -> Arc<dyn BlockDevice> {
    let cap = (image.len() as u64) / (SECTOR as u64);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32, buffer: image, ..Default::default() };
    disk.submit_sync(&mut req).expect("seed memdisk");
    disk
}

fn shared_disk() -> Arc<dyn BlockDevice> {
    shared_disk_from(IMAGE.to_vec())
}

fn no_metadata_csum_disk() -> Arc<dyn BlockDevice> {
    let mut image = IMAGE.to_vec();
    let mut ro = u32::from_le_bytes(
        image[EXT4_RO_COMPAT_OFF..EXT4_RO_COMPAT_OFF + 4].try_into().unwrap(),
    );
    ro &= !RO_COMPAT_METADATA_CSUM;
    image[EXT4_RO_COMPAT_OFF..EXT4_RO_COMPAT_OFF + 4].copy_from_slice(&ro.to_le_bytes());
    let mut incompat = u32::from_le_bytes(
        image[EXT4_INCOMPAT_OFF..EXT4_INCOMPAT_OFF + 4].try_into().unwrap(),
    );
    incompat &= !INCOMPAT_CSUM_SEED;
    image[EXT4_INCOMPAT_OFF..EXT4_INCOMPAT_OFF + 4].copy_from_slice(&incompat.to_le_bytes());
    shared_disk_from(image)
}

fn mutable_uuid_disk() -> Arc<dyn BlockDevice> {
    let mut image = IMAGE.to_vec();
    let mut ro = u32::from_le_bytes(
        image[EXT4_RO_COMPAT_OFF..EXT4_RO_COMPAT_OFF + 4].try_into().unwrap(),
    );
    ro &= !(RO_COMPAT_METADATA_CSUM | RO_COMPAT_GDT_CSUM);
    image[EXT4_RO_COMPAT_OFF..EXT4_RO_COMPAT_OFF + 4].copy_from_slice(&ro.to_le_bytes());
    let mut incompat = u32::from_le_bytes(
        image[EXT4_INCOMPAT_OFF..EXT4_INCOMPAT_OFF + 4].try_into().unwrap(),
    );
    incompat &= !INCOMPAT_CSUM_SEED;
    image[EXT4_INCOMPAT_OFF..EXT4_INCOMPAT_OFF + 4].copy_from_slice(&incompat.to_le_bytes());
    shared_disk_from(image)
}

fn uuid_derived_checksum_disk() -> Arc<dyn BlockDevice> {
    let mut image = MINI.to_vec();
    let mut incompat = u32::from_le_bytes(
        image[EXT4_INCOMPAT_OFF..EXT4_INCOMPAT_OFF + 4].try_into().unwrap(),
    );
    incompat &= !INCOMPAT_CSUM_SEED;
    image[EXT4_INCOMPAT_OFF..EXT4_INCOMPAT_OFF + 4].copy_from_slice(&incompat.to_le_bytes());
    let parsed = ext4::Superblock::parse(
        &image[EXT4_SUPERBLOCK_OFFSET..EXT4_SUPERBLOCK_OFFSET + ext4::superblock::SUPERBLOCK_LEN],
    ).expect("parse UUID-derived checksum superblock");
    ext4::csum::stamp_superblock_csum(&parsed,
        &mut image[EXT4_SUPERBLOCK_OFFSET..EXT4_SUPERBLOCK_OFFSET + ext4::superblock::SUPERBLOCK_LEN]);
    shared_disk_from(image)
}

fn labeled_disk(label: &[u8]) -> Arc<dyn BlockDevice> {
    let mut image = IMAGE.to_vec();
    let n = label.len().min(EXT4_LABEL_MAX);
    image[EXT4_LABEL_OFF..EXT4_LABEL_OFF + EXT4_LABEL_MAX].fill(0);
    image[EXT4_LABEL_OFF..EXT4_LABEL_OFF + n].copy_from_slice(&label[..n]);
    ext4::csum::stamp_superblock_csum(&ext4::Superblock::parse(
        &image[EXT4_SUPERBLOCK_OFFSET..EXT4_SUPERBLOCK_OFFSET + ext4::superblock::SUPERBLOCK_LEN],
    ).expect("parse sb"), &mut image[EXT4_SUPERBLOCK_OFFSET..EXT4_SUPERBLOCK_OFFSET + ext4::superblock::SUPERBLOCK_LEN]);
    shared_disk_from(image)
}

fn mount(disk: Arc<dyn BlockDevice>) -> (Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>) {
    common::boot_hosted_pmm();
    let m = ext4::rootfs::Ext4Mount::open(disk).expect("Ext4Mount::open");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb(fs, root, 0xE471_F1A8, String::from("ext4"));
    (m, sb)
}

fn open_file(inode: vfs::InodeHold) -> vfs::FileRef {
    let dentry = Dentry::new_root(Arc::clone(&inode));
    File::new(Arc::clone(&inode), dentry, OpenFlags::O_RDWR)
}

#[test]
fn getversion_reports_on_disk_generation() {
    let disk = shared_disk();
    let (m, _sb) = mount(disk);
    let inode = m.state().create_at(b"/version-get.txt", 0o644).expect("create");
    let ino = m.state().mount.lookup_path(b"/version-get.txt").expect("lookup");
    let file = open_file(inode);
    let want = m.state().mount.read_inode(ino).unwrap().generation;

    assert_eq!(
        file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::GetVersion),
        Ok(FileIoctlReply::U32(want)),
    );
}

#[test]
fn setversion_rejects_metadata_csum_like_linux() {
    let disk = uuid_derived_checksum_disk();
    let (m, _sb) = mount(disk);
    let inode = m.state().create_at(b"/version-csum.txt", 0o644).expect("create");
    let file = open_file(inode);

    assert_eq!(
        file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::SetVersionPrepare),
        Err(VfsError::Enotty),
    );
}

#[test]
fn setversion_requires_owner_or_cap_fowner() {
    let disk = no_metadata_csum_disk();
    let (m, _sb) = mount(disk);
    let inode = m.state().create_at(b"/version-owner.txt", 0o644).expect("create");
    let file = open_file(inode);
    let mut cred = vfs::Cred::root();
    cred.uid = 1000;
    cred.cap_fowner = false;

    assert_eq!(
        file.unlocked_ioctl(&vfs::IDENTITY, &cred, FileIoctlCmd::SetVersionPrepare),
        Err(VfsError::Eperm),
    );
}

#[test]
fn setversion_persists_generation_and_updates_ctime() {
    let disk = no_metadata_csum_disk();
    let (m, sb) = mount(disk.clone());
    let inode = m.state().create_at(b"/version-set.txt", 0o644).expect("create");
    let ino = m.state().mount.lookup_path(b"/version-set.txt").expect("lookup");
    let file = open_file(inode.clone());
    let before_ctime = inode.ctime().unwrap_or(vfs::Timespec64::ZERO);
    let before_version = vfs::inode::inode_query_iversion(&inode);

    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::SetVersionPrepare)
        .expect("prepare");
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::SetVersion(0x1234_5678))
        .expect("setversion");
    assert_eq!(m.state().mount.read_inode(ino).unwrap().generation, 0x1234_5678);
    assert!(inode.ctime().unwrap_or(vfs::Timespec64::ZERO) >= before_ctime);
    assert!(vfs::inode::inode_query_iversion(&inode) > before_version);

    drop(file);
    drop(inode);
    drop(m);
    assert!(sb.deactivate_super(), "final VFS deactivation persists generation");
    let (m2, _sb2) = mount(disk);
    let ino2 = m2.state().mount.lookup_path(b"/version-set.txt").expect("lookup after remount");
    assert_eq!(m2.state().mount.read_inode(ino2).unwrap().generation, 0x1234_5678);
}

#[test]
fn getfslabel_returns_superblock_label_with_trailing_nul() {
    let disk = labeled_disk(b"ROOTVOL");
    let (m, _sb) = mount(disk);
    let inode = m.state().lookup_inode_any(b"/").expect("root");
    let file = open_file(inode);

    assert_eq!(
        file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::GetFsLabel),
        Ok(FileIoctlReply::Label(*b"ROOTVOL\0\0\0\0\0\0\0\0\0\0")),
    );
}

#[test]
fn setfslabel_requires_cap_sys_admin_before_mutation() {
    let disk = shared_disk();
    let (m, _sb) = mount(disk);
    let inode = m.state().lookup_inode_any(b"/").expect("root");
    let file = open_file(inode);

    assert_eq!(
        file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::SetFsLabelPrepare(false)),
        Err(VfsError::Eperm),
    );
    assert_eq!(m.state().mount.sb.volume_name, *b"oxide-j\0\0\0\0\0\0\0\0\0");
}

#[test]
fn setfslabel_persists_zero_padded_label_across_remount() {
    let disk = shared_disk();
    let (m, sb) = mount(disk.clone());
    let inode = m.state().lookup_inode_any(b"/").expect("root");
    let file = open_file(inode);
    let mut label = [0u8; EXT4_LABEL_MAX];
    label[..5].copy_from_slice(b"GNOME");

    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::SetFsLabelPrepare(true))
        .expect("prepare");
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::SetFsLabel(label))
        .expect("set label");
    assert_eq!(
        file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::GetFsLabel),
        Ok(FileIoctlReply::Label(*b"GNOME\0\0\0\0\0\0\0\0\0\0\0\0")),
    );

    drop(file);
    drop(m);
    assert!(sb.deactivate_super(), "final VFS deactivation persists label");
    let (m2, _sb2) = mount(disk);
    assert_eq!(m2.state().mount.sb.volume_name, label);
    let inode2 = m2.state().lookup_inode_any(b"/").expect("root after remount");
    let file2 = open_file(inode2);
    assert_eq!(
        file2.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::GetFsLabel),
        Ok(FileIoctlReply::Label(*b"GNOME\0\0\0\0\0\0\0\0\0\0\0\0")),
    );
}

#[test]
fn getfsuuid_reads_the_canonical_superblock_uuid() {
    let disk = shared_disk();
    let (m, _sb) = mount(disk);
    let inode = m.state().lookup_inode_any(b"/").expect("root");
    let file = open_file(inode);
    let mut want = [0u8; 16];
    want.copy_from_slice(&IMAGE[EXT4_UUID_OFF..EXT4_UUID_OFF + 16]);

    assert_eq!(
        file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::GetExt4FsUuid),
        Ok(FileIoctlReply::Uuid(want)),
    );
}

#[test]
fn setfsuuid_checks_capability_before_feature_admission() {
    let disk = uuid_derived_checksum_disk();
    let (m, _sb) = mount(disk);
    let inode = m.state().lookup_inode_any(b"/").expect("root");
    let file = open_file(inode);

    assert_eq!(
        file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
            FileIoctlCmd::SetExt4FsUuidPrepare(false)),
        Err(VfsError::Eperm),
    );
    assert_eq!(
        file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
            FileIoctlCmd::SetExt4FsUuidPrepare(true)),
        Err(VfsError::Eopnotsupp),
    );
}

#[test]
fn setfsuuid_persists_and_updates_live_filesystem_identity() {
    let disk = mutable_uuid_disk();
    let (m, sb) = mount(disk.clone());
    let inode = m.state().lookup_inode_any(b"/").expect("root");
    let file = open_file(inode);
    let uuid = *b"oxide-new-uuid!!";

    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::SetExt4FsUuidPrepare(true)).expect("prepare");
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::SetExt4FsUuid(uuid)).expect("set UUID");
    assert_eq!(
        file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::GetExt4FsUuid),
        Ok(FileIoctlReply::Uuid(uuid)),
    );
    assert_eq!(sb.statfs().expect("statfs").f_fsid, ext4::superblock::uuid_to_fsid(&uuid));

    drop(file);
    drop(m);
    assert!(sb.deactivate_super(), "final VFS deactivation persists UUID");
    let (m2, _sb2) = mount(disk);
    assert_eq!(m2.state().mount.fs_uuid().expect("UUID after remount"), uuid);
}

#[test]
fn tune_get_and_validation_follow_the_native_contract() {
    let disk = shared_disk();
    let (m, _sb) = mount(disk);
    let file = open_file(m.state().lookup_inode_any(b"/").expect("root"));
    let got = match file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::GetExt4Tune) {
        Ok(FileIoctlReply::Ext4Tune(v)) => v,
        _ => panic!("unexpected tune reply"),
    };
    assert_eq!(got.set_flags, EXT4_TUNE_OPS_SUPPORTED);
    assert_eq!(got.blocks_count, m.state().mount.sb.blocks_count());
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::SetExt4TunePrepare(false)), Err(VfsError::Eperm));

    let mut invalid = Ext4TuneParams::default();
    invalid.mount_opts.fill(b'x'); invalid.set_flags = u32::MAX;
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::ValidateExt4Tune(invalid)), Err(VfsError::E2big));

    let mut invalid = Ext4TuneParams::default();
    invalid.set_flags = u32::MAX;
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::ValidateExt4Tune(invalid)), Err(VfsError::Eopnotsupp));
    invalid = Ext4TuneParams::default();
    invalid.set_flags = vfs::EXT4_TUNE_FL_ERRORS_BEHAVIOR;
    invalid.errors_behavior = 4;
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::ValidateExt4Tune(invalid)), Err(VfsError::Einval));
    invalid = Ext4TuneParams::default();
    invalid.set_flags = vfs::EXT4_TUNE_FL_FEATURES | EXT4_TUNE_FL_EDIT_FEATURES;
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::ValidateExt4Tune(invalid)), Err(VfsError::Einval));
    invalid = Ext4TuneParams::default();
    invalid.set_flags = EXT4_TUNE_FL_EDIT_FEATURES;
    invalid.clear_feature_compat_mask = 1;
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::ValidateExt4Tune(invalid)), Err(VfsError::Eopnotsupp));
    invalid = Ext4TuneParams::default();
    invalid.set_flags = vfs::EXT4_TUNE_FL_ENCODING;
    invalid.encoding = 1;
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::ValidateExt4Tune(invalid)), Err(VfsError::Einval));
}

#[test]
fn tune_set_persists_scalars_and_live_feature_admission_across_remount() {
    let disk = mutable_uuid_disk();
    let (m, sb) = mount(disk.clone());
    let file = open_file(m.state().lookup_inode_any(b"/").expect("root"));
    let before = sb.statfs().expect("statfs before").f_bavail;
    let old_reserve = match file.unlocked_ioctl(
        &vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::GetExt4Tune,
    ) {
        Ok(FileIoctlReply::Ext4Tune(v)) => v.reserved_blocks,
        _ => panic!("unexpected tune reply"),
    };
    let mut params = Ext4TuneParams::default();
    params.set_flags = EXT4_TUNE_FL_RESERVED_BLOCKS | EXT4_TUNE_FL_EDIT_FEATURES;
    params.reserved_blocks = 7;
    params.set_feature_compat_mask = ext4::superblock::COMPAT_STABLE_INODES;
    params.mount_opts[..4].copy_from_slice(b"acl\0");
    let params = match file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::ValidateExt4Tune(params)) {
        Ok(FileIoctlReply::Ext4Tune(v)) => v,
        _ => panic!("unexpected tune validation"),
    };
    file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::SetExt4Tune(params))
        .expect("set tune params");
    let expected = before.saturating_add(old_reserve).saturating_sub(7);
    assert_eq!(sb.statfs().expect("statfs after").f_bavail, expected);
    assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
        FileIoctlCmd::SetExt4FsUuidPrepare(true)), Err(VfsError::Eopnotsupp),
        "stable-inodes admission must read the live feature owner");

    drop(file); drop(m);
    assert!(sb.deactivate_super(), "persist tune params");
    let (m2, _sb2) = mount(disk);
    let file2 = open_file(m2.state().lookup_inode_any(b"/").expect("root"));
    let got = match file2.unlocked_ioctl(
        &vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::GetExt4Tune,
    ) {
        Ok(FileIoctlReply::Ext4Tune(v)) => v,
        _ => panic!("unexpected tune reply after remount"),
    };
    assert_eq!(got.reserved_blocks, 7);
    assert_ne!(got.feature_compat & ext4::superblock::COMPAT_STABLE_INODES, 0);
    assert_eq!(&got.mount_opts[..4], b"acl\0");
}

#[test]
fn fitrim_requires_cap_sys_admin_before_discard_check() {
    let disk = shared_disk();
    let (m, _sb) = mount(disk);
    let inode = m.state().lookup_inode_any(b"/").expect("root");
    let file = open_file(inode);

    assert_eq!(
        file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::FitTrimPrepare(false)),
        Err(VfsError::Eperm),
    );
}

#[test]
fn fitrim_uses_the_live_discard_capability_and_reports_trimmed_bytes() {
    let disk = shared_disk();
    let (m, _sb) = mount(disk);
    let inode = m.state().lookup_inode_any(b"/").expect("root");
    let file = open_file(inode);

    assert_eq!(
        file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(), FileIoctlCmd::FitTrimPrepare(true)),
        Ok(FileIoctlReply::Done),
    );
    assert!(matches!(
        file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
            FileIoctlCmd::FitTrim { start: 0, len: u64::MAX, minlen: 0 }),
        Ok(FileIoctlReply::FitTrim(bytes)) if bytes != 0,
    ));
}
