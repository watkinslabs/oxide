//! Independently formatted xattr, ACL, quota and orphan lifecycle qualification.
extern crate alloc;
mod common;

use std::{fs, process::Command, sync::{Arc, atomic::{AtomicU32, Ordering}}};

use common::{crash::CrashDisk, fsck::e2fsck_clean};
use ext4::rootfs::Ext4Mount;
use vfs::fs::FileSystem;
use vfs::posix_acl::{AclEntry, ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER, ACL_UNDEFINED_ID,
                     ACL_USER, ACL_USER_OBJ};
use vfs::{Kqid, MemDqblk, SuperBlock};

const SECTOR: u32 = 512;
const R: u16 = 4;
const W: u16 = 2;
const X: u16 = 1;

struct TempImage(std::path::PathBuf);

impl Drop for TempImage {
    fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
}

fn format_image(label: &str) -> Vec<u8> {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let path = std::env::temp_dir().join(format!("oxide-xqo-{label}-{}-{}.img",
        std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    let image = TempImage(path);
    fs::File::create_new(&image.0).unwrap().set_len(32 << 20).unwrap();
    let features = "none,has_journal,extent,filetype,64bit,metadata_csum,ea_inode,orphan_file,quota,project";
    let output = Command::new("mke2fs").args(["-q", "-F", "-t", "ext4", "-b", "1024",
        "-I", "256", "-N", "4096", "-m", "0", "-O", features, "-E",
        "quotatype=usrquota:grpquota:prjquota,lazy_itable_init=0,lazy_journal_init=0"])
        .arg(&image.0).output().unwrap();
    assert!(output.status.success(), "mke2fs {label}: {}",
        String::from_utf8_lossy(&output.stderr));
    fs::read(&image.0).unwrap()
}

fn mount(disk: Arc<CrashDisk>, _dev: u64) -> (Arc<Ext4Mount>, Arc<SuperBlock>) {
    common::boot_hosted_pmm();
    let mount = Ext4Mount::open_with_data(disk, None, "acl").unwrap();
    let filesystem: Arc<dyn FileSystem> = mount.clone();
    let sb = common::realize_sb_result(filesystem, mount.root(), _dev, String::from("ext4")).unwrap();
    (mount, sb)
}

fn acl_entry(tag: u16, perm: u16) -> AclEntry {
    AclEntry { tag, perm, id: ACL_UNDEFINED_ID }
}

fn default_acl() -> Vec<u8> {
    vfs::posix_acl::to_xattr(&[
        acl_entry(ACL_USER_OBJ, R | W | X),
        AclEntry { tag: ACL_USER, perm: R | W, id: 1000 },
        acl_entry(ACL_GROUP_OBJ, R | X),
        acl_entry(ACL_MASK, R | W | X),
        acl_entry(ACL_OTHER, R | X),
    ])
}

fn quota(sb: &SuperBlock, qid: Kqid) -> MemDqblk {
    vfs::quota_getquota(sb, qid).unwrap()
}

fn usage(sb: &SuperBlock) -> [(u64, u64); 3] {
    [Kqid::user(0), Kqid::group(0), Kqid::project(0)].map(|qid| {
        let q = quota(sb, qid);
        (q.dqb_curspace, q.dqb_curinodes)
    })
}

fn file_acl(raw: &[u8]) -> u64 {
    u64::from(u32::from_le_bytes(raw[0x68..0x6c].try_into().unwrap()))
        | u64::from(u16::from_le_bytes(raw[0x76..0x78].try_into().unwrap())) << 32
}

#[test]
fn acl_and_ea_inode_values_survive_reopen_on_native_feature_media() {
    let disk = CrashDisk::new(&format_image("persist"), SECTOR);
    let value = vec![0x6b; 5000];
    let ino;
    {
        let (mount, sb) = mount(disk.clone(), 0xE472_0101);
        let root = mount.state().lookup_inode_any(b"/").unwrap();
        let parent = root.mkdir("qualified", 0o777, &vfs::CreateCtx::root()).unwrap();
        parent.setxattr("system.posix_acl_default", default_acl(), false, false).unwrap();
        let child = parent.create_child("value", 0o666,
            &vfs::CreateCtx { idmap: &vfs::IDENTITY, cred: &vfs::Cred::root(), umask: 0o777 }).unwrap();
        ino = child.ino() as u32;
        assert_eq!(child.i_mode() & 0o777, 0o664);
        let free = mount.state().mount.state_free_inodes();
        child.setxattr("user.large", value.clone(), false, false).unwrap();
        assert_eq!(mount.state().mount.state_free_inodes(), free - 1,
            "the large value is stored in one EA inode");
        sb.sync_fs(true).unwrap();
        common::unmount(&sb);
    }
    {
        let (mount, sb) = mount(disk.clone(), 0xE472_0102);
        let child = mount.state().lookup_inode_any(b"/qualified/value").unwrap();
        assert_eq!(child.ino() as u32, ino);
        assert_eq!(child.i_mode() & 0o777, 0o664);
        assert_eq!(child.getxattr("user.large"), Ok(value));
        let access = child.getxattr("system.posix_acl_access").unwrap();
        assert_eq!(vfs::posix_acl::from_xattr(&access).unwrap()[1],
            AclEntry { tag: ACL_USER, perm: R | W, id: 1000 });
        common::unmount(&sb);
    }
    assert_eq!(e2fsck_clean(&disk.snapshot()), Some(true));
}

#[test]
fn orphaned_acl_ea_inode_releases_all_hidden_quota_and_media_owners() {
    let disk = CrashDisk::new(&format_image("release"), SECTOR);
    let (mount, sb) = mount(disk.clone(), 0xE472_0103);
    assert!(sb.s_dquot.is_enabled(vfs::QuotaType::User));
    assert!(sb.s_dquot.is_enabled(vfs::QuotaType::Group));
    assert!(sb.s_dquot.is_enabled(vfs::QuotaType::Project));
    let root = mount.state().lookup_inode_any(b"/").unwrap();
    let parent = root.mkdir("orphan-parent", 0o777, &vfs::CreateCtx::root()).unwrap();
    parent.setxattr("system.posix_acl_default", default_acl(), false, false).unwrap();
    let before = usage(&sb);
    let tmp = parent.tmpfile(0o666,
        &vfs::CreateCtx { idmap: &vfs::IDENTITY, cred: &vfs::Cred::root(), umask: 0o777 }).unwrap();
    let ino = tmp.ino() as u32;
    sb.sync_fs(true).unwrap();
    assert!(common::orphan_file::record(&mount.state().mount, &*disk, ino).is_some());
    assert!(tmp.getxattr("system.posix_acl_access").is_ok());
    tmp.setxattr("user.large", vec![0x71; 5000], false, false).unwrap();
    tmp.write(0, &[0x53; 2048]).unwrap();
    tmp.i_mapping().unwrap().writeback().unwrap();
    let live = usage(&sb);
    for index in 0..3 {
        assert!(live[index].0 > before[index].0);
        assert_eq!(live[index].1, before[index].1 + 2,
            "one inode belongs to the tmpfile and one to its EA-inode reference");
    }
    drop(tmp);
    sb.sync_fs(true).unwrap();
    assert_eq!(common::orphan_file::record(&mount.state().mount, &*disk, ino), None);
    assert_eq!(usage(&sb), before);
    sb.sync_fs(true).unwrap();
    common::unmount(&sb);
    assert_eq!(e2fsck_clean(&disk.snapshot()), Some(true));
}

#[test]
fn shared_ea_inode_quota_follows_each_parent_reference_until_last_unlink() {
    let disk = CrashDisk::new(&format_image("shared"), SECTOR);
    let (mount, sb) = mount(disk.clone(), 0xE472_0104);
    let before = usage(&sb);
    let free = mount.state().mount.state_free_inodes();
    let a = mount.state().create_at(b"/share-a", 0o600).unwrap();
    let b = mount.state().create_at(b"/share-b", 0o600).unwrap();
    let value = vec![0x39; 5000];
    a.setxattr("user.shared", value.clone(), false, false).unwrap();
    b.setxattr("user.shared", value.clone(), false, false).unwrap();
    let a_raw = mount.state().mount.read_inode_bytes(a.ino() as u32).unwrap().0;
    let b_raw = mount.state().mount.read_inode_bytes(b.ino() as u32).unwrap().0;
    assert_eq!(file_acl(&a_raw), file_acl(&b_raw), "identical parents share one xattr block");
    assert_eq!(mount.state().mount.state_free_inodes(), free - 3,
        "two parent inodes share one hidden value inode");
    for (base, live) in before.into_iter().zip(usage(&sb)) {
        assert_eq!(live.1, base.1 + 4, "two parents and two value references are charged");
    }
    drop(a);
    mount.state().unlink_at(b"/share-a").unwrap();
    for (base, live) in before.into_iter().zip(usage(&sb)) {
        assert_eq!(live.1, base.1 + 2, "the surviving parent retains one value-reference charge");
    }
    assert_eq!(b.getxattr("user.shared"), Ok(value));
    drop(b);
    mount.state().unlink_at(b"/share-b").unwrap();
    assert_eq!(usage(&sb), before);
    assert_eq!(mount.state().mount.state_free_inodes(), free);
    sb.sync_fs(true).unwrap();
    common::unmount(&sb);
    assert_eq!(e2fsck_clean(&disk.snapshot()), Some(true));
}

#[test]
fn ea_inode_quota_and_storage_roll_back_together_on_publication_failure() {
    let disk = CrashDisk::new(&format_image("rollback"), SECTOR);
    let (mount, sb) = mount(disk.clone(), 0xE472_0105);
    let inode = mount.state().create_at(b"/rollback", 0o600).unwrap();
    let ino = inode.ino() as u32;
    let value = vec![0x58; 5000];
    let before = usage(&sb);
    let free = mount.state().mount.state_free_inodes();
    mount.state().mount.fail_inode_write_for_tests(ino, 0);
    assert!(inode.setxattr("user.large", value.clone(), false, false).is_err());
    assert_eq!(inode.getxattr("user.large"), Err(vfs::XattrError::NotFound));
    assert_eq!(usage(&sb), before);
    assert_eq!(mount.state().mount.state_free_inodes(), free);

    inode.setxattr("user.large", value.clone(), false, false).unwrap();
    let charged = usage(&sb);
    for (base, live) in before.into_iter().zip(charged) {
        assert_eq!(live.1, base.1 + 1);
    }
    mount.state().mount.fail_inode_write_for_tests(ino, 0);
    assert!(inode.removexattr("user.large").is_err());
    assert_eq!(inode.getxattr("user.large"), Ok(value));
    assert_eq!(usage(&sb), charged);
    assert_eq!(mount.state().mount.state_free_inodes(), free - 1);

    inode.removexattr("user.large").unwrap();
    assert_eq!(usage(&sb), before);
    assert_eq!(mount.state().mount.state_free_inodes(), free);
    sb.sync_fs(true).unwrap();
    common::unmount(&sb);
    assert_eq!(e2fsck_clean(&disk.snapshot()), Some(true));
}
