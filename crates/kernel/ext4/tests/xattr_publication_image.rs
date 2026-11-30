//! Shared xattr admission and persistent value-reference publication.
extern crate alloc;
mod common;

use std::sync::{Arc, Barrier};

fn image(ea: bool) -> Vec<u8> {
    let mut image = include_bytes!("mini-j.img").to_vec();
    if ea {
        let sb = ext4::Superblock::parse(&image[1024..2048]).unwrap();
        image[1024 + 0x60..1024 + 0x64].copy_from_slice(&(sb.feature_incompat | 0x400).to_le_bytes());
        let sb = ext4::Superblock::parse(&image[1024..2048]).unwrap();
        ext4::csum::stamp_superblock_csum(&sb, &mut image[1024..2048]);
    }
    image
}

fn mount_with_disk(ea: bool) -> (Arc<common::crash::CrashDisk>, Arc<ext4::Mount>) {
    let disk = common::crash::CrashDisk::new(&image(ea), 512);
    let mount = ext4::Mount::open(disk.clone()).unwrap();
    mount.begin_batch();
    (disk, Arc::new(mount))
}

fn mount(ea: bool) -> Arc<ext4::Mount> { mount_with_disk(ea).1 }

fn acl(m: &ext4::Mount, ino: u32) -> u64 {
    let (raw, _) = m.read_inode_bytes(ino).unwrap();
    u64::from(u32::from_le_bytes(raw[0x68..0x6c].try_into().unwrap()))
        | u64::from(u16::from_le_bytes(raw[0x76..0x78].try_into().unwrap())) << 32
}

#[test]
fn concurrent_shared_block_gets_and_puts_preserve_every_reference() {
    common::boot_hosted_pmm();
    let m = mount(false);
    let seed = m.create_file(2, b"seed", 0o600, 0, 0).unwrap();
    let free = m.state_free_blocks();
    let entries = vec![("user.large".into(), vec![0x41; 300])];
    m.store_xattrs(seed, &entries).unwrap();
    let block = acl(&m, seed);
    assert_ne!(block, 0);
    let owners: Vec<_> = (0..16).map(|index| {
        m.create_file(2, format!("owner{index}").as_bytes(), 0o600, 0, 0).unwrap()
    }).collect();
    let start = Barrier::new(owners.len());
    std::thread::scope(|scope| {
        for &ino in &owners {
            let (m, entries, start) = (&m, &entries, &start);
            scope.spawn(move || { start.wait(); m.store_xattrs(ino, entries).unwrap(); });
        }
    });
    for &ino in &owners { assert_eq!(acl(&m, ino), block); }
    let raw = m.read_meta_byte_range(block * u64::from(m.sb.block_size), m.sb.block_size as usize).unwrap();
    assert_eq!(u32::from_le_bytes(raw[4..8].try_into().unwrap()), 17);
    std::thread::scope(|scope| {
        for &ino in &owners {
            let (m, start) = (&m, &start);
            scope.spawn(move || { start.wait(); m.store_xattrs(ino, &[]).unwrap(); });
        }
    });
    let raw = m.read_meta_byte_range(block * u64::from(m.sb.block_size), m.sb.block_size as usize).unwrap();
    assert_eq!(u32::from_le_bytes(raw[4..8].try_into().unwrap()), 1);
    let store = vfs::SimpleXattrs::new();
    m.load_xattrs(seed, &store).unwrap();
    assert_eq!(store.get("user.large"), Some(vec![0x41; 300]));
    m.store_xattrs(seed, &[]).unwrap();
    assert_eq!(m.state_free_blocks(), free);
}

#[test]
fn failed_ea_reclaim_clears_source_reference_once_and_keeps_recovery_owner() {
    common::boot_hosted_pmm();
    let (disk, m) = mount_with_disk(true);
    let free_inodes = m.state_free_inodes();
    let ino = m.create_anonymous(2, 0o600).unwrap();
    m.store_xattrs(ino, &[("user.value".into(), vec![0x67; 5000])]).unwrap();
    let block = acl(&m, ino);
    let raw = m.read_meta_byte_range(block * u64::from(m.sb.block_size), m.sb.block_size as usize).unwrap();
    let ea = u32::from_le_bytes(raw[36..40].try_into().unwrap());
    assert_ne!(ea, 0);
    m.fail_free_block_after_for_tests(1);
    assert_eq!(m.free_orphan_inode(ino), Err(ext4::MountError::BlockIo));
    let raw = m.read_meta_byte_range(block * u64::from(m.sb.block_size), m.sb.block_size as usize).unwrap();
    assert_eq!(u32::from_le_bytes(raw[36..40].try_into().unwrap()), 0,
        "the same publication retires source entry and hidden value reference");
    let value = m.read_inode(ea).unwrap();
    assert_eq!(value.links_count, 0);
    assert_eq!(m.read_sb_last_orphan().unwrap(), ea);
    m.commit_batch().unwrap();
    drop(m);
    let recovered = ext4::Mount::open(disk).unwrap();
    assert_eq!(recovered.read_sb_last_orphan().unwrap(), 0);
    assert_eq!(recovered.state_free_inodes(), free_inodes,
        "fresh recovery releases both the source orphan and detached EA inode exactly once");
}

#[test]
fn failed_new_sharer_publication_does_not_increment_existing_block() {
    common::boot_hosted_pmm();
    let m = mount(false);
    let first = m.create_file(2, b"first", 0o600, 0, 0).unwrap();
    let second = m.create_file(2, b"second", 0o600, 0, 0).unwrap();
    let entries = vec![("user.large".into(), vec![0x31; 300])];
    m.store_xattrs(first, &entries).unwrap();
    let block = acl(&m, first);
    let free = m.state_free_blocks();
    m.fail_inode_write_for_tests(second, 0);
    assert_eq!(m.store_xattrs(second, &entries), Err(ext4::MountError::BlockIo));
    assert_eq!(acl(&m, second), 0);
    let raw = m.read_meta_byte_range(block * u64::from(m.sb.block_size), m.sb.block_size as usize).unwrap();
    assert_eq!(u32::from_le_bytes(raw[4..8].try_into().unwrap()), 1);
    assert_eq!(m.state_free_blocks(), free);
    m.store_xattrs(second, &entries).unwrap();
    assert_eq!(acl(&m, second), block);
}

#[test]
fn failed_last_reference_detach_keeps_pointer_and_bitmap_owned() {
    common::boot_hosted_pmm();
    let m = mount(false);
    let ino = m.create_file(2, b"last", 0o600, 0, 0).unwrap();
    m.store_xattrs(ino, &[("user.large".into(), vec![0x23; 300])]).unwrap();
    let block = acl(&m, ino);
    let free = m.state_free_blocks();
    m.fail_inode_write_for_tests(ino, 0);
    assert_eq!(m.store_xattrs(ino, &[]), Err(ext4::MountError::BlockIo));
    assert_eq!(acl(&m, ino), block);
    assert_eq!(m.state_free_blocks(), free);
    m.store_xattrs(ino, &[]).unwrap();
    assert_eq!(acl(&m, ino), 0);
    assert_eq!(m.state_free_blocks(), free + 1);
}

#[test]
fn failed_first_free_preparation_preserves_ea_source_and_value_reference() {
    common::boot_hosted_pmm();
    let m = mount(true);
    let ino = m.create_anonymous(2, 0o600).unwrap();
    m.store_xattrs(ino, &[("user.value".into(), vec![0x39; 5000])]).unwrap();
    let block = acl(&m, ino);
    let raw = m.read_meta_byte_range(block * u64::from(m.sb.block_size), m.sb.block_size as usize).unwrap();
    let ea = u32::from_le_bytes(raw[36..40].try_into().unwrap());
    m.fail_next_free_block_for_tests();
    assert_eq!(m.free_orphan_inode(ino), Err(ext4::MountError::BlockIo));
    assert_eq!(acl(&m, ino), block);
    let raw = m.read_meta_byte_range(block * u64::from(m.sb.block_size), m.sb.block_size as usize).unwrap();
    assert_eq!(u32::from_le_bytes(raw[36..40].try_into().unwrap()), ea);
    let (value, _) = m.read_inode_bytes(ea).unwrap();
    assert_eq!(u32::from_le_bytes(value[0x24..0x28].try_into().unwrap()), 1);
    assert_eq!(m.read_sb_last_orphan().unwrap(), ino);
    m.free_orphan_inode(ino).unwrap();
    assert_eq!(m.read_sb_last_orphan().unwrap(), 0);
}

struct ReadFailureDisk {
    inner: Arc<common::crash::CrashDisk>,
    sector: std::sync::atomic::AtomicU64,
    failures: std::sync::atomic::AtomicU64,
}
impl block::BlockDevice for ReadFailureDisk {
    fn block_size(&self) -> u32 { self.inner.block_size() }
    fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
    fn submit_sync(&self, request: &mut block::BlockRequest) -> block::types::KResult<()> {
        use std::sync::atomic::Ordering;
        let sector = self.sector.load(Ordering::Acquire);
        if request.op == block::BlockOp::Read && request.start_block <= sector
            && sector < request.start_block + u64::from(request.len_blocks)
            && self.sector.compare_exchange(sector, u64::MAX, Ordering::AcqRel, Ordering::Acquire).is_ok()
        {
            self.failures.fetch_add(1, Ordering::Relaxed);
            return Err(block::types::BlockError::Eio);
        }
        self.inner.submit_sync(request)
    }
    fn flush(&self) -> block::types::KResult<()> { self.inner.flush() }
}

#[test]
fn failed_lazy_external_read_is_reported_and_retry_loads_the_persisted_value() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use vfs::fs::FileSystem;
    common::boot_hosted_pmm();
    let disk = Arc::new(ReadFailureDisk {
        inner: common::crash::CrashDisk::new(&image(false), 512),
        sector: AtomicU64::new(u64::MAX), failures: AtomicU64::new(0),
    });
    let (ino, block) = {
        let m = ext4::Mount::open(disk.clone()).unwrap();
        let ino = m.create_file(2, b"lazy", 0o600, 0, 0).unwrap();
        m.store_xattrs(ino, &[("user.large".into(), vec![0x42; 300])]).unwrap();
        (ino, acl(&m, ino))
    };
    let fs = ext4::rootfs::Ext4Mount::open(disk.clone()).unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let _sb = common::realize_sb(mount.clone(), mount.root(), 0xe472, "ext4".into());
    let inode = fs.state().wrap_file(ino).unwrap();
    fs.state().mount.drop_metadata_cache_for_tests();
    disk.sector.store(block * u64::from(fs.state().mount.sb.sectors_per_block()), Ordering::Release);
    assert_eq!(inode.getxattr("user.large"), Err(vfs::XattrError::Fs(vfs::VfsError::Eio)));
    assert_eq!(disk.failures.load(Ordering::Acquire), 1);
    assert_eq!(inode.getxattr("user.large"), Ok(vec![0x42; 300]),
        "failed lazy load must remain retryable instead of caching an empty set");
}

#[test]
fn concurrent_same_inode_attributes_survive_cache_publication_and_remount() {
    use vfs::fs::FileSystem;
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(&image(false), 512);
    let fs = ext4::rootfs::Ext4Mount::open(disk.clone()).unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let sb = common::realize_sb(mount.clone(), mount.root(), 0xe473, "ext4".into());
    let inode = fs.state().create_at(b"/shared", 0o600).unwrap();
    let ino = inode.ino() as u32;
    let start = Barrier::new(8);
    std::thread::scope(|scope| {
        for index in 0..8 {
            let (inode, start) = (&inode, &start);
            scope.spawn(move || {
                start.wait();
                inode.setxattr(&format!("user.key{index}"), vec![index as u8], true, false).unwrap();
            });
        }
    });
    for index in 0..8 { assert_eq!(inode.getxattr(&format!("user.key{index}")), Ok(vec![index as u8])); }
    sb.sync_fs(true).unwrap();
    drop((inode, sb, mount, fs));
    let reader = ext4::Mount::open(disk).unwrap();
    let persisted = vfs::SimpleXattrs::new();
    reader.load_xattrs(ino, &persisted).unwrap();
    for index in 0..8 { assert_eq!(persisted.get(&format!("user.key{index}")), Some(vec![index as u8])); }
}

fn check_failed_value_media(disk: &common::crash::CrashDisk, label: &str) {
    let path = std::env::temp_dir().join(format!("oxide-ea-preparation-{}-{label}.img", std::process::id()));
    std::fs::write(&path, disk.snapshot()).unwrap();
    let result = std::process::Command::new("e2fsck").args(["-f", "-n"]).arg(&path).output().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(result.status.success(), "{}{}", String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

#[test]
fn failed_new_value_parent_preparation_reclaims_every_provisional_reference() {
    common::boot_hosted_pmm();
    let (disk, m) = mount_with_disk(true);
    let ino = m.create_file(2, b"unpublished-value", 0o600, 0, 0).unwrap();
    let before = (m.state_free_inodes(), m.state_free_blocks());
    m.fail_inode_write_for_tests(ino, 0);
    assert_eq!(m.store_xattrs(ino, &[("user.value".into(), vec![0x6b; 5000])]), Err(ext4::MountError::BlockIo));
    assert_eq!((m.state_free_inodes(), m.state_free_blocks()), before);
    assert_eq!(acl(&m, ino), 0);
    m.commit_batch().unwrap();
    check_failed_value_media(&disk, "parent");
}

#[test]
fn failed_new_value_data_preparation_reclaims_its_hidden_inode() {
    common::boot_hosted_pmm();
    let (disk, m) = mount_with_disk(true);
    let ino = m.create_file(2, b"unwritten-value", 0o600, 0, 0).unwrap();
    let before = (m.state_free_inodes(), m.state_free_blocks());
    m.fail_next_data_write_for_tests();
    assert_eq!(m.store_xattrs(ino, &[("user.value".into(), vec![0x71; 5000])]), Err(ext4::MountError::BlockIo));
    assert_eq!((m.state_free_inodes(), m.state_free_blocks()), before);
    assert_eq!(acl(&m, ino), 0);
    m.commit_batch().unwrap();
    check_failed_value_media(&disk, "data");
}

#[test]
fn failed_replacement_preserves_all_old_ea_values_after_reopen() {
    common::boot_hosted_pmm();
    let (disk, m) = mount_with_disk(true);
    let ino = m.create_file(2, b"replace-values", 0o600, 0, 0).unwrap();
    let entries = vec![("user.first".into(), vec![0x41; 5000]),
        ("user.second".into(), vec![0x42; 6000])];
    m.store_xattrs(ino, &entries).unwrap();
    let before = (m.state_free_inodes(), m.state_free_blocks());
    m.fail_inode_write_for_tests(ino, 0);
    assert_eq!(m.store_xattrs(ino, &[("user.small".into(), vec![0x51])]), Err(ext4::MountError::BlockIo));
    assert_eq!((m.state_free_inodes(), m.state_free_blocks()), before);
    let observed = vfs::SimpleXattrs::new();
    m.load_xattrs(ino, &observed).unwrap();
    for (name, value) in &entries { assert_eq!(observed.get(name), Some(value.clone())); }
    assert_eq!(observed.get("user.small"), None);
    m.commit_batch().unwrap();
    drop(m);
    let reader = ext4::Mount::open(disk.clone()).unwrap();
    let observed = vfs::SimpleXattrs::new();
    reader.load_xattrs(ino, &observed).unwrap();
    for (name, value) in &entries { assert_eq!(observed.get(name), Some(value.clone())); }
    drop(reader);
    check_failed_value_media(&disk, "replace");
}

#[test]
fn access_acl_mode_and_storage_publish_together_and_failure_preserves_both() {
    use vfs::fs::FileSystem;
    use vfs::posix_acl::{AclEntry, AclType, ACL_USER_OBJ, ACL_USER, ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER, ACL_UNDEFINED_ID};
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(&image(false), 512);
    let fs = ext4::rootfs::Ext4Mount::open(disk.clone()).unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let sb = common::realize_sb(mount.clone(), mount.root(), 0xe474, "ext4".into());
    let inode = fs.state().create_at(b"/acl-mode", 0o600).unwrap();
    let ino = inode.ino() as u32;
    let entries = vec![
        AclEntry { tag: ACL_USER_OBJ, perm: 6, id: ACL_UNDEFINED_ID },
        AclEntry { tag: ACL_USER, perm: 4, id: 1000 },
        AclEntry { tag: ACL_GROUP_OBJ, perm: 4, id: ACL_UNDEFINED_ID },
        AclEntry { tag: ACL_MASK, perm: 4, id: ACL_UNDEFINED_ID },
        AclEntry { tag: ACL_OTHER, perm: 0, id: ACL_UNDEFINED_ID },
    ];
    let before = (inode.i_mode(), inode.ctime());
    fs.state().mount.fail_inode_write_for_tests(ino, 0);
    assert_eq!(inode.set_posix_acl(AclType::Access, Some(entries.clone()), &vfs::CreateCtx::root()), Err(vfs::VfsError::Eio));
    assert_eq!((inode.i_mode(), inode.ctime()), before);
    assert!(inode.getxattr(AclType::Access.xattr_name()).is_err());
    inode.set_posix_acl(AclType::Access, Some(entries.clone()), &vfs::CreateCtx::root()).unwrap();
    assert_eq!(inode.i_mode() & 0o777, 0o640);
    assert_eq!(vfs::posix_acl::from_xattr(&inode.getxattr(AclType::Access.xattr_name()).unwrap()).unwrap(), entries);
    fs.state().mount.commit_batch().unwrap();
    drop(inode); drop(sb); drop(mount); drop(fs);
    let reader = ext4::Mount::open(disk).unwrap();
    assert_eq!(reader.read_inode(ino).unwrap().mode & 0o777, 0o640);
    let attrs = vfs::SimpleXattrs::new();
    reader.load_xattrs(ino, &attrs).unwrap();
    assert_eq!(vfs::posix_acl::disk::from_disk(&attrs.get(AclType::Access.xattr_name()).unwrap()).unwrap(), entries);
}
