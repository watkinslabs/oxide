//! Ext4 fs-verity lifecycle on independently formatted media.

extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};
use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::FileSystem;
use vfs::{Dentry, File, FileIoctlCmd, FileIoctlReply, OpenFlags, SuperBlock, VfsError};

const SECTOR: u32 = 512;
const IMAGE_BYTES: u64 = 16 * 1024 * 1024;
static IMAGE_SEQUENCE: AtomicU32 = AtomicU32::new(0);

fn payload() -> Vec<u8> {
    (0..70_000).map(|index| (index as u8).wrapping_mul(29).wrapping_add(7)).collect()
}

fn formatted_disk(verity: bool) -> Arc<MemDisk<TaskList>> {
    let path = std::env::temp_dir().join(format!(
        "oxide-ext4-verity-{}-{}.img", std::process::id(),
        IMAGE_SEQUENCE.fetch_add(1, Ordering::Relaxed)));
    let file = std::fs::File::create_new(&path).expect("create verity image");
    file.set_len(IMAGE_BYTES).expect("size verity image");
    let features = if verity {
        "none,has_journal,extent,filetype,extra_isize,verity"
    } else {
        "none,has_journal,extent,filetype,extra_isize"
    };
    let output = std::process::Command::new("mke2fs").args([
        "-q", "-F", "-t", "ext4", "-b", "4096", "-I", "256", "-m", "0",
        "-O", features,
        "-E", "lazy_itable_init=0,lazy_journal_init=0",
    ]).arg(&path).output().expect("mke2fs required for verity qualification");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let image = std::fs::read(&path).expect("read verity image");
    std::fs::remove_file(path).expect("remove owned verity image");
    let blocks = image.len() as u64 / u64::from(SECTOR);
    let disk = MemDisk::new(SECTOR, blocks);
    disk.submit_sync(&mut BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: blocks as u32,
        buffer: image, ..Default::default()
    }).expect("seed verity image");
    disk
}

fn mount(disk: Arc<MemDisk<TaskList>>, dev: u64)
    -> (Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>)
{
    let device: Arc<dyn BlockDevice> = disk;
    let fs = ext4::rootfs::Ext4Mount::open(device).expect("mount verity image");
    let filesystem: Arc<dyn FileSystem> = fs.clone();
    let root = filesystem.root();
    let sb = common::realize_sb(filesystem, root, dev, String::from("ext4-verity"));
    (fs, sb)
}

fn readonly(inode: &vfs::InodeRef) -> vfs::FileRef {
    File::new(inode.clone(), Dentry::new_root(inode.clone()), OpenFlags::O_RDONLY)
}

fn flip_block(disk: &Arc<MemDisk<TaskList>>, physical: u64, block_size: u32) {
    let sectors = block_size / SECTOR;
    let start = physical * u64::from(sectors);
    let mut read = BlockRequest {
        op: BlockOp::Read, start_block: start, len_blocks: sectors,
        buffer: vec![0; block_size as usize], ..Default::default()
    };
    disk.submit_sync(&mut read).expect("read data block for corruption");
    read.buffer[0] ^= 0x80;
    read.op = BlockOp::Write;
    disk.submit_sync(&mut read).expect("corrupt data block");
}

fn check_offline(disk: &Arc<MemDisk<TaskList>>) {
    let blocks = disk.capacity_blocks();
    let mut request = BlockRequest {
        op: BlockOp::Read, start_block: 0, len_blocks: blocks as u32,
        buffer: vec![0; blocks as usize * SECTOR as usize], ..Default::default()
    };
    disk.submit_sync(&mut request).expect("snapshot sealed image");
    let path = std::env::temp_dir().join(format!(
        "oxide-ext4-verity-check-{}-{}.img", std::process::id(),
        IMAGE_SEQUENCE.fetch_add(1, Ordering::Relaxed)));
    std::fs::write(&path, request.buffer).expect("write checker image");
    let output = std::process::Command::new("e2fsck").args(["-fn"]).arg(&path)
        .output().expect("e2fsck required for verity qualification");
    std::fs::remove_file(path).expect("remove checker image");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
}

#[test]
fn enable_measure_metadata_remount_and_tamper_detection_share_one_owner() {
    common::boot_hosted_pmm();
    let disk = formatted_disk(true);
    let plain = payload();
    let (physical, tree_physical, ino, block_size);
    {
        let (fs, sb) = mount(disk.clone(), 0xE471_1666);
        let inode = fs.state().create_at(b"/sealed", 0o644).expect("create file");
        assert_eq!(inode.write(0, &plain), Ok(plain.len()));
        inode.i_mapping().expect("mapping").writeback().expect("writeback data");
        ino = ext4::rootfs::ext4_unwrap_ino(inode.ino());
        block_size = fs.state().mount.sb.block_size;
        let extents = fs.state().mount.extent_map(ino).expect("extent map");
        physical = extents[0].1;

        let file = readonly(&inode);
        file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
            FileIoctlCmd::EnableVerity(vfs::VerityEnableArg {
                hash_algorithm: fsverity::uapi::HASH_ALG_SHA256 as u32,
                block_size, salt: b"oxide-salt".to_vec(), signature: Vec::new(),
            })).expect("enable verity");
        let digest = match file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
            FileIoctlCmd::MeasureVerity).expect("measure") {
            FileIoctlReply::VerityDigest { algorithm, digest } => {
                assert_eq!(algorithm, fsverity::uapi::HASH_ALG_SHA256 as u16);
                digest
            }
            reply => panic!("unexpected measurement: {reply:?}"),
        };
        assert_eq!(digest.len(), fsverity::uapi::SHA256_DIGEST_SIZE);
        let descriptor = match file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
            FileIoctlCmd::ReadVerityMetadata {
                kind: fsverity::ioctl::VERITY_METADATA_TYPE_DESCRIPTOR,
                offset: 0, length: u64::MAX,
            }).expect("read descriptor") {
            FileIoctlReply::VerityMetadata(bytes) => bytes,
            reply => panic!("unexpected metadata: {reply:?}"),
        };
        assert_eq!(descriptor.len(), fsverity::uapi::DESCRIPTOR_SIZE);
        assert_eq!(&descriptor[fsverity::uapi::D_SIG_SIZE..fsverity::uapi::D_SIG_SIZE + 4], &[0; 4]);
        let tree = match file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
            FileIoctlCmd::ReadVerityMetadata {
                kind: fsverity::ioctl::VERITY_METADATA_TYPE_MERKLE_TREE,
                offset: 0, length: u64::MAX,
            }).expect("read Merkle tree") {
            FileIoctlReply::VerityMetadata(bytes) => bytes,
            reply => panic!("unexpected tree metadata: {reply:?}"),
        };
        assert!(!tree.is_empty(), "multi-block file must have a Merkle tree");
        assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
            FileIoctlCmd::ReadVerityMetadata {
                kind: fsverity::ioctl::VERITY_METADATA_TYPE_SIGNATURE,
                offset: 0, length: 1,
            }), Err(VfsError::Enodata));
        assert_eq!(inode.write(0, b"x"), Err(VfsError::Eperm));
        assert_eq!(inode.truncate(0), Err(VfsError::Eperm));
        assert_eq!(inode.fallocate(0, 0, block_size as u64), Err(VfsError::Eperm));
        let inode_ref = inode.inode().clone();
        let writable = File::new(inode_ref.clone(), Dentry::new_root(inode_ref), OpenFlags::O_RDWR);
        assert_eq!(writable.open_hook(), Err(VfsError::Eperm));
        let tree_logical = (fsverity::metadata_pos(plain.len() as u64) / u64::from(block_size)) as u32;
        let extents = fs.state().mount.extent_map(ino).expect("sealed extent map");
        tree_physical = extents.iter().find_map(|&(logical, physical, blocks, unwritten)| {
            (!unwritten && logical <= tree_logical && tree_logical < logical + blocks)
                .then_some(physical + u64::from(tree_logical - logical))
        }).expect("mapped Merkle-tree block");
        sb.sync_filesystem().expect("sync sealed filesystem");
    }
    check_offline(&disk);

    {
        let (fs, sb) = mount(disk.clone(), 0xE471_1667);
        let inode = fs.state().lookup_inode_any(b"/sealed").expect("sealed file after remount");
        readonly(&inode).open_hook().expect("open sealed file readonly");
        let mut readback = vec![0; plain.len()];
        assert_eq!(inode.read(0, &mut readback), Ok(plain.len()));
        assert_eq!(readback, plain);
        sb.sync_filesystem().expect("sync remounted filesystem");
    }

    flip_block(&disk, physical, block_size);
    let (fs, _sb) = mount(disk.clone(), 0xE471_1668);
    let inode = fs.state().lookup_inode_any(b"/sealed").expect("sealed file after corruption");
    readonly(&inode).open_hook().expect("descriptor remains readable");
    let mut byte = [0];
    assert_eq!(inode.read(0, &mut byte), Err(VfsError::Eio));

    flip_block(&disk, physical, block_size);
    flip_block(&disk, tree_physical, block_size);
    let (fs, _sb) = mount(disk, 0xE471_166A);
    let inode = fs.state().lookup_inode_any(b"/sealed").expect("sealed file after tree corruption");
    readonly(&inode).open_hook().expect("descriptor survives tree corruption");
    assert_eq!(inode.read(0, &mut byte), Err(VfsError::Eio));
}

#[test]
fn enable_requires_the_ext4_verity_feature_and_failed_publication_rolls_back() {
    common::boot_hosted_pmm();
    let arg = || vfs::VerityEnableArg {
        hash_algorithm: fsverity::uapi::HASH_ALG_SHA256 as u32,
        block_size: 4096, salt: Vec::new(), signature: Vec::new(),
    };
    {
        let (fs, _sb) = mount(formatted_disk(false), 0xE471_1669);
        let inode = fs.state().create_at(b"/unsupported", 0o644).expect("create file");
        let file = readonly(&inode);
        assert_eq!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
            FileIoctlCmd::EnableVerity(arg())), Err(VfsError::Eopnotsupp));
    }

    let disk = formatted_disk(true);
    let bytes = payload();
    {
        let (fs, sb) = mount(disk.clone(), 0xE471_1670);
        let inode = fs.state().create_at(b"/rollback", 0o644).expect("create rollback file");
        assert_eq!(inode.write(0, &bytes), Ok(bytes.len()));
        inode.i_mapping().expect("mapping").writeback().expect("writeback data");
        let file = readonly(&inode);
        let mut invalid = arg();
        invalid.signature = vec![0x55; 17];
        assert!(file.unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
            FileIoctlCmd::EnableVerity(invalid)).is_err());
        assert_eq!(inode.i_flags() & vfs::inode::S_VERITY, 0);
        let mut unchanged = vec![0; bytes.len()];
        assert_eq!(inode.read(0, &mut unchanged), Ok(bytes.len()));
        assert_eq!(unchanged, bytes);
        sb.sync_filesystem().expect("persist rollback state");
    }
    check_offline(&disk);

    {
        let (fs, sb) = mount(disk.clone(), 0xE471_1671);
        let inode = fs.state().lookup_inode_any(b"/rollback").expect("rollback file after remount");
        assert_eq!(inode.i_flags() & vfs::inode::S_VERITY, 0);
        let mut unchanged = vec![0; bytes.len()];
        assert_eq!(inode.read(0, &mut unchanged), Ok(bytes.len()));
        assert_eq!(unchanged, bytes);
        readonly(&inode).unlocked_ioctl(&vfs::IDENTITY, &vfs::Cred::root(),
            FileIoctlCmd::EnableVerity(arg())).expect("retry after remounted rollback");
        sb.sync_filesystem().expect("persist retried verity publication");
    }
    check_offline(&disk);

    let (fs, _sb) = mount(disk, 0xE471_1672);
    let inode = fs.state().lookup_inode_any(b"/rollback").expect("sealed retry after remount");
    readonly(&inode).open_hook().expect("open retried verity file");
    let mut verified = vec![0; bytes.len()];
    assert_eq!(inode.read(0, &mut verified), Ok(bytes.len()));
    assert_eq!(verified, bytes);
}
