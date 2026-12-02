use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use vfs::fs::{superblock_from_filesystem, FileSystem, FsFlags, FsType};
use vfs::{default_file_ops, default_inode_ops, mk_mode, FileType, InodeBuilder, SuperBlock};

const MAGIC: u64 = 0x524f_4f54;

struct OrderFs {
    sb: Mutex<Weak<SuperBlock>>,
    root_saw_sb: AtomicBool,
}

impl OrderFs {
    fn new() -> Self {
        Self { sb: Mutex::new(Weak::new()), root_saw_sb: AtomicBool::new(false) }
    }
}

impl FileSystem for OrderFs {
    fn name(&self) -> &str { "root-order" }
    fn magic(&self) -> u64 { MAGIC }

    fn set_sb(&self, sb: Weak<SuperBlock>) -> vfs::KResult<()> {
        *self.sb.lock().unwrap() = sb;
        Ok(())
    }

    fn root(&self) -> Option<vfs::InodeHold> {
        let sb = self.sb.lock().unwrap().clone();
        self.root_saw_sb.store(sb.upgrade().is_some(), Ordering::Release);
        Some(vfs::InodeHold::adopt(InodeBuilder::new(1,
            mk_mode(FileType::Directory, 0o755), default_inode_ops(), default_file_ops())
            .sb(sb).build()))
    }
}

#[test]
fn backend_receives_superblock_before_building_root() {
    let fs = Arc::new(OrderFs::new());
    let ty = FsType::new("root-order", MAGIC, FsFlags::empty(),
        Box::new(|_, _, _, _, _, _| unreachable!()));
    let sb = superblock_from_filesystem(ty, fs.clone(), None, String::from("root-order"), 0)
        .expect("construct superblock");

    assert!(fs.root_saw_sb.load(Ordering::Acquire),
        "root construction must see its owning superblock");
    let root = sb.s_root_inode().expect("root inode");
    assert!(root.i_sb().is_some_and(|owner| Arc::ptr_eq(&owner, &sb)),
        "root inode is born in the superblock it joins");
}
