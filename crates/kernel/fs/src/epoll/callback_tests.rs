use alloc::sync::{Arc, Weak};
use sync::{Spinlock, TaskList};
use vfs::{File, FileOps, Inode, InodeBuilder, KResult, VfsError};
use super::{EpItem, epoll_data_of_inode, make_epoll_inode};

struct NotifyingPoll { item: Spinlock<Option<Weak<EpItem>>, TaskList> }

impl NotifyingPoll {
    fn notify(&self) {
        let item = self.item.lock().as_ref().and_then(Weak::upgrade).unwrap();
        assert!(item.state.try_lock().is_some(), "device callback entered with epitem locked");
        let ep = item.ep.upgrade().unwrap();
        assert!(ep.entries.try_lock().is_some(), "device callback entered with interest list locked");
        EpItem::queue(&item, false);
    }
}

impl FileOps for NotifyingPoll {
    fn read(&self, _: &Inode, _: u64, _: &mut [u8]) -> KResult<usize> { Err(VfsError::Einval) }
    fn write(&self, _: &Inode, _: u64, _: &[u8]) -> KResult<usize> { Err(VfsError::Einval) }
    fn poll(&self, _: &Inode) -> u32 { self.notify(); vfs::POLL_IN }
    fn poll_deadline_ns(&self, _: &File) -> Option<u64> { self.notify(); Some(0) }
}

#[test]
fn device_poll_callbacks_can_publish_readiness_without_epoll_lock_recursion() {
    let ep_inode = make_epoll_inode();
    let ep = epoll_data_of_inode(&ep_inode).unwrap();
    let ops = Arc::new(NotifyingPoll { item: Spinlock::new(None) });
    let inode = InodeBuilder::new(0x7f00_0043,
        vfs::mk_mode(vfs::FileType::CharDev, 0), vfs::default_inode_ops(), ops.clone()).build();
    let file = File::new(inode.clone(), vfs::Dentry::new_root(inode), vfs::OpenFlags::O_RDONLY);
    let item = EpItem::new(&ep, 9, 0, vfs::POLL_IN, 0, file.clone(), None);
    *ops.item.lock() = Some(Arc::downgrade(&item));
    ep.entries.lock().push(item.clone());
    ep.rescan_levels();
    assert!(item.queued.load(core::sync::atomic::Ordering::Acquire));
    assert_eq!(ep.next_poll_deadline(), Some(0));
    ep.queue_expired_deadlines(0);
}
