// Queued readahead versus the inode's final put: the job runs after the
// submitter dropped its inode (and with it the inode's address-space pin).
use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use std::sync::Once;

use super::super::{readahead, Ext4FrameStore};

/// `hello.txt` in the miniature journaled fixture: 23 bytes, one page.
const HELLO_INO: u32 = 12;
const HELLO_LEN: u64 = 23;
const POOL: usize = 16 * 1024 * 1024;

fn boot_pmm() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let layout = std::alloc::Layout::from_size_align(POOL, 4096).unwrap();
        // SAFETY: non-zero, page-aligned layout leaked for the test process.
        let buf = unsafe { std::alloc::alloc_zeroed(layout) } as u64;
        assert!(buf != 0, "host pool alloc failed");
        let regions = [boot_info::BootMemRegion { base_pa: 0, len: POOL as u64,
            kind: boot_info::BootMemKind::Usable }];
        let info = boot_info::BootInfo { memmap_count: 1, memmap_ptr: regions.as_ptr(),
            seed: [0u8; 32], boot_ns: 0, rsdp_pa: 0, hhdm_offset: buf,
            framebuffer: boot_info::BootFramebuffer::EMPTY,
            dtb_pa: 0, dtb_len: 0, dtb_crc32: 0, bsp_lapic_id: 0, _pad: 0 };
        // SAFETY: regions outlive the call; hhdm_offset is the live host pool base.
        unsafe { pmm::setup::init_from_boot_info(&info).expect("pmm init"); }
        pmm::setup::init_page_meta(POOL as u64 / 4096);
    });
}

fn hello_store() -> (Arc<Ext4FrameStore>, Arc<vmm::FileRmap>) {
    use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
    boot_pmm();
    let image = include_bytes!("../../../../tests/mini-j.img");
    let dev = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    dev.submit_sync(&mut BlockRequest { op: BlockOp::Write, start_block: 0,
        len_blocks: image.len() as u32 / 512, buffer: image.to_vec(), ..Default::default() }).unwrap();
    let state = crate::rootfs::RootfsState::new(Arc::new(crate::Mount::open(dev).unwrap()));
    let generation = state.mount.read_inode(HELLO_INO).unwrap().generation;
    state.frame_store(HELLO_INO, generation, HELLO_LEN)
}

#[test]
fn queued_readahead_outlives_the_submitting_inode() {
    let (store, inode_pin) = hello_store();
    let job = readahead::prepare(&store, 0, 1).expect("live inode admits readahead");
    drop(inode_pin);
    job.run();
    assert!(store.mincore_page(0), "queued readahead must publish into its pinned mapping");
    assert!(!store.readahead_queued.load(Ordering::Acquire));
    assert_eq!(store.active_fills.load(Ordering::Acquire), 0);
}

#[test]
fn queued_readahead_is_refused_after_final_eviction_starts() {
    let (store, _inode_pin) = hello_store();
    let job = readahead::prepare(&store, 0, 1).expect("live inode admits readahead");
    store.evicting.store(true, Ordering::Release);
    job.run();
    assert!(!store.mincore_page(0), "an evicting mapping must not gain pages");
    assert_eq!(store.active_fills.load(Ordering::Acquire), 0);
}

#[test]
fn readahead_without_a_live_mapping_is_not_queued() {
    let (store, inode_pin) = hello_store();
    let rmap = Arc::downgrade(&inode_pin);
    drop(inode_pin);
    assert!(rmap.upgrade().is_none());
    assert!(readahead::prepare(&store, 0, 1).is_none());
    assert!(!store.readahead_queued.load(Ordering::Acquire));
}
