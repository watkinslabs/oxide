// Event-index completion handshake under a concurrent device (KI-1248).
// The device publishes used.idx, full barrier, reads used_event; the driver
// retires an entry, publishes used_event, reads used.idx. Exactly one of them
// must observe the other: either the driver sees the new entry or the device
// raises the completion interrupt. A lost round stalls the queue forever,
// because used_event only advances when the driver retires something.

use std::boxed::Box;
use std::sync::atomic::{fence, AtomicBool, AtomicU16, AtomicU64, Ordering};

use super::super::*;

const QSIZE: u16 = 8;
const ROUNDS: u64 = 1_000_000;
const USED_EVENT_OFF: usize = AVAIL_RING_OFF + QSIZE as usize;

#[repr(align(4096))]
struct Page([u8; 4096]);

fn page() -> Box<Page> { Box::new(Page([0; 4096])) }

/// Emulated device write of used element `idx` naming `head`, then used.idx.
fn publish_used(used: usize, idx: u16, head: u16) {
    let words = used as *mut u32;
    let slot = (idx % QSIZE) as usize;
    // SAFETY: `used` is a live test-owned 4 KiB page; slot < QSIZE keeps both
    // words of this used element inside the ring that follows flags/idx.
    unsafe {
        core::ptr::write_volatile(words.add(USED_RING_OFF + slot * DESC_WORDS), u32::from(head));
        core::ptr::write_volatile(words.add(USED_RING_OFF + slot * DESC_WORDS + 1), 8);
    }
    fence(Ordering::Release);
    // SAFETY: used.idx is the aligned second u16 of the test-owned used page.
    unsafe { (*((used as *const AtomicU16).add(1))).store(idx.wrapping_add(1), Ordering::Relaxed); }
}

fn read_used_event(avail: usize) -> u16 {
    // SAFETY: used_event sits after QSIZE avail heads inside the live test page.
    unsafe { (*((avail as *const AtomicU16).add(USED_EVENT_OFF))).load(Ordering::Relaxed) }
}

#[test]
#[cfg_attr(miri, ignore)]
fn event_index_retire_never_loses_a_concurrent_completion() {
    let (desc, avail, used) = (page(), page(), page());
    let mut notify = 0u16;
    let res = VirtQueueResource {
        index: 0, size: QSIZE, desc_pa: desc.0.as_ptr() as u64, driver_pa: avail.0.as_ptr() as u64,
        device_pa: used.0.as_ptr() as u64, notify_va: &mut notify as *mut u16 as u64, notify_off: 0,
    };
    let mut q = VirtioSplitQueue::new_with_features(res, 0, crate::VIRTIO_F_RING_EVENT_IDX).unwrap();
    let seg = [SplitQueueSeg { dma: 0x9000_0000, len: 8, device_writes: true }];
    let (avail_va, used_va) = (avail.0.as_ptr() as usize, used.0.as_ptr() as usize);
    let round = AtomicU64::new(0);
    let done = AtomicU64::new(0);
    let head_b = AtomicU16::new(0);
    let notified = AtomicBool::new(false);
    let mut lost = 0u64;
    std::thread::scope(|s| {
        s.spawn(|| {
            for r in 1..=ROUNDS {
                while round.load(Ordering::Acquire) != r { core::hint::spin_loop(); }
                for _ in 0..(r % 4) { core::hint::spin_loop(); }
                // SAFETY: used.idx is the aligned second u16 of the used page.
                let old = unsafe { (*((used_va as *const AtomicU16).add(1))).load(Ordering::Relaxed) };
                publish_used(used_va, old, head_b.load(Ordering::Relaxed));
                fence(Ordering::SeqCst);
                let event = read_used_event(avail_va);
                notified.store(vring_need_event(event, old.wrapping_add(1), old), Ordering::Relaxed);
                done.store(r, Ordering::Release);
            }
        });
        for r in 1..=ROUNDS {
            let a = q.submit_no_kick(&seg).unwrap();
            let b = q.submit_no_kick(&seg).unwrap();
            head_b.store(b, Ordering::Relaxed);
            publish_used(used_va, q.used_seen(), a);
            round.store(r, Ordering::Release);
            assert_eq!(q.pop_used().unwrap().map(|u| u.head), Some(a));
            let saw_b = q.pop_used().unwrap().is_some();
            while done.load(Ordering::Acquire) != r { core::hint::spin_loop(); }
            if !saw_b {
                if !notified.load(Ordering::Relaxed) { lost += 1; }
                assert_eq!(q.pop_used().unwrap().map(|u| u.head), Some(b));
            }
        }
    });
    assert_eq!(lost, 0, "completion neither seen by the driver nor notified: {lost}");
}
