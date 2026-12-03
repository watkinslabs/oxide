//! In-flight engine against a real split ring and an emulated device that
//! answers whichever commands it chooses, in any order.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::cell::RefCell;

use super::engine::{Engine, Orphans, QueueKind};
use super::ring::CommandRing;
use super::slots::Slots;
use super::{RuntimeCmd, SubmitFence};

const QUEUE_SIZE: u16 = 64;
const SLOTS: usize = 16;
const DESC_BYTES: usize = 16;
const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;
const BDF: pci::Bdf = pci::Bdf { segment: 0, bus: 0, device: 0, function: 0 };

#[repr(align(4096))]
struct Page([u8; 4096]);

/// Device side of one split ring: sees published heads, answers them.
struct Device { desc: Box<Page>, avail: Box<Page>, used: Box<Page>, _notify: Box<u16>, seen: u16, used_idx: u16 }

fn rd16(p: &Page, off: usize) -> u16 { u16::from_le_bytes([p.0[off], p.0[off + 1]]) }

impl Device {
    fn new() -> (Self, virtio::VirtioSplitQueue) {
        let mut dev = Self { desc: Box::new(Page([0; 4096])), avail: Box::new(Page([0; 4096])),
            used: Box::new(Page([0; 4096])), _notify: Box::new(0), seen: 0, used_idx: 0 };
        let res = virtio::VirtQueueResource { index: 0, size: QUEUE_SIZE, desc_pa: dev.desc.0.as_ptr() as u64,
            driver_pa: dev.avail.0.as_ptr() as u64, device_pa: dev.used.0.as_ptr() as u64,
            notify_va: &mut *dev._notify as *mut u16 as u64, notify_off: 0 };
        let vq = virtio::VirtioSplitQueue::new(res, 0).unwrap();
        (dev, vq)
    }

    /// Heads published since the last call, in ring order.
    fn take_heads(&mut self) -> Vec<u16> {
        let idx = rd16(&self.avail, 2);
        let mut heads = Vec::new();
        while self.seen != idx {
            heads.push(rd16(&self.avail, 4 + 2 * (self.seen % QUEUE_SIZE) as usize));
            self.seen = self.seen.wrapping_add(1);
        }
        heads
    }

    fn desc(&self, i: u16) -> (u64, u32, u16, u16) {
        let o = i as usize * DESC_BYTES;
        let d = &self.desc.0;
        (u64::from_le_bytes(d[o..o + 8].try_into().unwrap()), u32::from_le_bytes(d[o + 8..o + 12].try_into().unwrap()),
         u16::from_le_bytes([d[o + 12], d[o + 13]]), u16::from_le_bytes([d[o + 14], d[o + 15]]))
    }

    /// Command type word of the header the chain at `head` names.
    fn cmd_type(&self, head: u16) -> u32 {
        // SAFETY: hhdm 0 and borrowed slots make the header address the test
        // slot memory the engine encoded into.
        unsafe { core::ptr::read_volatile(self.desc(head).0 as *const u32) }
    }

    /// Write `resp` into the chain's reply descriptor (if any) and retire it.
    fn answer(&mut self, head: u16, resp: u32) {
        let mut i = head;
        loop {
            let (addr, _, flags, next) = self.desc(i);
            // SAFETY: the reply descriptor names the slot's reply area.
            if flags & DESC_F_WRITE != 0 { unsafe { core::ptr::write_volatile(addr as *mut u32, resp); } }
            if flags & DESC_F_NEXT == 0 { break; }
            i = next;
        }
        let slot = 4 + 8 * (self.used_idx % QUEUE_SIZE) as usize;
        self.used.0[slot..slot + 4].copy_from_slice(&(head as u32).to_le_bytes());
        self.used.0[slot + 4..slot + 8].copy_from_slice(&24u32.to_le_bytes());
        self.used_idx = self.used_idx.wrapping_add(1);
        self.used.0[2..4].copy_from_slice(&self.used_idx.to_le_bytes());
    }
}

struct Harness { dev: Device, vq: virtio::VirtioSplitQueue, engine: Engine, ring: RefCell<CommandRing>,
    cursor: RefCell<Vec<RuntimeCmd>>, _mem: Box<[Page]> }

impl Harness {
    fn new() -> Self {
        let (dev, vq) = Device::new();
        let mem: Box<[Page]> = (0..SLOTS).map(|_| Page([0; 4096])).collect();
        let mut engine = Engine::new(QueueKind::Ctrl);
        engine.set_slots(Slots::borrowed(mem.as_ptr() as u64, super::layout::CTRL_SLOT_BYTES, SLOTS));
        Self { dev, vq, engine, ring: RefCell::new(CommandRing::new()), cursor: RefCell::new(Vec::new()), _mem: mem }
    }

    fn pass(&mut self) {
        let (ring, cursor) = (&self.ring, &self.cursor);
        self.engine.pass(&mut self.vq, (0, BDF), || ring.borrow_mut().pop(), |e| ring.borrow_mut().unpop(e),
            |c| cursor.borrow_mut().push(c)).unwrap();
    }
}

fn flush(id: u32) -> RuntimeCmd { RuntimeCmd::Flush { res_id: id, x: 0, y: 0, w: 1, h: 1 } }

fn fenced_submit() -> (RuntimeCmd, Arc<dma_buf::DmaFence>) {
    let fence = dma_buf::DmaFence::new(91, 0, drm::VIRTGPU_FENCE_DRIVER, drm::VIRTGPU_FENCE_TIMELINE);
    (RuntimeCmd::Submit3d { context_id: 2, ring_idx: 0, payload: Arc::new(alloc::vec![0; 8]),
        fence: Some(SubmitFence(drm::VirtgpuFence { fence: fence.clone(), ring_info: false })) }, fence)
}

/// Distinct hosted page runs per test (the hosted release log is global).
fn pages(pa: u64) -> drm::dumb::GuestPages { drm::dumb::GuestPages::hosted(pa, 0).unwrap() }

#[test]
fn released_pages_wait_for_the_unref_and_every_earlier_command_answer() {
    let mut h = Harness::new();
    let (submit, fence) = fenced_submit();
    const PA: u64 = 0x7100_0000;
    h.ring.borrow_mut().push_if_space(&[submit]);
    h.ring.borrow_mut().push_release(&[RuntimeCmd::Unref { res_id: 7 }], Some(pages(PA)));
    h.pass();
    let heads = h.dev.take_heads();
    assert_eq!(heads.len(), 2, "the fenced submit does not hold back the unref");
    assert_eq!(h.dev.cmd_type(heads[1]), crate::VIRTIO_GPU_CMD_RESOURCE_UNREF);
    assert!(!drm::dumb::hosted_released(PA), "pages returned before the device answered anything");
    // The host answers the unref; the earlier fenced submit is still on the GPU.
    h.dev.answer(heads[1], crate::VIRTIO_GPU_RESP_OK_NODATA);
    h.pass();
    assert!(!drm::dumb::hosted_released(PA), "pages returned while an earlier command can still reach them");
    assert!(!fence.is_signaled());
    h.dev.answer(heads[0], crate::VIRTIO_GPU_RESP_OK_NODATA);
    h.pass();
    assert!(fence.is_signaled() && fence.status() == 1);
    assert!(drm::dumb::hosted_released(PA));
    assert!(h.engine.idle());
}

#[test]
fn a_fenced_command_does_not_stall_the_commands_behind_it() {
    let mut h = Harness::new();
    let (submit, fence) = fenced_submit();
    h.ring.borrow_mut().push_if_space(&[submit, flush(1), flush(2)]);
    h.pass();
    let heads = h.dev.take_heads();
    assert_eq!(heads.len(), 3);
    assert_eq!(h.engine.in_flight(), 3);
    h.dev.answer(heads[2], crate::VIRTIO_GPU_RESP_OK_NODATA);
    h.dev.answer(heads[1], crate::VIRTIO_GPU_RESP_OK_NODATA);
    h.pass();
    assert_eq!(h.engine.in_flight(), 1);
    assert!(!fence.is_signaled());
    // More work flows while the fenced job runs.
    h.ring.borrow_mut().push_if_space(&[flush(3)]);
    h.pass();
    assert_eq!(h.dev.take_heads().len(), 1);
    assert_eq!(h.engine.in_flight(), 2);
}

#[test]
fn a_long_running_fenced_job_neither_fails_nor_quiesces_anything() {
    let mut h = Harness::new();
    let (submit, fence) = fenced_submit();
    h.ring.borrow_mut().push_if_space(&[submit]);
    // However many times the worker wakes before the host GPU finishes,
    // the command stays in flight and nothing errors.
    for _ in 0..1000 { h.pass(); }
    assert!(!fence.is_signaled() && fence.status() == 0);
    let head = h.dev.take_heads()[0];
    h.dev.answer(head, crate::VIRTIO_GPU_RESP_OK_NODATA);
    h.pass();
    assert_eq!(fence.status(), 1);
    h.ring.borrow_mut().push_if_space(&[flush(1)]);
    h.pass();
    assert_eq!(h.dev.take_heads().len(), 1, "the device still takes commands");
}

#[test]
fn slots_bound_what_is_in_flight_and_answers_refill_them() {
    let mut h = Harness::new();
    let cmds: Vec<_> = (0..SLOTS as u32 + 4).map(flush).collect();
    h.ring.borrow_mut().push_if_space(&cmds);
    h.pass();
    let heads = h.dev.take_heads();
    assert_eq!(heads.len(), SLOTS);
    assert_eq!(h.ring.borrow().len(), 4);
    for &head in &heads[..3] { h.dev.answer(head, crate::VIRTIO_GPU_RESP_OK_NODATA); }
    h.pass();
    assert_eq!(h.dev.take_heads().len(), 3);
    assert_eq!(h.ring.borrow().len(), 1);
    assert_eq!(h.engine.in_flight(), SLOTS);
}

#[test]
fn a_cursor_update_waits_for_its_transfer_and_flush_answers() {
    let mut h = Harness::new();
    h.ring.borrow_mut().push_if_space(&[
        RuntimeCmd::Transfer { res_id: 5, x: 0, y: 0, w: 4, h: 4, off: 0 }, flush(5),
        RuntimeCmd::QueueCursorUpdate { res_id: 5, w: 4, h: 4, x: 1, y: 2, hot_x: 0, hot_y: 0 },
    ]);
    h.pass();
    let heads = h.dev.take_heads();
    assert_eq!(heads.len(), 2, "the barrier itself is never sent");
    h.dev.answer(heads[0], crate::VIRTIO_GPU_RESP_OK_NODATA);
    h.pass();
    assert!(h.cursor.borrow().is_empty());
    h.dev.answer(heads[1], crate::VIRTIO_GPU_RESP_OK_NODATA);
    h.pass();
    assert_eq!(*h.cursor.borrow(), [RuntimeCmd::UpdateCursor { res_id: 5, w: 4, h: 4, x: 1, y: 2, hot_x: 0, hot_y: 0 }]);
}

#[test]
fn a_stopped_engine_fails_its_fences_and_keeps_reachable_memory_until_reset() {
    let mut h = Harness::new();
    let (submit, fence) = fenced_submit();
    const PA: u64 = 0x7200_0000;
    h.ring.borrow_mut().push_if_space(&[submit]);
    h.ring.borrow_mut().push_release(&[], Some(pages(PA)));
    h.pass();
    let mut orphans = Orphans::default();
    h.engine.abandon(&mut orphans);
    assert_eq!(fence.status(), -(syscall::errno::Errno::Enodev.as_i32()));
    assert!(!drm::dumb::hosted_released(PA));
    assert_eq!((orphans.pages.len(), orphans.slots.len()), (1, 1));
    orphans.release(true);
    assert!(drm::dumb::hosted_released(PA));
}

#[test]
fn an_unconfirmed_reset_keeps_the_orphaned_pages() {
    const PA: u64 = 0x7300_0000;
    let orphans = Orphans { pages: alloc::vec![pages(PA)], ..Default::default() };
    orphans.release(false);
    assert!(!drm::dumb::hosted_released(PA));
}

#[test]
fn a_release_with_nothing_in_flight_returns_its_pages_at_once() {
    let mut h = Harness::new();
    const PA: u64 = 0x7400_0000;
    h.ring.borrow_mut().push_release(&[], Some(pages(PA)));
    h.pass();
    assert!(drm::dumb::hosted_released(PA));
    assert!(h.engine.idle() && h.ring.borrow().is_empty());
}

#[test]
fn an_answered_fence_completes_the_earlier_fences_of_its_timeline() {
    let mut h = Harness::new();
    let (a, fa) = fenced_submit();
    let (b, fb) = fenced_submit();
    h.ring.borrow_mut().push_if_space(&[a, b]);
    h.pass();
    let heads = h.dev.take_heads();
    assert_eq!(fa.context(), fb.context());
    assert!(fb.is_later(&fa));
    h.dev.answer(heads[1], crate::VIRTIO_GPU_RESP_OK_NODATA);
    h.pass();
    assert!(fb.is_signaled() && fa.is_signaled(), "a later point signaled before an earlier one");
    h.dev.answer(heads[0], crate::VIRTIO_GPU_RESP_OK_NODATA);
    h.pass();
    assert!(h.engine.idle());
}
