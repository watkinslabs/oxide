use alloc::collections::VecDeque;
use core::sync::atomic::Ordering;

use super::super::{irq, queue, ring};
use super::{key, QueueCtx, TEST_LOCK};
use crate::VirtioInputEvent;

const DEVICE_KEY_RAW: u32 = 0x4010_0000;
const EVENT_BYTES: usize = core::mem::size_of::<VirtioInputEvent>();
const USED_ELEM_BYTES: usize = core::mem::size_of::<virtio::queue::UsedElem>();
const RING_INDEX_OFF: usize = core::mem::size_of::<u16>();
const RING_ENTRIES_OFF: usize = RING_INDEX_OFF + core::mem::size_of::<u16>();
const USED_ID_OFF: usize = 0;
const USED_LEN_OFF: usize = core::mem::size_of::<u32>();
const TWO_ENTRY_QUEUE_SIZE: u16 = 2;
const SINGLE_ENTRY_QUEUE_SIZE: u16 = 1;
const INVALID_DESCRIPTOR_ID: u32 = 2;
const SHORT_COMPLETION_LEN: u32 = 1;

#[repr(align(16))]
struct Page([u8; hal::PAGE_SIZE_BYTES as usize]);

struct Fixture {
    desc: Page,
    avail: Page,
    used: Page,
    frames: Page,
    notify: u16,
}

impl Fixture {
    fn new() -> Self {
        Self {
            desc: Page([0; hal::PAGE_SIZE_BYTES as usize]),
            avail: Page([0; hal::PAGE_SIZE_BYTES as usize]),
            used: Page([0; hal::PAGE_SIZE_BYTES as usize]),
            frames: Page([0; hal::PAGE_SIZE_BYTES as usize]),
            notify: 0,
        }
    }

    fn context(&mut self, size: u16) -> QueueCtx {
        let eventq = virtio::VirtQueueResource {
            index: 0,
            size,
            desc_pa: self.desc.0.as_mut_ptr() as u64,
            driver_pa: self.avail.0.as_mut_ptr() as u64,
            device_pa: self.used.0.as_mut_ptr() as u64,
            notify_va: (&mut self.notify as *mut u16) as u64,
            notify_off: 0,
        };
        let mut eventq_owner = virtio::VirtioSplitQueue::new(eventq, 0).expect("event queue");
        let mut event_desc_slots = [u16::MAX; queue::MAX_EVENT_BUFFERS as usize];
        let event_buffers = queue::post_event_buffers(
            &mut eventq_owner,
            self.frames.0.as_mut_ptr() as u64,
            &mut event_desc_slots,
        ).expect("event buffers");
        QueueCtx {
            input: super::input_device(key(DEVICE_KEY_RAW)),
            event_batch: Some(alloc::vec::Vec::with_capacity(size.into())),
            poll_again: false,
            bdf: pci::Bdf { segment: 0, bus: 0, device: 0, function: 0 },
            cfg_va: 0,
            hhdm: 0,
            eventq: Some(eventq_owner),
            buf_pa: self.frames.0.as_mut_ptr() as u64,
            buf_dma: self.frames.0.as_mut_ptr() as u64,
            event_buffers,
            event_desc_slots,
            statusq: None,
            status_buf_pa: 0,
            status_buf_dma: 0,
            status: super::super::status::StatusState::new(size)
                .expect("status state"),
            status_desc_slots: [u16::MAX; super::super::status::MAX_STATUS_DESCRIPTORS],
            pending_output: VecDeque::new(),
            eventq_failed: false,
        }
    }
}

fn write_u16(page: &mut Page, off: usize, value: u16) {
    // SAFETY: tests use aligned, in-page offsets.
    unsafe {
        core::ptr::write_volatile(page.0.as_mut_ptr().add(off) as *mut u16, value);
    }
}

fn write_u32(page: &mut Page, off: usize, value: u32) {
    // SAFETY: tests use aligned, in-page offsets.
    unsafe {
        core::ptr::write_volatile(page.0.as_mut_ptr().add(off) as *mut u32, value);
    }
}

fn assert_rejected_without_partial_delivery(fixture: &Fixture, ctx: &QueueCtx, before: u64) {
    assert!(ctx.eventq_failed);
    assert_eq!(fixture.notify, 0);
    assert_eq!(ring::DRAINED_EVENTS.load(Ordering::Relaxed), before);
}

#[test]
fn invalid_later_event_descriptor_rejects_entire_snapshot() {
    let _devices = crate::registry::own_device_table();
    let _guard = TEST_LOCK.lock();
    let mut fixture = Fixture::new();
    let mut ctx = fixture.context(TWO_ENTRY_QUEUE_SIZE);
    let before = ring::DRAINED_EVENTS.load(Ordering::Relaxed);

    write_u32(&mut fixture.used, RING_ENTRIES_OFF + USED_ID_OFF, 0);
    write_u32(
        &mut fixture.used,
        RING_ENTRIES_OFF + USED_LEN_OFF,
        EVENT_BYTES as u32,
    );
    write_u32(
        &mut fixture.used,
        RING_ENTRIES_OFF + USED_ELEM_BYTES + USED_ID_OFF,
        INVALID_DESCRIPTOR_ID,
    );
    write_u32(
        &mut fixture.used,
        RING_ENTRIES_OFF + USED_ELEM_BYTES + USED_LEN_OFF,
        EVENT_BYTES as u32,
    );
    write_u16(
        &mut fixture.used,
        RING_INDEX_OFF,
        TWO_ENTRY_QUEUE_SIZE,
    );

    let mut events = ctx.event_batch.take().expect("receive buffer");
    ring::retire(&mut ctx, &mut events);
    assert!(events.is_empty());

    assert_rejected_without_partial_delivery(&fixture, &ctx, before);
}

#[test]
fn duplicate_event_descriptor_rejects_entire_snapshot() {
    let _devices = crate::registry::own_device_table();
    let _guard = TEST_LOCK.lock();
    let mut fixture = Fixture::new();
    let mut ctx = fixture.context(TWO_ENTRY_QUEUE_SIZE);
    let before = ring::DRAINED_EVENTS.load(Ordering::Relaxed);

    write_u32(&mut fixture.used, RING_ENTRIES_OFF + USED_ID_OFF, 0);
    write_u32(
        &mut fixture.used,
        RING_ENTRIES_OFF + USED_LEN_OFF,
        EVENT_BYTES as u32,
    );
    write_u32(
        &mut fixture.used,
        RING_ENTRIES_OFF + USED_ELEM_BYTES + USED_ID_OFF,
        0,
    );
    write_u32(
        &mut fixture.used,
        RING_ENTRIES_OFF + USED_ELEM_BYTES + USED_LEN_OFF,
        EVENT_BYTES as u32,
    );
    write_u16(
        &mut fixture.used,
        RING_INDEX_OFF,
        TWO_ENTRY_QUEUE_SIZE,
    );

    let mut events = ctx.event_batch.take().expect("receive buffer");
    ring::retire(&mut ctx, &mut events);
    assert!(events.is_empty());

    assert_rejected_without_partial_delivery(&fixture, &ctx, before);
}

#[test]
fn short_event_completion_rejects_entire_snapshot() {
    let _devices = crate::registry::own_device_table();
    let _guard = TEST_LOCK.lock();
    let mut fixture = Fixture::new();
    let mut ctx = fixture.context(SINGLE_ENTRY_QUEUE_SIZE);
    let before = ring::DRAINED_EVENTS.load(Ordering::Relaxed);

    write_u32(&mut fixture.used, RING_ENTRIES_OFF + USED_ID_OFF, 0);
    write_u32(
        &mut fixture.used,
        RING_ENTRIES_OFF + USED_LEN_OFF,
        SHORT_COMPLETION_LEN,
    );
    write_u16(
        &mut fixture.used,
        RING_INDEX_OFF,
        SINGLE_ENTRY_QUEUE_SIZE,
    );

    let mut events = ctx.event_batch.take().expect("receive buffer");
    ring::retire(&mut ctx, &mut events);
    assert!(events.is_empty());

    assert_rejected_without_partial_delivery(&fixture, &ctx, before);
}

const FIRST_REL: u32 = 11;
const SECOND_REL: u32 = 22;
const THIRD_REL: u32 = 33;

fn complete_relative(ctx: &QueueCtx, value: u32) {
    let q = ctx.eventq.as_ref().expect("event queue").resource();
    // SAFETY: the hosted queue owns these aligned fixture pages. The device consumes
    // each available descriptor once, writes its posted buffer, and publishes used.idx last.
    unsafe {
        let used_idx = (q.device_pa as *mut u16).add(1);
        let seq = core::ptr::read_volatile(used_idx);
        let ring_pos = usize::from(seq % q.size);
        let head = core::ptr::read_volatile(
            (q.driver_pa as *const u16).add(2 + ring_pos),
        );
        let desc = (q.desc_pa as *const virtio::queue::Desc).add(usize::from(head));
        let dma = core::ptr::read_volatile(desc.cast::<u64>());
        core::ptr::write_volatile(dma as *mut VirtioInputEvent, VirtioInputEvent {
            ty: crate::EV_REL, code: input::REL_X, value,
        });
        let used = (q.device_pa + RING_ENTRIES_OFF as u64) as *mut u32;
        core::ptr::write_volatile(used.add(2 * ring_pos), u32::from(head));
        core::ptr::write_volatile(used.add(2 * ring_pos + 1), EVENT_BYTES as u32);
        core::ptr::write_volatile(used_idx, seq.wrapping_add(1));
    }
}

/// Buffers the driver has published that the device has not yet consumed.
fn posted_buffers(ctx: &QueueCtx) -> u16 {
    let q = ctx.eventq.as_ref().expect("event queue").resource();
    // SAFETY: the hosted queue owns these aligned fixture pages; the device
    // model compares the driver's published avail.idx with its own used.idx.
    unsafe {
        core::ptr::read_volatile((q.driver_pa as *const u16).add(1))
            .wrapping_sub(core::ptr::read_volatile((q.device_pa as *const u16).add(1)))
    }
}

fn poll_from_first_callback(_code: u16, value: i32) -> bool {
    if value == FIRST_REL as i32 {
        let contexts = super::CTXS.try_lock().expect("transport lock released before callback");
        complete_relative(contexts[0].as_ref().expect("queue"), THIRD_REL);
        drop(contexts);
        // A second CPU takes the eventq interrupt while this batch is in delivery.
        irq::recv_events();
    }
    true
}

#[test]
fn nested_interrupt_preserves_order_and_drains_completions_posted_during_delivery() {
    let _devices = crate::registry::own_device_table();
    let _guard = TEST_LOCK.lock();
    super::reset();
    let mut fixture = Fixture::new();
    let ctx = fixture.context(TWO_ENTRY_QUEUE_SIZE);
    complete_relative(&ctx, FIRST_REL);
    complete_relative(&ctx, SECOND_REL);
    super::CTXS.lock()[0] = Some(ctx);
    input::set_native_rel_hook(Some(poll_from_first_callback));
    irq::recv_events();
    input::set_native_rel_hook(None);

    let values: alloc::vec::Vec<_> = input::take_raw_input(0, usize::MAX).unwrap()
        .into_iter().map(|event| event.value as u32).collect();
    assert_eq!(values, [FIRST_REL, SECOND_REL, THIRD_REL]);
    super::reset();
}

#[test]
fn in_flight_batch_cannot_report_to_or_reassign_storage_to_replacement_queue() {
    let _devices = crate::registry::own_device_table();
    let _guard = TEST_LOCK.lock();
    super::reset();
    let mut fixture = Fixture::new();
    let ctx = fixture.context(TWO_ENTRY_QUEUE_SIZE);
    complete_relative(&ctx, FIRST_REL);
    complete_relative(&ctx, SECOND_REL);
    let old_id = ctx.input.input_id;
    super::CTXS.lock()[0] = Some(ctx);

    let mut reports = alloc::vec::Vec::new();
    irq::recv_events_slot(0, |device, event| {
        let accepted = ring::deliver_event(device, event);
        reports.push((event.value, accepted));
        if event.value == FIRST_REL {
            assert!(super::CTXS.try_lock().is_some());
            let key = key(DEVICE_KEY_RAW);
            let _ = queue::take_eventq(key).expect("installed transport");
            assert_eq!(input::remove_device(key), Some(0));
            super::CTXS.lock()[0] = Some(super::ctx(key));
        }
        accepted
    });
    assert_eq!(reports, [(FIRST_REL, true), (SECOND_REL, false)]);

    assert_ne!(input::device_handle(0).expect("replacement").input_id, old_id);
    assert!(input::take_raw_input(0, usize::MAX).unwrap().is_empty());
    let contexts = super::CTXS.lock();
    let ctx = contexts[0].as_ref().expect("replacement transport");
    assert_eq!(ctx.event_batch.as_ref().expect("replacement storage").capacity(),
        usize::from(super::queue().size));
    drop(contexts);
    super::reset();
}

const BURST_QUEUE_SIZE: u16 = 8;
const BURST_RINGS: u32 = 3;

/// KI-1276: the device fills every posted buffer before the driver runs at all.
/// The bound eventq interrupt callback must retire, deliver and repost the
/// whole ring itself; nothing is left for deferred work to refill.
#[test]
fn eventq_interrupt_reposts_every_buffer_before_the_device_needs_one() {
    let _devices = crate::registry::own_device_table();
    let _guard = TEST_LOCK.lock();
    super::reset();
    let mut fixture = Fixture::new();
    super::CTXS.lock()[0] = Some(fixture.context(BURST_QUEUE_SIZE));
    let eventq_irq = crate::transport_profile().q0_handler.expect("eventq interrupt callback");

    let total = u32::from(BURST_QUEUE_SIZE) * BURST_RINGS;
    for value in 1..=total {
        {
            let contexts = super::CTXS.lock();
            let ctx = contexts[0].as_ref().expect("queue");
            assert_ne!(posted_buffers(ctx), 0, "no posted buffer for event {value}: device drops the frame");
            complete_relative(ctx, value);
        }
        if value % u32::from(BURST_QUEUE_SIZE) == 0 {
            let contexts = super::CTXS.lock();
            assert_eq!(posted_buffers(contexts[0].as_ref().expect("queue")), 0, "ring exhausted");
            drop(contexts);
            eventq_irq.call();
        }
    }

    let contexts = super::CTXS.lock();
    let ctx = contexts[0].as_ref().expect("queue");
    assert!(!ctx.eventq_failed);
    assert_eq!(posted_buffers(ctx), BURST_QUEUE_SIZE, "every buffer reposted");
    drop(contexts);
    let values: alloc::vec::Vec<_> = input::take_raw_input(0, usize::MAX).unwrap()
        .into_iter().map(|event| event.value as u32).collect();
    assert_eq!(values, (1..=total).collect::<alloc::vec::Vec<_>>());
    super::reset();
}

#[test]
fn transport_binds_the_queue_callbacks_not_a_deferred_drain() {
    let profile = crate::transport_profile();
    let q0 = profile.q0_handler.expect("eventq callback");
    let q1 = profile.queue_plans[1].and_then(|plan| plan.msix_handler).expect("statusq callback");
    assert!(matches!(q0, virtio::VirtioQueueIrq::Bare(f) if core::ptr::fn_addr_eq(f, irq::recv_events as fn())));
    assert!(matches!(q1, virtio::VirtioQueueIrq::Bare(f) if core::ptr::fn_addr_eq(f, irq::recv_status as fn())));
}
