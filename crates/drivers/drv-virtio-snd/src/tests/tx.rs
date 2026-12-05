// Provenance: virtio-snd playback. Every I/O message the driver queues on the
// TX queue covers one period; the device returns it on the used ring when the
// period has played, and the queue interrupt is where the driver learns it.
// The pointer reports the completed position inside the ring and never
// retires a message itself.

use super::*;
use crate::pcm::Ring;

const TX_KEY_RAW: u32 = 0x00a0_0000;
const TXQ_INDEX: u16 = 2;
const QUEUE_SIZE: u16 = 8;
const USED_IDX_OFF: usize = 2;
const USED_RING_OFF: usize = 4;
const USED_ELEM_BYTES: usize = 8;
const PERIOD: u32 = 256;
const BUFFER: u32 = 1024;
/// S16 stereo.
const FRAME_BYTES: u64 = 4;

#[repr(align(4096))]
struct Page([u8; 4096]);

#[test]
fn tx_completion_work_owns_reaping_and_the_pointer_only_reads() {
    let _guard = TEST_LOCK.lock();
    reset_test_state();
    let mut desc = Page([0; 4096]);
    let mut avail = Page([0; 4096]);
    let mut used = Page([0; 4096]);
    let mut notify = 0u16;
    let resource = virtio::VirtQueueResource {
        index: TXQ_INDEX, size: QUEUE_SIZE,
        desc_pa: desc.0.as_mut_ptr() as u64, driver_pa: avail.0.as_mut_ptr() as u64,
        device_pa: used.0.as_ptr() as u64, notify_va: &mut notify as *mut u16 as u64, notify_off: 0,
    };
    let mut txq = virtio::VirtioSplitQueue::new(resource, 0).unwrap();
    let mut ring = Ring::new(PERIOD, BUFFER, BUFFER, QUEUE_SIZE as u32).unwrap();
    ring.set_appl(u64::from(BUFFER));
    let mut heads = [0u16; 4];
    for head in heads.iter_mut() {
        *head = txq.submit_no_kick(&[virtio::SplitQueueSeg { dma: 0x1000, len: PERIOD, device_writes: false }]).unwrap();
        ring.sent();
    }
    let mut ctx = ctx(key(TX_KEY_RAW));
    ctx.txq = Some(txq);
    ctx.tx_ring = Some(ring);
    ctx.pcm_state = PcmState::Running;
    CTX.lock().push(ctx);
    let owner = owner_key(key(TX_KEY_RAW));

    // The device finished three of the four periods.
    put_u16(&mut used.0, USED_IDX_OFF, 3);
    for (slot, head) in heads.iter().take(3).enumerate() {
        put_u32(&mut used.0, USED_RING_OFF + slot * USED_ELEM_BYTES, u32::from(*head));
    }
    assert_eq!(crate::pcm::playback_pointer(owner), Some(0), "a pointer query retires nothing");
    crate::pcm::tx_complete();
    assert_eq!(crate::pcm::playback_pointer(owner), Some(3 * u64::from(PERIOD) / FRAME_BYTES));

    // The fourth completes the lap: the in-ring position wraps to zero and
    // the sound core, not the driver, counts the lap.
    put_u16(&mut used.0, USED_IDX_OFF, 4);
    put_u32(&mut used.0, USED_RING_OFF + 3 * USED_ELEM_BYTES, u32::from(heads[3]));
    crate::pcm::tx_complete();
    assert_eq!(crate::pcm::playback_pointer(owner), Some(0));
    assert_eq!(CTX.lock()[0].tx_ring.unwrap().in_flight(), 0);
    reset_test_state();
}
