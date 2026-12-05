// Provenance: HD-Audio stream status. Buffer-completion (bit 2 of the
// stream status byte) latches when the DMA engine finishes a buffer
// descriptor entry carrying interrupt-on-completion, one per period here;
// FIFO and descriptor errors are separate bits and report no period.

use super::*;
use crate::uapi::{SD_INT_DESC_ERR, SD_INT_FIFO_ERR};

#[test]
fn only_buffer_completion_reports_a_period() {
    assert!(completed(SD_INT_COMPLETE as u8));
    assert!(completed((SD_INT_COMPLETE | SD_INT_FIFO_ERR) as u8));
    assert!(!completed(SD_INT_FIFO_ERR as u8));
    assert!(!completed(SD_INT_DESC_ERR as u8));
}

#[test]
fn one_work_item_drains_every_completion_recorded_before_it_runs() {
    let p = Pending::new();
    assert!(p.note(1 << 4), "the first completion queues the work");
    assert!(!p.note(1 << 0), "later ones ride the queued item");
    assert_eq!(p.take(), (1 << 4) | 1);
    assert_eq!(p.take(), 0);
    assert!(!p.note(0));
}

#[test]
fn a_completion_during_the_work_queues_it_again() {
    let p = Pending::new();
    assert!(p.note(1 << 4));
    assert_eq!(p.take(), 1 << 4);
    assert!(p.note(1 << 4), "recorded after the claim: needs another run");
    assert_eq!(p.take(), 1 << 4);
}

#[test]
fn a_failed_queue_is_retried_by_the_next_completion() {
    let p = Pending::new();
    assert!(p.note(1 << 1));
    p.unqueue();
    assert!(p.note(1 << 2));
    assert_eq!(p.take(), (1 << 1) | (1 << 2));
}

#[test]
fn descriptor_indices_map_back_to_pcm_devices() {
    // Output descriptors 4..8 serve playback devices 0..3 in order.
    let indices = [4u8, 5, 6, 7];
    let got: alloc::vec::Vec<u32> = devices((1 << 5) | (1 << 7) | 1, &indices).collect();
    assert_eq!(got, [1, 3]);
    assert_eq!(devices(u32::MAX, &[40]).count(), 0, "an index beyond the mask is never reported");
}
