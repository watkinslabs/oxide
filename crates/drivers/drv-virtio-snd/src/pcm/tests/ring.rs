// Provenance: period-message model of the virtio sound transport. Each
// message carries one period of the ring; the device completes it once it
// has consumed the data; the hardware position is the count of completed
// periods. Data written before START waits in the ring and is sent on START.
use super::*;

#[test]
fn geometry_is_whole_periods_inside_the_area() {
    assert_eq!(Ring::new(1024, 4096, 4096, 128).map(|r| r.periods), Some(4));
    assert_eq!(Ring::new(1000, 4096, 4096, 128), None);
    assert_eq!(Ring::new(1024, 8192, 4096, 128), None);
    assert_eq!(Ring::new(64, 4096, 4096, 32), None, "more periods than message slots");
    assert_eq!(Ring::new(0, 4096, 4096, 128), None);
}

#[test]
fn prefill_before_start_is_kept_and_sent_in_whole_periods() {
    let mut r = Ring::new(1024, 4096, 4096, 128).unwrap();
    let (off, take) = r.write_span(3000);
    assert_eq!((off, take), (0, 3000));
    r.wrote(take);
    let mut slots = alloc::vec::Vec::new();
    while let Some(slot) = r.next_message() { slots.push(slot); r.sent(); }
    assert_eq!(slots, [0, 1], "the partial third period waits for more data");
    assert_eq!(r.in_flight(), 2);
}

#[test]
fn a_full_ring_refuses_more_until_the_device_completes() {
    let mut r = Ring::new(1024, 4096, 4096, 128).unwrap();
    r.wrote(4096);
    assert_eq!(r.write_span(10).1, 0);
    while r.next_message().is_some() { r.sent(); }
    assert!(r.completed());
    assert_eq!(r.hw, 1024);
    assert_eq!(r.write_span(2000), (0, 1024), "the freed first period, after the wrap");
    r.wrote(1024);
    assert_eq!(r.next_message(), Some(0), "slot 0 reused after its completion");
}

#[test]
fn completions_never_pass_what_was_sent() {
    let mut r = Ring::new(512, 2048, 4096, 128).unwrap();
    assert!(!r.completed());
    r.wrote(512);
    r.sent();
    assert!(r.completed());
    assert!(!r.completed());
    assert_eq!(r.hw, 512);
}

#[test]
fn mmap_appl_is_clamped_to_one_ring_ahead_of_the_hardware() {
    let mut r = Ring::new(1024, 4096, 4096, 128).unwrap();
    r.set_appl(10_000);
    assert_eq!(r.appl, 4096);
    while r.next_message().is_some() { r.sent(); }
    assert_eq!(r.in_flight(), 4);
    r.reset();
    assert_eq!((r.appl, r.queued, r.hw), (0, 0, 0));
}
