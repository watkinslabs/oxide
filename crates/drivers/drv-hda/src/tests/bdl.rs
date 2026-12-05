// Provenance: BDL construction and the DMA ring arithmetic. A descriptor
// crossing a 4 KiB boundary, or a period that is not a whole number of
// 128-byte blocks, is rejected by the controller; the ring is the buffer the
// application negotiated, never a driver-chosen one.

use super::*;

#[test]
fn the_ring_is_exactly_the_negotiated_buffer() {
    assert_eq!(negotiated(1024, 8192, 16384), Some(Geometry { period_bytes: 1024, periods: 8 }));
    assert_eq!(negotiated(4096, 8192, 16384), Some(Geometry { period_bytes: 4096, periods: 2 }));
    assert_eq!(negotiated(4096, 16384, 16384).map(|g| g.buffer_bytes()), Some(16384));
}

#[test]
fn a_ring_the_controller_cannot_walk_exactly_is_refused() {
    assert_eq!(negotiated(4000, 8000, 16384), None, "period not a whole number of 128-byte blocks");
    assert_eq!(negotiated(1024, 3000, 16384), None, "buffer not a whole number of periods");
    assert_eq!(negotiated(4096, 32768, 16384), None, "buffer larger than the DMA area");
    assert_eq!(negotiated(4096, 4096, 16384), None, "one period cannot be refilled while it plays");
    assert_eq!(negotiated(0, 4096, 16384), None);
}

#[test]
fn one_entry_per_period_each_raising_an_interrupt() {
    let geometry = Geometry { period_bytes: 4096, periods: 4 };
    let entries = build(0x1000_0000, &geometry).expect("aligned buffer");
    assert_eq!(entries.len(), 4);
    assert!(entries.iter().all(|entry| entry.ioc));
    assert_eq!(entries[0].addr, 0x1000_0000);
    assert_eq!(entries[3].addr, 0x1000_3000);
    assert_eq!(geometry.buffer_bytes(), 16384);
}

#[test]
fn a_period_straddling_a_page_boundary_is_split_with_the_interrupt_last() {
    let geometry = Geometry { period_bytes: 2048, periods: 2 };
    // Starting 1 KiB into a page puts the second period across the boundary.
    let entries = build(0x1000_0400, &geometry).expect("split buffer");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0], Bdle { addr: 0x1000_0400, len: 2048, ioc: true });
    assert_eq!(entries[1], Bdle { addr: 0x1000_0c00, len: 1024, ioc: false });
    assert_eq!(entries[2], Bdle { addr: 0x1000_1000, len: 1024, ioc: true });
    // No descriptor crosses a 4 KiB boundary.
    assert!(entries.iter().all(|e| (e.addr & 0xfff) + u64::from(e.len) <= 0x1000));
    // Exactly one interrupt per period.
    assert_eq!(entries.iter().filter(|e| e.ioc).count(), 2);
}

#[test]
fn a_buffer_needing_more_descriptors_than_the_list_holds_is_refused() {
    let geometry = Geometry { period_bytes: 128, periods: BDL_MAX_ENTRIES as u32 + 1 };
    assert!(build(0x1000_0000, &geometry).is_none());
    assert!(build(0x1000_0000, &Geometry { period_bytes: 0, periods: 2 }).is_none());
    assert!(build(0x1000_0000, &Geometry { period_bytes: 128, periods: 0 }).is_none());
}

#[test]
fn a_descriptor_encodes_address_length_and_the_interrupt_flag() {
    assert_eq!(encode(&Bdle { addr: 0x1_2345_6789, len: 0x400, ioc: true }),
               [0x2345_6789, 0x1, 0x400, BDL_IOC]);
    assert_eq!(encode(&Bdle { addr: 0, len: 0, ioc: false })[3], 0);
}

#[test]
fn ring_offsets_advance_and_split_at_the_wrap() {
    assert_eq!(advance(1024, 1000, 24), 0);
    assert_eq!(advance(1024, 1000, 25), 1);
    assert_eq!(split_at_wrap(1024, 1000, 100), (24, 76));
    assert_eq!(split_at_wrap(1024, 0, 100), (100, 0));
}


// Provenance: HD-audio controllers take 2..32 periods per buffer; the ring
// may be large (hundreds of KiB) and its BDL must still fit one list page.
#[test]
fn the_largest_ring_at_the_most_periods_fits_one_bdl_page() {
    let buffer = 512 * 1024;
    assert!(negotiated(buffer / 33 / 128 * 128, buffer / 33 / 128 * 128 * 33, buffer).is_none(), "33 periods");
    let g = negotiated(buffer / 32, buffer, buffer).expect("32 periods of the largest ring");
    assert!(build(0x1000_0000, &g).is_some_and(|e| e.len() <= BDL_MAX_ENTRIES));
    let odd = negotiated(128 * 33, 128 * 33 * 31, buffer).expect("periods straddling pages");
    assert!(build(0x1000_0040, &odd).is_some_and(|e| e.len() <= BDL_MAX_ENTRIES));
}
