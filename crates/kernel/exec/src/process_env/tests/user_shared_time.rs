use super::*;

fn word(page: &[u8], off: usize) -> u32 { u32::from_le_bytes(page[off..off + 4].try_into().unwrap()) }

/// Lock-free reader of one record: High1Time, LowPart, then High2Time; a
/// value is accepted only when the two high words agree.
fn accepted(h1: &[u8], low: &[u8], h2: &[u8], off: usize) -> Option<u64> {
    let (a, l, b) = (word(h1, off + HIGH1_TIME), word(low, off + LOW_PART), word(h2, off + HIGH2_TIME));
    (a == b).then_some((u64::from(a) << 32) | u64::from(l))
}

#[test]
fn clocks_encode_in_page_units() {
    assert_eq!(NT_EPOCH_TO_UNIX_EPOCH, 116_444_736_000_000_000);
    let t = SharedTime::from_clocks(1_500_000_123, 0);
    assert_eq!(t.interrupt, 15_000_001);
    assert_eq!(t.tick, 1500);
    assert_eq!(t.system, NT_EPOCH_TO_UNIX_EPOCH);
    // 2026-12-04T00:00:00Z.
    let t = SharedTime::from_clocks(0, 1_796_342_400_000_000_000);
    assert_eq!(t.system, NT_EPOCH_TO_UNIX_EPOCH + 17_963_424_000_000_000);
}

/// What a running program sees: the tick count's low word and the 64-bit
/// tick advance with boot time, and the deprecated low word mirrors it.
#[test]
fn a_reader_sees_the_tick_advance() {
    let mut page = [0u8; 0x1000];
    apply(&mut page, SharedTime::from_clocks(2_000_000_000, 0));
    let first = word(&page, TICK_COUNT_OFF + LOW_PART);
    apply(&mut page, SharedTime::from_clocks(2_016_000_000, 0));
    let second = word(&page, TICK_COUNT_OFF + LOW_PART);
    assert_eq!((first, second), (2000, 2016));
    assert_eq!(word(&page, TICK_COUNT_LOW_DEPRECATED_OFF), 2016);
    assert_eq!(accepted(&page, &page, &page, TICK_COUNT_OFF), Some(2016));
    assert_eq!(accepted(&page, &page, &page, INTERRUPT_TIME_OFF), Some(20_160_000));
}

#[test]
fn the_multiplier_keeps_scaled_readers_in_milliseconds() {
    let mut page = [0u8; 0x1000];
    apply_static(&mut page);
    apply(&mut page, SharedTime::from_clocks(7_000_000_000, 0));
    let quad = u64::from(word(&page, TICK_COUNT_OFF + LOW_PART)) | u64::from(word(&page, TICK_COUNT_OFF + HIGH1_TIME)) << 32;
    assert_eq!(quad * u64::from(word(&page, TICK_COUNT_MULTIPLIER_OFF)) >> 24, 7000);
}

/// Every interleaving of a reader's three loads with the writer's stores,
/// across a carry into the high word: an accepted value is never torn.
#[test]
fn no_reader_interleaving_accepts_a_torn_time() {
    let old = SharedTime { interrupt: 0x1_ffff_ffff, system: 0x7_ffff_ffff, tick: 0xffff_ffff };
    let new = SharedTime { interrupt: 0x2_0000_0001, system: 0x8_0000_0000, tick: 0x1_0000_0000 };
    let mut snaps = alloc::vec::Vec::new();
    let mut page = [0u8; 0x1000];
    apply(&mut page, old);
    snaps.push(page);
    for (off, v) in stores(new) { page[off..off + 4].copy_from_slice(&v.to_le_bytes()); snaps.push(page); }
    for (off, o, n) in [(INTERRUPT_TIME_OFF, old.interrupt, new.interrupt), (SYSTEM_TIME_OFF, old.system, new.system), (TICK_COUNT_OFF, old.tick, new.tick)] {
        for a in 0..snaps.len() { for b in a..snaps.len() { for c in b..snaps.len() {
            if let Some(v) = accepted(&snaps[a], &snaps[b], &snaps[c], off) {
                assert!(v == o || v == n, "torn value {v:#x} at record {off:#x} (loads at {a},{b},{c})");
            }
        }}}
    }
}

/// The writer's per-record order, named directly.
#[test]
fn each_record_stores_high2_then_low_then_high1() {
    let s = stores(SharedTime { interrupt: 1, system: 2, tick: 3 });
    for rec in [INTERRUPT_TIME_OFF, SYSTEM_TIME_OFF, TICK_COUNT_OFF] {
        let at = |w: usize| s.iter().position(|(o, _)| *o == rec + w).unwrap();
        assert!(at(HIGH2_TIME) < at(LOW_PART) && at(LOW_PART) < at(HIGH1_TIME), "record {rec:#x}");
    }
}

/// Time records sit outside every static field the page builder fills.
#[test]
fn time_fields_do_not_overlap_static_fields() {
    let mut page = super::super::user_shared_data::page_bytes().unwrap();
    let before = page.clone();
    apply(&mut page, SharedTime { interrupt: u64::MAX, system: u64::MAX, tick: u64::MAX });
    for (i, (a, b)) in before.iter().zip(page.iter()).enumerate() {
        if a != b { assert!(i < 0x020 || (TICK_COUNT_OFF..TICK_COUNT_OFF + 12).contains(&i), "time store hit static byte {i:#x}"); }
    }
}
