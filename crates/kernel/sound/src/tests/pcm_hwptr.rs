// Provenance: ALSA PCM hw_ptr update rules. The driver reports a position
// inside the ring; the core adds a lap when the position moves backwards,
// and a period-elapsed update that finds the position short of the next
// period after more than half a buffer of time counts the lap it missed.
// A jump of a buffer plus a period or more is rejected, not applied.

use super::*;

const G: Geometry = Geometry { buffer: 4096, period: 1024, rate: 48_000 };
/// Wall time of one period at `G`.
const PERIOD_NS: u64 = 1024 * NS_PER_SEC / 48_000;

fn started() -> Tracker {
    let mut t = Tracker::default();
    t.reset(0, G.period);
    t.start(0);
    t
}

#[test]
fn period_updates_count_every_lap_of_the_ring() {
    let mut t = started();
    let mut hw = 0;
    for step in 1..=12u64 {
        let pos = (step * G.period) % G.buffer;
        hw = t.advance(hw, pos, G, true, step * PERIOD_NS).expect("one period moves the pointer");
        assert_eq!(hw, step * G.period);
    }
}

#[test]
fn a_backwards_position_is_one_lap_for_a_plain_query() {
    let mut t = started();
    let hw = t.advance(0, 3000, G, false, PERIOD_NS).unwrap();
    assert_eq!(t.advance(hw, 500, G, false, 2 * PERIOD_NS), Some(G.buffer + 500));
}

#[test]
fn an_elapsed_update_at_the_same_position_after_a_full_ring_is_a_lap() {
    // The interrupt arrived a whole ring later at the position the pointer
    // already shows: a plain query would see no motion and lose the lap.
    let mut t = started();
    let hw = t.advance(0, 1024, G, true, PERIOD_NS).unwrap();
    let mut query = t;
    assert_eq!(query.advance(hw, 1024, G, false, 5 * PERIOD_NS), None, "a query cannot tell");
    assert_eq!(t.advance(hw, 1024, G, true, 5 * PERIOD_NS), Some(G.buffer + 1024));
}

#[test]
fn an_early_elapsed_update_without_elapsed_time_adds_no_lap() {
    let mut t = started();
    let hw = t.advance(0, 1024, G, true, PERIOD_NS).unwrap();
    assert_eq!(t.advance(hw, 1100, G, true, PERIOD_NS + 1000), Some(1100));
}

#[test]
fn an_implausible_jump_is_ignored() {
    let mut t = started();
    let hw = t.advance(0, 2048, G, false, PERIOD_NS).unwrap();
    // Backwards by one frame reads as a lap of buffer - 1 frames: plausible.
    assert_eq!(t.advance(hw, 2047, G, false, 2 * PERIOD_NS), Some(G.buffer + 2047));
    let mut t = started();
    t.base = 0;
    assert_eq!(t.advance(G.buffer * 3, 0, G, false, PERIOD_NS), None, "behind old by more than a buffer + period");
}

#[test]
fn out_of_ring_positions_read_as_zero_and_unconfigured_geometry_never_moves() {
    let mut t = started();
    assert_eq!(t.advance(0, G.buffer, G, false, PERIOD_NS), None);
    let none = Geometry { buffer: 0, period: 0, rate: 0 };
    assert_eq!(t.advance(0, 10, none, true, PERIOD_NS), None);
}

#[test]
fn reset_restarts_the_lap_at_the_current_pointer() {
    let mut t = started();
    let hw = t.advance(0, 3000, G, false, PERIOD_NS).unwrap();
    t.reset(hw, G.period);
    assert_eq!((t.base, t.interrupt), (0, 2048));
}

#[test]
fn a_move_of_more_than_a_period_and_a_half_is_reported_as_lost_interrupts() {
    let mut t = started();
    let hw = t.advance(0, 1024, G, true, PERIOD_NS).unwrap();
    assert_eq!(t.take_error(), None, "one period per update is the expected cadence");
    let hw2 = t.advance(hw, 3072, G, true, 3 * PERIOD_NS).unwrap();
    assert_eq!(hw2, 3072, "the move is still applied");
    assert_eq!(t.take_error(), Some(PtrError::Lost { delta: 2048, new: 3072, old: 1024 }));
    assert_eq!(t.take_error(), None, "taken once");
}

#[test]
fn an_ignored_jump_is_reported_as_unexpected() {
    let mut t = started();
    assert_eq!(t.advance(G.buffer * 3, 0, G, false, PERIOD_NS), None);
    assert_eq!(t.take_error(), Some(PtrError::Unexpected { pos: 0, new: G.buffer, old: G.buffer * 3 }));
}

#[test]
fn the_elapsed_time_check_moves_by_whole_periods_the_clock_allows() {
    // 3000 frames (62 ms at 48 kHz) after 1 ms of wall time is ahead of the
    // clock by more than the 10 ms slack: with the check on, hw_ptr moves by
    // the whole periods 1 ms allows (none); with it off the position stands.
    let mut off = started();
    assert_eq!(off.advance(0, 3000, G, false, 1_000_000), Some(3000));
    let mut on = started();
    on.set_jiffies_check(true);
    assert_eq!(on.advance(0, 3000, G, false, 1_000_000), None);
    assert_eq!(on.take_error(), Some(PtrError::Skipping { pos: 3000, delta: 3000, period: 1024, jdelta_ms: 1, delta_ms: 62, periods: 0, old: 0, new: 0 }));
    // Within the slack the position is trusted.
    assert_eq!(on.advance(0, 1024, G, false, 2 * PERIOD_NS), Some(1024));
}
