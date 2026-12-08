// Inter-CPU TSC synchronization over synthetic clocks on two threads: the
// bring-up warp test (pass, compensation, failure, random warps), the
// TSC_ADJUST rule, and the watchdog skew handshake.

extern crate std;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::SeqCst};
use std::sync::Arc;
use std::thread;

use super::super::sync::{check_warp, source, store_and_check, target, Adjust, AdjustStep, SyncFail, Warp, RUNS_ADJUST, RUNS_PLAIN};
use super::super::watchdog::{max_raw_delta, next_cpu_wrap, skew_half, skew_remote, Skew, SKEW_OK, SKEW_SKEWED, SKEW_TIMEOUT};

/// Shared counter; each read advances it, then a per-side offset applies.
struct Clock { base: AtomicU64 }
impl Clock { fn read(&self, off: i64) -> u64 { (self.base.fetch_add(1, SeqCst) as i64 + 1_000_000_000 + off) as u64 } }

const WINDOW: u64 = 40_000;

/// Run source and target with the target `offset` behind (negative) or
/// ahead; the target compensates through `adjust`. Returns the source
/// verdict and the target's final offset.
fn run(runs: u32, offset: i64, compensate: bool) -> (Option<SyncFail>, i64) {
    let (w, clk) = (Arc::new(Warp::new()), Arc::new(Clock { base: AtomicU64::new(0) }));
    let off = Arc::new(AtomicI64::new(offset));
    let (w2, c2, o2) = (w.clone(), clk.clone(), off.clone());
    let t = thread::spawn(move || {
        target(&w2, WINDOW, &mut || c2.read(o2.load(SeqCst)), &mut |d| { if compensate { o2.fetch_add(d, SeqCst); } });
    });
    let r = source(&w, runs, WINDOW, &mut || clk.read(0));
    t.join().unwrap();
    (r, off.load(SeqCst))
}

#[test]
fn synchronized_tscs_pass() {
    assert_eq!(run(RUNS_PLAIN, 0, false).0, None);
}

#[test]
fn a_lagging_tsc_fails_without_tsc_adjust() {
    let (r, _) = run(RUNS_PLAIN, -5_000, false);
    let f = r.expect("warp must fail the test");
    assert!(f.max_warp >= 4_000 && f.max_warp <= 5_000, "warp {}", f.max_warp);
    assert!(!f.random, "only the lagging side sees warps");
}

#[test]
fn tsc_adjust_compensates_a_constant_offset() {
    let (r, off) = run(RUNS_ADJUST, -5_000, true);
    assert_eq!(r, None, "compensated within the retries");
    assert!(off.abs() < 200, "offset left {off}");
}

#[test]
fn check_warp_records_steps_back() {
    let w = Warp::new();
    let seq = [10u64, 20, 15, 30, 25, 40];
    let mut i = 0;
    // Window ends on the read after the last sample.
    let m = check_warp(&w, 25, &mut || { let v = seq.get(i).copied().unwrap_or(1_000); i += 1; v });
    assert_eq!(m, 5);
}

#[test]
fn tsc_adjust_rule() {
    // Boot CPU, nonzero firmware value: forced to 0 unless resets are async.
    let a = Adjust::new();
    assert_eq!(store_and_check(&a, None, 77, true, false), AdjustStep::First { write: Some(0) });
    assert_eq!(a.adjusted.load(SeqCst), 0);
    assert_eq!(store_and_check(&Adjust::new(), None, 77, true, true), AdjustStep::First { write: None });
    // Secondary with a sibling: takes the sibling's adjusted value.
    let b = Adjust::new();
    assert_eq!(store_and_check(&b, Some(&a), 50, false, false), AdjustStep::Sibling { write: Some(0), differs: true });
    assert_eq!(b.adjusted.load(SeqCst), 0);
    // Already at the sibling's value: nothing written (firmware values differ).
    assert_eq!(store_and_check(&Adjust::new(), Some(&b), 0, false, false), AdjustStep::Sibling { write: None, differs: true });
    // An unstored sibling is no reference.
    assert_eq!(store_and_check(&Adjust::new(), Some(&Adjust::new()), 9, false, false), AdjustStep::First { write: None });
}

/// Watchdog handshake with the remote `offset` cycles from the local clock.
/// Both sides see a frozen ns clock, so thread start-up cannot time out.
fn skew(offset: i64) -> u8 {
    let (s, clk) = (Arc::new(Skew::new()), Arc::new(Clock { base: AtomicU64::new(0) }));
    s.arm();
    let (s2, c2) = (s.clone(), clk.clone());
    let t = thread::spawn(move || skew_remote(&s2, u64::MAX, &mut || c2.read(offset), &mut || 0));
    skew_half(&s, 0, u64::MAX, &mut || clk.read(0), &mut || 0);
    t.join().unwrap();
    assert!(!s.busy(), "the remote released the slot");
    s.result.load(SeqCst)
}

#[test]
fn skew_handshake_detects_a_backwards_remote() {
    assert_eq!(skew(0), SKEW_OK);
    assert_eq!(skew(1_000_000), SKEW_SKEWED, "remote ahead: local steps back");
    assert_eq!(skew(-1_000_000), SKEW_SKEWED, "remote behind: remote steps back");
}

#[test]
fn skew_handshake_times_out_without_the_remote() {
    let s = Skew::new();
    s.arm();
    let mut ns = 0u64;
    skew_half(&s, 0, u64::MAX, &mut || 0, &mut || { ns += 1_000; ns });
    assert_eq!(s.result.load(SeqCst), SKEW_TIMEOUT);
    assert!(s.busy(), "the never-run call still holds the slot");
}

#[test]
fn skew_helpers() {
    assert_eq!(max_raw_delta(u64::MAX), u64::MAX / 8 * 7 + 4);
    assert_eq!(next_cpu_wrap(&[0b1011], 0), Some(1));
    assert_eq!(next_cpu_wrap(&[0b1011], 1), Some(3));
    assert_eq!(next_cpu_wrap(&[0b1011], 3), Some(0));
    assert_eq!(next_cpu_wrap(&[0b1], 0), Some(0));
    assert_eq!(next_cpu_wrap(&[0, 1], 5), Some(64));
}
