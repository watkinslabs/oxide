use super::PreviousCpuTime;

#[test]
fn scaled_cputime_accounts_subtick_tasks_and_keeps_both_clocks_monotonic() {
    let prev = PreviousCpuTime::new();
    assert_eq!(prev.adjusted((0, 0), 15), (15, 0));
    assert_eq!(prev.adjusted((0, 10), 20), (15, 5));
    assert_eq!(prev.adjusted((30, 10), 100), (75, 25));
    assert_eq!(prev.adjusted((30, 200), 106), (75, 31));
    assert_eq!(prev.adjusted((300, 200), 101), (75, 31));
}
