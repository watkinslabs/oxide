use super::*;

const PASS: &str = "0104:atom: 1234 tests executed (0 marked as todo, 0 as flaky, 0 failures), 3 skipped.\n";
const FAIL: &str = "file.c:120: Test failed: expected 0, got 5\nfile.c:130: Test failed: bad\npath.c:9: Test succeeded inside todo block: ok\n0104:file: 50 tests executed (1 marked as todo, 0 as flaky, 3 failures), 0 skipped.\n";

#[test]
fn summary_line_counts_parse() {
    let c = summary_counts(PASS.trim(), "atom").unwrap();
    assert_eq!(c, Counts { executed: 1234, todo: 0, flaky: 0, failures: 0, skipped: 3 });
    assert!(summary_counts(PASS.trim(), "file").is_none());
    let one = summary_counts("00ac:env: 7 tests executed (0 marked as todo, 0 as flaky, 1 failure), 0 skipped.", "env").unwrap();
    assert_eq!(one.failures, 1);
}

#[test]
fn elapsed_field_does_not_shift_counts() {
    let c = summary_counts("0104:atom:1.234 12 tests executed (0 marked as todo, 0 as flaky, 2 failures), 1 skipped.", "atom").unwrap();
    assert_eq!((c.executed, c.failures, c.skipped), (12, 2, 1));
}

#[test]
fn clean_unit_passes() {
    let r = classify("atom", 0, PASS);
    assert_eq!(r.outcome, Outcome::Pass);
    assert_eq!(r.counts.executed, 1234);
}

#[test]
fn failures_group_by_source_file() {
    let r = classify("file", 3, FAIL);
    assert_eq!(r.outcome, Outcome::Fail);
    assert_eq!(r.fail_files.get("file.c"), Some(&2));
    assert_eq!(r.fail_files.get("path.c"), Some(&1));
    assert_eq!(r.first_failure.as_deref(), Some("file.c:120: Test failed: expected 0, got 5"));
}

#[test]
fn missing_summary_is_a_crash() {
    let r = classify("file", 5, "file.c:120: Test failed: x\n");
    assert_eq!(r.outcome, Outcome::Crash);
}

#[test]
fn exit_status_not_matching_parent_summary_is_a_crash() {
    // A child's summary printed, then the parent died with an exception status.
    let log = "0200:file: 3 tests executed (0 marked as todo, 0 as flaky, 0 failures), 0 skipped.\n";
    assert_eq!(classify("file", 5, log).outcome, Outcome::Crash);
}

#[test]
fn failure_count_caps_at_255() {
    let log = "0104:file: 900 tests executed (0 marked as todo, 0 as flaky, 400 failures), 0 skipped.\n";
    assert_eq!(classify("file", 255, log).outcome, Outcome::Fail);
}

#[test]
fn the_runners_deadline_line_is_a_timeout() {
    let wtrun = format!("{PASS}{WTRUN_TIMEOUT}\n");
    assert_eq!(classify("atom", 124, &wtrun).outcome, Outcome::Timeout);
    let coreutils = "timeout: sending signal TERM to command \u{2018}wine\u{2019}\n";
    assert_eq!(classify("atom", 124, coreutils).outcome, Outcome::Timeout);
    assert_eq!(classify("atom", 137, coreutils).outcome, Outcome::Timeout);
}

#[test]
fn a_failure_count_equal_to_a_deadline_status_is_a_failure() {
    // comctl32:misc once reported 137 failures and was read as a kill.
    for fails in [124u64, 137] {
        let log = format!("0104:misc: 2549 tests executed (33 marked as todo, 0 as flaky, {fails} failures), 0 skipped.\nwtrun: exit=0x{fails:08x}\n");
        assert_eq!(classify("misc", fails as i32, &log).outcome, Outcome::Fail, "{fails}");
    }
}

#[test]
fn child_exception_fails_a_completed_unit() {
    let log = "process.c:10: unhandled exception c0000005 in child process 0200\n0104:process: 4 tests executed (0 marked as todo, 0 as flaky, 0 failures), 0 skipped.\n";
    let r = classify("process", 0, log);
    assert_eq!((r.outcome, r.exceptions), (Outcome::Fail, 1));
}

#[test]
fn rows_parse_and_skip_malformed() {
    let rows = run_rows("ntdll\tatom\t0\t2\nbad\nntdll\tfile\t124\t60\n");
    assert_eq!(rows.len(), 2);
    assert_eq!((rows[1].rc, rows[1].secs), (124, 60));
    assert_eq!(manifest_units("ntdll\tntdll_test.exe\tatom\n"), vec![("ntdll".into(), "atom".into())]);
}
