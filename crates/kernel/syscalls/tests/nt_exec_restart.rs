#[path = "../src/nt_exec/error.rs"]
mod error;

#[test]
fn tagged_exec_contention_restarts_the_same_call_and_terminal_errors_keep_ntstatus() {
    use syscall::{errno::Errno, restart};

    let result = error::return_value(restart::restart_nointr()) as i64;
    for handler in [true, false] {
        assert_eq!(restart::signal_restart_action(result, handler, false), restart::RestartAction::RestartSame);
    }
    assert_eq!(error::return_value(-i64::from(Errno::Enomem.as_i32())), 0xc000_0017);
    assert_eq!(error::return_value(-i64::from(Errno::Enoexec.as_i32())), 0xc000_007b);
}
