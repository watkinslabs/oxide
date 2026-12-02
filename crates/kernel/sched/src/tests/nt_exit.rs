use super::*;
use alloc::sync::Arc;

fn task(tid: u32) -> Arc<Task> { Arc::new(Task::new(tid, "nt-exit", crate::SchedClass::Normal { weight: 1024 })) }

/// A linux exit keeps the low byte of the code; the thread object keeps all 32 bits.
fn linux_byte(code: u32) -> u32 { crate::exit::status::exit_code(crate::exit::status::from_exit_code(u64::from(code))) as u32 }

#[test]
fn a_terminated_thread_reports_its_full_code_only_once_it_has_ended() {
    let t = task(801);
    terminate_thread(&t, 0x1234);
    assert_eq!(t.nt_termination.reported_exit_code(), None, "a running thread is still active");
    thread_exiting(&t, linux_byte(0x1234));
    assert!(t.nt_termination.complete());
    assert_eq!(t.nt_termination.reported_exit_code(), Some(0x1234));
    assert_eq!(t.thread_group.nt_exit_code.get(), Some(0x1234), "the final thread's code is the process code");
}

#[test]
fn a_thread_no_termination_named_keeps_its_linux_exit_code() {
    let t = task(802);
    thread_exiting(&t, 7);
    t.nt_termination.complete();
    assert_eq!(t.nt_termination.reported_exit_code(), Some(7));
}

#[test]
fn process_termination_names_every_thread_and_the_process() {
    let t = task(803);
    assert_eq!(t.thread_group.nt_exit_code.get(), None, "an active process has no code");
    terminate_process(&t, 0xc000_0005);
    thread_exiting(&t, linux_byte(0xc000_0005));
    t.nt_termination.complete();
    assert_eq!(t.nt_termination.reported_exit_code(), Some(0xc000_0005));
    assert_eq!(t.thread_group.nt_exit_code.get(), Some(0xc000_0005));
}

#[test]
fn a_later_nonzero_termination_replaces_the_code_and_the_final_thread_does_not() {
    let code = ProcessExitCode::new();
    code.terminate(5);
    code.terminate(0);
    assert_eq!(code.get(), Some(5), "a zero termination keeps an earlier code");
    code.terminate(9);
    code.latch_final(1);
    assert_eq!(code.get(), Some(9));
    let fresh = ProcessExitCode::new();
    fresh.terminate(0);
    assert_eq!(fresh.get(), Some(0));
    let thread = ThreadExitCode::new();
    thread.settle(3);
    thread.set(u32::MAX);
    thread.settle(4);
    assert_eq!(thread.get(), Some(u32::MAX), "every 32-bit code is a code");
}
