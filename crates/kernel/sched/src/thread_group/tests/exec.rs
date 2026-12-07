//! Exit-report accounting of a thread group.

use crate::{SchedClass, Task};

/// Two threads killed together each pass the exit report once: exactly one,
/// the second, is the last; a lone thread exiting first is not the last, and
/// its retirement leaves the survivor the last.
#[test]
fn exactly_one_of_the_exiting_members_reports_the_process_exit() {
    let leader = Task::new(98_440, "exit-report", SchedClass::Normal { weight: 1024 });
    let group = &leader.thread_group;
    group.commit_member();
    assert!(!group.exit_report_last(), "another member is still running");
    assert!(group.exit_report_last(), "the second to pass with no one left running");
    let lone = Task::new(98_441, "exit-report-lone", SchedClass::Normal { weight: 1024 });
    let group = &lone.thread_group;
    group.commit_member();
    assert!(!group.exit_report_last());
    {
        let mut state = group.state.lock();
        state.live -= 1;
        state.exit_reported = state.exit_reported.saturating_sub(1);
    }
    assert!(group.exit_report_last(), "the survivor, after the first retired");
}
