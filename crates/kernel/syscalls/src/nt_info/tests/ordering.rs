use crate::nt_info::contract::{decide, query, set, Contract, Decision, Length::*, Null::*, Target::*};
use crate::nt_info::handle::*;
use crate::nt_info::status::*;

const QL: u32 = PROCESS_QUERY_LIMITED_INFORMATION;

/// Run `decide` with an admission that answers `admit` and counts calls.
fn run(contract: Contract, length: u32, null: bool, current: bool, admit: Result<(), u64>) -> (Decision, u32) {
    let mut calls = 0;
    let decision = decide(contract, length, null, current, |_| { calls += 1; admit });
    (decision, calls)
}

#[test]
fn fill_short_buffer_is_a_length_error_reporting_the_record_size_before_the_handle() {
    let basic = query(Fill(48), Check(ACCESS_VIOLATION), Handle(QL));
    let (decision, calls) = run(basic, 47, false, false, Err(INVALID_HANDLE));
    assert_eq!(decision, Decision { status: INFO_LENGTH_MISMATCH, reported: Some(48), transfer: None });
    assert_eq!(calls, 0);
}

#[test]
fn fill_null_buffer_is_an_access_violation_before_the_handle() {
    let basic = query(Fill(48), Check(ACCESS_VIOLATION), Handle(QL));
    let (decision, calls) = run(basic, 48, true, false, Err(INVALID_HANDLE));
    assert_eq!((decision.status, decision.reported, calls), (ACCESS_VIOLATION, Some(0), 0));
}

#[test]
fn fill_over_long_buffer_replaces_every_earlier_status() {
    let basic = query(Fill(48), Check(ACCESS_VIOLATION), Handle(QL));
    assert_eq!(run(basic, 64, true, false, Ok(())).0.status, INFO_LENGTH_MISMATCH);
    let (bad_handle, _) = run(basic, 64, false, false, Err(INVALID_HANDLE));
    assert_eq!((bad_handle.status, bad_handle.reported), (INFO_LENGTH_MISMATCH, Some(48)));
    let (good, _) = run(basic, 64, false, false, Ok(()));
    assert_eq!(good, Decision { status: INFO_LENGTH_MISMATCH, reported: Some(48), transfer: Some(48) });
}

#[test]
fn fill_handle_failure_follows_the_length_and_null_checks() {
    let basic = query(Fill(48), Check(ACCESS_VIOLATION), Handle(QL));
    let (decision, calls) = run(basic, 48, false, false, Err(ACCESS_DENIED));
    assert_eq!((decision.status, decision.transfer, calls), (ACCESS_DENIED, None, 1));
}

#[test]
fn exact_early_length_error_reports_nothing_and_never_admits() {
    let port = query(ExactEarly(8), Check(ACCESS_VIOLATION), Handle(QL));
    let (decision, calls) = run(port, 4, false, false, Ok(()));
    assert_eq!((decision.status, decision.reported, calls), (INFO_LENGTH_MISMATCH, None, 0));
}

#[test]
fn exact_length_error_reports_the_record_size() {
    let mode = query(Exact(4), Fault, Local);
    assert_eq!(run(mode, 8, false, true, Ok(())).0, Decision { status: INFO_LENGTH_MISMATCH, reported: Some(4), transfer: None });
}

#[test]
fn current_only_refusal_precedes_the_length_check() {
    let cookie = query(Exact(4), Fault, CurrentOnly(INVALID_PARAMETER));
    assert_eq!(run(cookie, 8, false, false, Ok(())).0.status, INVALID_PARAMETER);
    assert_eq!(run(cookie, 8, false, true, Ok(())).0.status, INFO_LENGTH_MISMATCH);
    assert_eq!(run(cookie, 4, false, true, Ok(())).0.transfer, Some(4));
}

#[test]
fn faulting_null_buffer_is_checked_after_the_handle() {
    let session = query(Exact(4), Fault, Handle(QL));
    assert_eq!(run(session, 4, true, false, Err(INVALID_HANDLE)).0.status, INVALID_HANDLE);
    assert_eq!(run(session, 4, true, false, Ok(())).0.status, ACCESS_VIOLATION);
}

#[test]
fn faulting_null_buffer_can_leave_return_length_untouched() {
    let debug_object = query(ExactEarly(8), FaultNoReport, Handle(QL));
    let (decision, calls) = run(debug_object, 8, true, true, Ok(()));
    assert_eq!(decision, Decision { status: ACCESS_VIOLATION, reported: None, transfer: None });
    assert_eq!(calls, 1);
}

#[test]
fn truncate_copies_the_shorter_prefix_and_null_skips_after_admission() {
    let basic = query(Truncate(48), Skip, Handle(QL));
    assert_eq!(run(basic, 16, false, false, Ok(())).0, Decision { status: SUCCESS, reported: Some(16), transfer: Some(16) });
    assert_eq!(run(basic, 96, false, false, Ok(())).0.transfer, Some(48));
    assert_eq!(run(basic, 48, true, false, Ok(())).0, Decision { status: SUCCESS, reported: Some(48), transfer: None });
    assert_eq!(run(basic, 48, true, false, Err(INVALID_HANDLE)).0, Decision { status: INVALID_HANDLE, reported: None, transfer: None });
}

#[test]
fn forms_accept_both_sizes_and_fill_then_refuse_any_other() {
    let counters = query(Forms(88, 96), Check(ACCESS_VIOLATION), Handle(QL));
    assert_eq!(run(counters, 80, false, false, Ok(())).0, Decision { status: INFO_LENGTH_MISMATCH, reported: Some(96), transfer: None });
    assert_eq!(run(counters, 88, false, false, Ok(())).0, Decision { status: SUCCESS, reported: Some(88), transfer: Some(88) });
    assert_eq!(run(counters, 96, false, false, Ok(())).0.reported, Some(96));
    assert_eq!(run(counters, 92, false, false, Ok(())).0, Decision { status: INFO_LENGTH_MISMATCH, reported: Some(96), transfer: Some(92) });
}

#[test]
fn maximum_transfers_the_requested_prefix_and_refuses_a_longer_one() {
    let tod = query(Maximum(48), Check(ACCESS_VIOLATION), Local);
    assert_eq!(run(tod, 20, false, true, Ok(())).0, Decision { status: SUCCESS, reported: Some(20), transfer: Some(20) });
    assert_eq!(run(tod, 49, false, true, Ok(())).0, Decision { status: INFO_LENGTH_MISMATCH, reported: Some(0), transfer: None });
}

#[test]
fn set_length_errors_are_parameter_errors_and_report_nothing() {
    let mode = set(ExactOrInvalid(4), Fault, Local);
    assert_eq!(run(mode, 8, false, true, Ok(())).0, Decision { status: INVALID_PARAMETER, reported: None, transfer: None });
    assert_eq!(run(mode, 4, false, true, Ok(())).0, Decision { status: SUCCESS, reported: None, transfer: Some(4) });
}

#[test]
fn handle_admission_order_is_missing_then_type_then_access() {
    assert_eq!(admit(Kind::Process, Named::Missing, QL), Err(INVALID_HANDLE));
    assert_eq!(admit(Kind::Process, Named::Entry { kind: Kind::Thread, granted: 0 }, QL), Err(OBJECT_TYPE_MISMATCH));
    assert_eq!(admit(Kind::Process, Named::Entry { kind: Kind::Other, granted: u32::MAX }, QL), Err(OBJECT_TYPE_MISMATCH));
    assert_eq!(admit(Kind::Process, Named::Entry { kind: Kind::Process, granted: 0 }, QL), Err(ACCESS_DENIED));
    assert_eq!(admit(Kind::Thread, Named::CurrentProcess, 0), Err(OBJECT_TYPE_MISMATCH));
    assert_eq!(admit(Kind::Process, Named::CurrentThread, 0), Err(OBJECT_TYPE_MISMATCH));
    assert_eq!(admit(Kind::Process, Named::CurrentProcess, u32::MAX), Ok(()));
}

#[test]
fn full_rights_imply_their_limited_forms() {
    let process = Named::Entry { kind: Kind::Process, granted: PROCESS_QUERY_INFORMATION };
    assert_eq!(admit(Kind::Process, process, PROCESS_QUERY_LIMITED_INFORMATION), Ok(()));
    let thread = Named::Entry { kind: Kind::Thread, granted: THREAD_QUERY_INFORMATION | THREAD_SET_INFORMATION };
    assert_eq!(admit(Kind::Thread, thread, THREAD_QUERY_LIMITED_INFORMATION | THREAD_SET_LIMITED_INFORMATION), Ok(()));
    let limited = Named::Entry { kind: Kind::Process, granted: PROCESS_QUERY_LIMITED_INFORMATION };
    assert_eq!(admit(Kind::Process, limited, PROCESS_QUERY_INFORMATION), Err(ACCESS_DENIED));
}
