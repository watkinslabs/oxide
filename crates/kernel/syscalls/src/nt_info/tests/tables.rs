use crate::nt_info::contract::{Class, Length, Null, Target};
use crate::nt_info::status::*;
use crate::nt_info::{process_query as pq, process_set as ps, system_query as sq, thread_query as tq, thread_set as ts};

fn decided<R: Copy>(entry: Option<Class<R>>) -> (crate::nt_info::contract::Contract, R) {
    match entry { Some(Class::Decided(contract, record)) => (contract, record), other => panic!("not decided: {:?}", other.is_some()) }
}

#[test]
fn handle_count_is_class_20_and_class_51_is_not_answered() {
    let (contract, record) = decided(pq::class(20));
    assert_eq!(record, pq::Record::HandleCount);
    assert_eq!(contract.length, Length::Fill(4));
    assert!(pq::class(51).is_none(), "class 51 is the per-handle information class, not the count");
}

#[test]
fn reference_refusals_of_the_process_query_are_invalid_info_class() {
    for class in [5u32, 6, 8, 9, 10, 11, 13, 14, 15, 16, 17, 19, 23, 25, 28, 29, 32] {
        assert_eq!(pq::class(class), Some(Class::Refused(INVALID_INFO_CLASS)), "class {class}");
    }
}

#[test]
fn hard_error_mode_is_settable_per_process_with_a_word_length() {
    let (contract, record) = decided(ps::class(ps::DEFAULT_HARD_ERROR_MODE));
    assert_eq!(record, ps::Record::HardErrorMode);
    assert_eq!((contract.length, contract.target), (Length::ExactOrInvalid(4), Target::Local));
    let (query, _) = decided(pq::class(pq::DEFAULT_HARD_ERROR_MODE));
    assert_eq!(query.length, Length::Exact(4));
}

#[test]
fn process_set_refusals_follow_the_reference() {
    assert_eq!(ps::class(ps::EXECUTE_FLAGS), Some(Class::Refused(INVALID_PARAMETER)));
    #[cfg(not(target_arch = "aarch64"))]
    assert_eq!(ps::class(ps::MANAGE_WRITES_TO_EXECUTABLE_MEMORY), Some(Class::Refused(NOT_SUPPORTED)));
    assert!(ps::class(crate::nt_info::process_query::HANDLE_COUNT).is_none());
}

#[test]
fn instrumentation_callback_accepts_native_record_sizes() {
    let (contract, record) = decided(ps::class(ps::INSTRUMENTATION_CALLBACK));
    assert_eq!(record, ps::Record::InstrumentationCallback);
    assert_eq!((contract.length, contract.target), (Length::Minimum(8), Target::Local));
    assert_eq!(crate::nt_info::contract::decide(contract, 0, true, true, |_| Ok(())).status, INFO_LENGTH_MISMATCH);
    assert_eq!(crate::nt_info::contract::decide(contract, 8, false, true, |_| Ok(())).status, SUCCESS);
    assert_eq!(crate::nt_info::contract::decide(contract, 12, false, true, |_| Ok(())).status, SUCCESS);
}

/// The service manager's marking: an exact handle-sized buffer, else
/// LENGTH_MISMATCH; the named process admitted for SET_INFORMATION.
#[test]
fn make_process_system_takes_a_handle_sized_buffer_and_the_set_right() {
    let (contract, record) = decided(ps::class(ps::WINE_MAKE_PROCESS_SYSTEM));
    assert_eq!(record, ps::Record::MakeSystem);
    assert_eq!((contract.length, contract.null, contract.target, contract.reports),
        (Length::Exact(8), Null::Fault, Target::Handle(crate::nt_info::handle::PROCESS_SET_INFORMATION), false));
    let decision = crate::nt_info::contract::decide(contract, 4, false, true, |_| Ok(()));
    assert_eq!((decision.status, decision.transfer), (INFO_LENGTH_MISMATCH, None));
    let decision = crate::nt_info::contract::decide(contract, 8, false, false, |_| Err(INVALID_HANDLE));
    assert_eq!(decision.status, INVALID_HANDLE);
    assert_eq!(crate::nt_info::contract::decide(contract, 8, false, true, |_| Ok(())).transfer, Some(8));
}

#[test]
fn process_set_values_are_checked_before_the_handle() {
    assert_eq!(ps::affinity(0, 0b11), Err(INVALID_PARAMETER));
    assert_eq!(ps::affinity(0b100, 0b11), Err(INVALID_PARAMETER));
    assert_eq!(ps::affinity(0b10, 0b11), Ok(0b10));
    assert_eq!(ps::stack_allocation_offset(24), Ok(0));
    assert_eq!(ps::stack_allocation_offset(40), Ok(16));
    assert_eq!(ps::stack_allocation_offset(32), Err(INFO_LENGTH_MISMATCH));
}

#[test]
fn priority_class_wire_values_round_trip() {
    for raw in 1u8..=6 {
        let class = ps::priority_class(raw).unwrap();
        assert_eq!(ps::sched_class::encode(class), raw);
    }
    assert_eq!(ps::priority_class(0), None);
    assert_eq!(ps::priority_class(7), None);
}

#[test]
fn thread_query_refusals_and_defaults_follow_the_reference() {
    for class in [2u32, 3, 5, 8, 10, 11, 15] { assert_eq!(tq::class(class), Some(Class::Refused(NOT_IMPLEMENTED))); }
    for class in [tq::IDEAL_PROCESSOR, tq::ENABLE_ALIGNMENT_FAULT_FIXUP] { assert_eq!(tq::class(class), Some(Class::Refused(INVALID_INFO_CLASS))); }
    let (pending, _) = decided(tq::class(tq::IS_IO_PENDING));
    assert_eq!(pending.null, Null::Check(ACCESS_DENIED));
    let (count, _) = decided(tq::class(tq::SUSPEND_COUNT));
    assert!(!count.reports, "the suspend count never reports a length");
}

#[test]
fn a_32_bit_context_length_is_checked_first() {
    assert_eq!(tq::wow64_context_length(tq::I386_CONTEXT_BYTES), Ok(()));
    assert_eq!(tq::wow64_context_length(100), Err(INFO_LENGTH_MISMATCH));
}

#[test]
fn thread_set_value_checks_follow_the_reference_order() {
    assert_eq!(ts::hide_length(1), Err(INFO_LENGTH_MISMATCH));
    assert_eq!(ts::affinity(0b100, 0b11), Err(INVALID_PARAMETER));
    assert_eq!(ts::affinity(0b110, 0b11), Ok(0b10));
    // Reserved words are refused before the group, the group before the mask.
    assert_eq!(ts::group_affinity(0, 1, [1, 0, 0], 1), Err(INVALID_PARAMETER));
    assert_eq!(ts::group_affinity(1, 1, [0, 0, 0], 1), Err(INVALID_PARAMETER));
    assert_eq!(ts::group_affinity(2, 0, [0, 0, 0], 1), Err(INVALID_PARAMETER));
    assert_eq!(ts::group_affinity(1, 0, [0, 0, 0], 1), Ok(1));
    assert_eq!(ts::name_text(2, 0), Err(ACCESS_VIOLATION));
    assert_eq!(ts::name_text(0, 0), Ok(()));
    assert_eq!(ts::ideal_processor(65), Err(INVALID_PARAMETER));
    let (zero, _) = decided(ts::class(ts::ZERO_TLS_CELL));
    assert_eq!(zero.target, Target::CurrentOnly(NOT_IMPLEMENTED));
}

#[test]
fn tls_indices_address_the_fixed_then_the_expansion_slots() {
    assert_eq!(ts::tls_slot(0), Ok(ts::TlsSlot::Fixed(0x1480)));
    assert_eq!(ts::tls_slot(63), Ok(ts::TlsSlot::Fixed(0x1480 + 63 * 8)));
    assert_eq!(ts::tls_slot(64), Ok(ts::TlsSlot::Expansion(0)));
    assert_eq!(ts::tls_slot(64 + 1023), Ok(ts::TlsSlot::Expansion(1023 * 8)));
    assert_eq!(ts::tls_slot(64 + 1024), Err(INVALID_PARAMETER));
}

#[test]
fn cpu_information_is_decided_with_a_minimum_length() {
    let (cpu, record) = decided(sq::class(sq::CPU));
    assert_eq!((cpu.length, record), (Length::Minimum(12), sq::Record::Cpu));
    let (basic, _) = decided(sq::class(sq::BASIC));
    assert_eq!(basic.length, Length::Exact(64));
    assert_eq!(sq::class(sq::NATIVE_BASIC), sq::class(sq::BASIC));
}

#[test]
fn idle_cycle_time_leaves_return_length_untouched_on_long_null_output() {
    let (contract, record) = decided(sq::class(sq::IDLE_CYCLE_TIME));
    assert_eq!(record, sq::Record::IdleCycleTime);
    assert_eq!(contract.null, Null::FaultNoReport);
    let decision = crate::nt_info::contract::decide(contract, 64, true, true, |_| Ok(()));
    assert_eq!((decision.status, decision.reported, decision.transfer), (ACCESS_VIOLATION, None, None));
}
