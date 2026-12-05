use super::*;
use crate::{SchedClass, Task};

const READ: u32 = 1;
const WRITE: u32 = 2;

#[test]
fn handles_are_process_local_and_type_stable() {
    let table = NtHandleTable::new();
    let object = table.new_object(NtObjectType::Event);
    let handle = table.insert(object, READ | WRITE).unwrap();
    let resolved = table.get(handle, READ).unwrap();
    assert_eq!(resolved.kind(), NtObjectType::Event);
    assert_eq!(resolved.id(), 1);
    assert!(table.get(handle, 4).is_none());
    assert!(table.contains(handle));
    assert_eq!(table.handle_count(handle), Some(1));
    assert_eq!(table.live_handle_count(), 1);
}

#[test]
fn process_handle_count_tracks_every_live_duplicate_and_close() {
    let table = NtHandleTable::new();
    let object = table.new_object(NtObjectType::Event);
    let first = table.insert(object, READ).unwrap();
    assert_eq!(table.live_handle_count(), 1);
    let second = table.duplicate(first, READ).unwrap();
    assert_eq!(table.live_handle_count(), 2);
    assert_eq!(table.close_with_last(first), Some(false));
    assert_eq!(table.live_handle_count(), 1);
    assert_eq!(table.close_with_last(second), Some(true));
    assert_eq!(table.live_handle_count(), 0);
}

#[test]
fn live_handles_lists_exactly_the_open_handle_values() {
    let table = NtHandleTable::new();
    let first = table.insert(table.new_object(NtObjectType::Event), READ).unwrap();
    let second = table.insert(table.new_object(NtObjectType::Event), READ).unwrap();
    assert_eq!(table.live_handles(), alloc::vec![first, second]);
    assert_eq!(table.close_with_last(first), Some(true));
    assert_eq!(table.live_handles(), alloc::vec![second]);
}

#[test]
fn duplicate_keeps_source_lifetime_transactional() {
    let table = NtHandleTable::new();
    let source = table.insert(table.new_object(NtObjectType::Event), READ).unwrap();
    let duplicate = table.duplicate(source, READ).unwrap();
    assert_ne!(source, duplicate);
    assert_eq!(table.handle_count(source), Some(2));
    assert!(table.close(source));
    assert!(table.get(duplicate, READ).is_some());
    assert_eq!(table.handle_count(duplicate), Some(1));
}

/// Handle values are `(slot + 1) << 2`: multiples of four from 4, the two
/// low tag bits select nothing, and a closed slot's value is the next one
/// handed out, as the object server numbers handles.
#[test]
fn handle_values_are_multiples_of_four_and_ignore_tag_bits() {
    let table = NtHandleTable::new();
    let first = table.insert(table.new_object(NtObjectType::Event), READ).unwrap();
    let second = table.insert(table.new_object(NtObjectType::Event), READ).unwrap();
    assert_eq!((first.raw(), second.raw()), (4, 8));
    for tag in 1..4 { assert!(table.get(NtHandle::from_raw(second.raw() | tag), READ).is_some(), "tag bits are ignored"); }
    assert!(table.get(NtHandle::from_raw(0), READ).is_none() && table.get(NtHandle::from_raw(3), READ).is_none());
    assert!(table.get(NtHandle::invalid(), READ).is_none());
    assert!(table.close(first));
    assert_eq!(table.insert(table.new_object(NtObjectType::Event), READ).unwrap(), first, "lowest free slot reused");
}

#[test]
fn object_handle_count_tracks_duplicates_and_final_close() {
    let table = NtHandleTable::new();
    let object = table.new_object(NtObjectType::Event);
    let first = table.insert(alloc::sync::Arc::clone(&object), READ).unwrap();
    let second = table.duplicate(first, READ).unwrap();
    assert_eq!(table.handle_count(first), Some(2));
    assert_eq!(table.handle_count(second), Some(2));
    assert_eq!(table.close_with_last(first), Some(false));
    assert_eq!(table.handle_count(second), Some(1));
    assert_eq!(table.close_with_last(second), Some(true));
    assert_eq!(table.handle_count(second), None);
}

#[test]
fn registry_key_handles_have_a_distinct_native_object_type() {
    let table = NtHandleTable::new();
    let handle = table.insert(table.new_key(), READ).unwrap();
    let key = table.get(handle, READ).unwrap();
    assert_eq!(key.kind(), NtObjectType::Key);
    assert_ne!(key.kind(), NtObjectType::File);
}

#[test]
fn event_state_matches_manual_and_auto_reset_rules() {
    let manual = NtObject::new_event(1, true, false).event().unwrap();
    assert!(!manual.try_wait()); manual.set();
    assert!(manual.try_wait()); assert!(manual.try_wait()); manual.reset();
    assert!(!manual.try_wait());
    let auto = NtObject::new_event(2, false, false).event().unwrap();
    auto.set(); assert!(auto.try_wait()); assert!(!auto.try_wait());
}

#[test]
fn pulse_is_transient_and_auto_reset_pulse_has_one_consumer() {
    let manual = NtObject::new_event(6, true, false).event().unwrap();
    let mut manual_epoch = manual.pulse_epoch();
    assert!(!manual.pulse());
    assert!(!manual.is_signaled());
    assert!(manual.try_pulse_since(&mut manual_epoch));
    assert!(!manual.is_signaled());
    assert!(!manual.try_pulse_since(&mut manual_epoch));

    let auto = NtObject::new_event(7, false, false).event().unwrap();
    let mut first_epoch = auto.pulse_epoch();
    let mut second_epoch = first_epoch;
    assert!(!auto.pulse());
    assert!(auto.try_pulse_since(&mut first_epoch));
    assert!(!auto.try_pulse_since(&mut second_epoch));
    let mut new_epoch = auto.pulse_epoch();
    assert!(!auto.try_pulse_since(&mut new_epoch));
}

#[test]
fn semaphore_count_and_maximum_are_enforced() {
    let semaphore = NtObject::new_semaphore(3, 1, 2).semaphore().unwrap();
    assert!(semaphore.try_wait()); assert!(!semaphore.is_signaled());
    assert_eq!(semaphore.release(1), Some(0)); assert_eq!(semaphore.release(2), None);
    assert!(semaphore.try_wait()); assert!(!semaphore.try_wait());
}

#[test]
fn timer_deadlines_support_one_shot_periodic_and_cancel() {
    let one_shot = NtObject::new_timer(4, false).timer().unwrap();
    one_shot.arm(100, 0);
    assert!(!one_shot.is_signaled_at(99));
    assert!(one_shot.try_wait_at(100));
    assert!(!one_shot.try_wait_at(101));
    let periodic = NtObject::new_timer(5, true).timer().unwrap();
    periodic.arm(200, 10);
    assert!(periodic.try_wait_at(200));
    assert!(periodic.try_wait_at(210));
    assert!(periodic.cancel());
    assert!(!periodic.is_signaled_at(220));
}

#[test]
fn timer_expiry_is_not_hidden_by_an_infinite_wait_timeout() {
    assert_eq!(super::merge_wait_deadline(0, Some(500)), 500);
    assert_eq!(super::merge_wait_deadline(0, None), 0);
    assert_eq!(super::merge_wait_deadline(700, Some(500)), 500);
    assert_eq!(super::merge_wait_deadline(700, None), 700);
    let timer = NtObject::new_timer(8, false).timer().unwrap();
    timer.arm(900, 0);
    assert_eq!(timer.deadline(), Some(900));
    timer.cancel();
    assert_eq!(timer.deadline(), None);
}

#[test]
fn timer_wait_retries_after_expiry_or_cancellation_wakeup() {
    assert!(super::timer_expiry_may_have_woken(0, Some(500), 500));
    assert!(super::timer_expiry_may_have_woken(700, Some(500), 500));
    assert!(!super::timer_expiry_may_have_woken(400, Some(500), 500));
    assert!(!super::timer_expiry_may_have_woken(0, None, 500));

    let timer = NtObject::new_timer(9, false).timer().unwrap();
    timer.arm(500, 0);
    let observed = timer.deadline();
    timer.cancel();
    assert!(super::timer_expiry_may_have_woken(0, observed, 500));
    assert_eq!(timer.deadline(), None);
}

#[test]
fn timer_cancel_clears_readiness_after_a_periodic_expiry() {
    let timer = NtObject::new_timer(8, false).timer().unwrap();
    timer.arm(100, 10);
    assert!(timer.try_wait_at(100));
    assert!(!timer.is_signaled_at(109));
    timer.arm(200, 10);
    assert!(timer.is_signaled_at(200));
    assert!(timer.cancel());
    assert!(!timer.is_signaled_at(210));
    assert!(!timer.try_wait_at(210));
}

#[test]
fn completion_port_retains_packets_until_removed() {
    let table = NtHandleTable::new();
    let port = table.new_completion_port(2).completion().unwrap();
    assert_eq!(port.concurrency(), 2);
    assert!(!port.is_signaled());
    port.post(NtCompletionPacket { key: 7, overlapped: 8, status: 9, information: 10 });
    port.post(NtCompletionPacket { key: 11, overlapped: 12, status: 13, information: 14 });
    assert!(port.is_signaled());
    assert_eq!(port.try_remove(), Some(NtCompletionPacket { key: 7, overlapped: 8, status: 9, information: 10 }));
    assert_eq!(port.try_remove(), Some(NtCompletionPacket { key: 11, overlapped: 12, status: 13, information: 14 }));
    assert_eq!(port.try_remove(), None);
}

/// CreateIoCompletionPort(handle, port, key): an overlapped pipe end binds
/// once; a synchronous one, a second binding and a non-file are refused.
#[test]
fn an_overlapped_pipe_end_binds_to_one_completion_port_once() {
    let table = NtHandleTable::new();
    let pipe = alloc::sync::Arc::new(NtPipe::new(NtPipeConfig { pipe_type: 0, read_mode: 0,
        completion_mode: 0, max_instances: 2, inbound_quota: 4096, outbound_quota: 4096,
        timeout_100ns: 0, sharing: 3 }));
    let object = table.new_named_pipe_endpoint(NtPipeEndpoint::server(pipe.start_instance(), 0));
    let synchronous = table.new_named_pipe_endpoint(NtPipeEndpoint::server(pipe.start_instance(), 0x20));
    let port = table.new_completion_port(0).completion().unwrap();
    assert_eq!(object.overlapped(), Some(true));
    assert_eq!(object.bind_file_completion(port.clone(), 0x55), Ok(()));
    assert_eq!(object.file_completion().map(|(_, key)| key), Some(0x55));
    assert_eq!(object.bind_file_completion(port.clone(), 0x66), Err(CompletionRefusal::Refused));
    assert_eq!(object.file_completion().map(|(_, key)| key), Some(0x55));
    assert_eq!(synchronous.bind_file_completion(port.clone(), 1), Err(CompletionRefusal::Refused));
    assert_eq!(table.new_object(NtObjectType::Event).bind_file_completion(port, 0), Err(CompletionRefusal::NotFile));
}

/// SetFileCompletionNotificationModes: modes only accumulate, and
/// skip-on-success drops the packet of a completion that never returned
/// pending while a pending one still posts.
#[test]
fn skip_on_success_drops_only_a_non_pending_completion() {
    let table = NtHandleTable::new();
    let pipe = alloc::sync::Arc::new(NtPipe::new(NtPipeConfig { pipe_type: 0, read_mode: 0,
        completion_mode: 0, max_instances: 2, inbound_quota: 4096, outbound_quota: 4096,
        timeout_100ns: 0, sharing: 3 }));
    let object = table.new_named_pipe_endpoint(NtPipeEndpoint::server(pipe.start_instance(), 0));
    let port = table.new_completion_port(0).completion().unwrap();
    object.bind_file_completion(port, 9).unwrap();
    assert!(object.completion_target(false).is_some());
    assert_eq!(object.add_completion_modes(FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | 0x80), Ok(()));
    assert_eq!(object.completion_modes(), FILE_SKIP_COMPLETION_PORT_ON_SUCCESS);
    assert!(object.completion_target(false).is_none());
    assert_eq!(object.completion_target(true).map(|(_, key)| key), Some(9));
    assert_eq!(object.add_completion_modes(FILE_SKIP_SET_EVENT_ON_HANDLE), Ok(()));
    assert_eq!(object.completion_modes(), FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_EVENT_ON_HANDLE);
    let synchronous = table.new_named_pipe_endpoint(NtPipeEndpoint::server(pipe.start_instance(), 0x10));
    assert_eq!(synchronous.add_completion_modes(FILE_SKIP_COMPLETION_PORT_ON_SUCCESS), Err(CompletionRefusal::Refused));
}

fn memory(pages: usize) -> SectionMemory {
    let list: alloc::vec::Vec<u64> = (0..pages as u64).map(|page| 0x10_0000 + page * 4096).collect();
    SectionMemory::new(alloc::sync::Arc::from(list), alloc::sync::Arc::new(pages))
}

/// A pagefile-backed section keeps its exact extent and the very pages it was
/// given, and refuses pages that do not cover the extent.
#[test]
fn section_backing_shares_the_given_pages_and_retains_exact_extent() {
    let given = memory(2);
    let section = NtSection::new(8000, given.clone()).unwrap();
    assert_eq!(section.size(), 8000);
    assert!(alloc::sync::Arc::ptr_eq(&section.memory().unwrap().pages(), &given.pages()));
    assert_eq!(section.memory().unwrap().owner().downcast_ref::<usize>(), Some(&2));
    assert!(section.bytes().is_empty());
    assert!(NtSection::new(8193, memory(2)).is_none());
    let object = NtObject::new_section(3, section);
    assert_eq!(object.kind(), NtObjectType::Section); assert_eq!(object.section().unwrap().size(), 8000);
}

#[test]
fn section_backing_retains_protocol_mapping_flags() {
    let section = NtSection::new_with_flags(4096, 0x0100_0000, memory(1)).unwrap();
    assert_eq!(section.flags(), 0x0100_0000);
}

#[test]
fn process_and_thread_objects_retain_canonical_scheduler_tasks() {
    let process_task = alloc::sync::Arc::new(Task::new(41, "nt-process", SchedClass::Normal { weight: 1024 }));
    let thread_task = alloc::sync::Arc::new(Task::new(42, "nt-thread", SchedClass::Normal { weight: 1024 }));
    let process = NtObject::new_process(41, alloc::sync::Arc::clone(&process_task));
    let thread = NtObject::new_thread(42, alloc::sync::Arc::clone(&thread_task));
    assert_eq!(process.kind(), NtObjectType::Process); assert_eq!(thread.kind(), NtObjectType::Thread);
    assert!(alloc::sync::Arc::ptr_eq(&process.task().unwrap(), &process_task));
    assert!(alloc::sync::Arc::ptr_eq(&thread.task().unwrap(), &thread_task));
}

#[test]
fn process_and_thread_objects_signal_without_consumption_once_their_owner_terminates() {
    let task = alloc::sync::Arc::new(Task::new(43, "nt-child", SchedClass::Normal { weight: 1024 }));
    let process = NtObject::new_process(43, alloc::sync::Arc::clone(&task));
    let thread = NtObject::new_thread(43, alloc::sync::Arc::clone(&task));
    assert!(!process.is_signaled_at(1, 1) && !thread.is_signaled_at(1, 1) && !process.try_wait_at(1, 1));
    assert!(task.nt_termination.complete());
    assert!(thread.is_signaled_at(1, 1) && !process.is_signaled_at(1, 1), "the process ends with its group");
    let _ = alloc::sync::Arc::clone(&task.thread_group).finish_exit(alloc::sync::Arc::clone(&task));
    assert!(process.is_signaled_at(1, 1) && thread.is_signaled_at(1, 1));
    assert!(process.try_wait_at(1, 1) && process.try_wait_at(1, 1) && thread.try_wait_at(1, 1));
}

#[test]
fn close_empties_the_slot_before_reuse() {
    let table = NtHandleTable::new();
    let first = table.insert(table.new_object(NtObjectType::File), READ).unwrap();
    assert!(table.close(first)); assert!(table.get(first, READ).is_none()); assert!(!table.contains(first));
    let second = table.insert(table.new_object(NtObjectType::File), READ).unwrap();
    assert!(table.get(second, READ).is_some());
}

#[test]
fn duplicated_key_releases_shared_object_only_on_final_close() {
    let table = NtHandleTable::new();
    let first = table.insert(table.new_key(), READ).unwrap();
    let second = table.duplicate(first, READ).unwrap();
    assert_eq!(table.close_with_last(first), Some(false));
    assert!(table.get(second, READ).is_some());
    assert_eq!(table.close_with_last(second), Some(true));
}

#[test]
fn duplicate_cannot_escalate_access() {
    let table = NtHandleTable::new();
    let source = table.insert(table.new_object(NtObjectType::Thread), READ).unwrap();
    assert!(table.duplicate(source, WRITE).is_none());
    let copy = table.duplicate(source, READ).unwrap(); assert!(table.get(copy, READ).is_some());
}

#[test]
fn handle_flags_are_owned_by_the_handle_and_protect_close() {
    let table = NtHandleTable::new();
    let handle = table.insert(table.new_object(NtObjectType::Event), READ).unwrap();
    assert_eq!(table.flags(handle), Some(0));
    assert_eq!(table.set_flags(handle, 3), Some(()));
    assert_eq!(table.flags(handle), Some(3));
    assert!(table.is_protected_from_close(handle));
    assert!(!table.close(handle));
    assert!(table.contains(handle));
    assert_eq!(table.set_flags(handle, 0), Some(()));
    assert!(table.close(handle));
}

#[test]
fn duplicate_close_source_preserves_a_protected_source() {
    let table = NtHandleTable::new();
    let source = table.insert(table.new_object(NtObjectType::Event), READ).unwrap();
    assert_eq!(table.set_flags(source, 2), Some(()));
    let duplicate = table.duplicate(source, READ).unwrap();
    assert!(!table.close_duplicate_source(source));
    assert!(table.contains(source));
    assert!(table.get(duplicate, READ).is_some());
    assert_eq!(table.set_flags(source, 0), Some(()));
    assert!(table.close(source));
    assert!(table.close(duplicate));
}

#[test]
fn mutant_is_reentrant_and_release_requires_owner() {
    let mutant = NtObject::new_mutant(7, None).mutant().unwrap();
    assert!(mutant.try_acquire(41)); assert!(mutant.try_acquire(41));
    assert!(!mutant.try_acquire(42)); assert_eq!(mutant.release(42), Err(()));
    // ReleaseMutant reports the previous NT count: -1 held twice, 0 once.
    assert_eq!(mutant.release(41), Ok(-1)); assert!(!mutant.is_signaled_for(42));
    assert_eq!(mutant.release(41), Ok(0)); assert!(mutant.is_signaled_for(42)); assert!(mutant.try_acquire(42));
    assert_eq!(mutant.current_count(), 0);
    assert_eq!((super::mutant::server_count(-1), super::mutant::server_count(0), super::mutant::server_count(1)), (2, 1, 0));
}

#[test]
fn signal_and_wait_signal_sources_use_their_native_object_rules() {
    let event = NtObject::new_event(50, false, false);
    assert_eq!(event.signal_for_wait(41), Ok(()));
    assert!(event.event().unwrap().try_wait());

    let semaphore = NtObject::new_semaphore(51, 0, 1);
    assert_eq!(semaphore.signal_for_wait(41), Ok(()));
    assert_eq!(semaphore.signal_for_wait(41), Err(NtSignalError::LimitExceeded));
    assert!(semaphore.semaphore().unwrap().try_wait());

    let mutant = NtObject::new_mutant(52, Some(41));
    assert_eq!(mutant.signal_for_wait(42), Err(NtSignalError::NotOwner));
    assert_eq!(mutant.signal_for_wait(41), Ok(()));
    assert!(mutant.mutant().unwrap().is_signaled_for(42));

    let file = NtObject::new(NtObjectType::File, 53);
    assert_eq!(file.signal_for_wait(41), Err(NtSignalError::Unsupported));
}

/// Every open of one process or thread references the same object: handles
/// in two tables share one handle count and compare equal, as the object
/// server keeps one process and one thread structure each.
#[test]
fn every_open_of_a_process_or_thread_is_one_object() {
    let task = alloc::sync::Arc::new(Task::new(44, "nt-identity", SchedClass::Normal { weight: 1024 }));
    let first = super::process_object(&task); let second = super::process_object(&task);
    assert!(alloc::sync::Arc::ptr_eq(&first, &second));
    let thread = super::thread_object(&task);
    assert!(alloc::sync::Arc::ptr_eq(&thread, &super::thread_object(&task)));
    assert!(!alloc::sync::Arc::ptr_eq(&thread, &first), "a thread and its process are two objects");
    let (a, b) = (super::NtHandleTable::new(), super::NtHandleTable::new());
    let ha = a.insert(first, 1).unwrap(); let hb = b.insert(second, 1).unwrap();
    assert_eq!(a.handle_count(ha), Some(2)); assert_eq!(b.handle_count(hb), Some(2));
}

/// A handle is judged as the object server judges it: no entry is an invalid
/// handle, then the wrong type a type mismatch, then a missing right an
/// access denial; a protected handle refuses a close and stays.
#[test]
fn handle_resolution_reports_invalid_then_type_then_access() {
    let table = NtHandleTable::new();
    let event = table.insert(table.new_event(true, false), READ).unwrap();
    let missing = NtHandle::from_raw(0x400);
    assert_eq!(table.get_checked(missing, Some(NtObjectType::Mutant), 0).err(), Some(super::HandleError::Invalid));
    assert_eq!(table.get_checked(event, Some(NtObjectType::Mutant), 0x8000).err(), Some(super::HandleError::TypeMismatch));
    assert_eq!(table.get_checked(event, Some(NtObjectType::Event), 0x8000).err(), Some(super::HandleError::AccessDenied));
    assert!(table.get_checked(event, Some(NtObjectType::Event), READ).is_ok());
    assert_eq!(super::HandleError::TypeMismatch.status(), 0xc000_0024);
    table.set_flags(event, super::HANDLE_FLAG_PROTECT_FROM_CLOSE).unwrap();
    assert_eq!(table.close_checked(event).err(), Some(super::HandleError::AccessDenied));
    assert!(table.contains(event));
    table.set_flags(event, 0).unwrap();
    let (object, last) = table.close_checked(event).unwrap();
    assert!(last && object.kind() == NtObjectType::Event && !table.contains(event));
    assert_eq!(table.close_checked(event).err(), Some(super::HandleError::Invalid));
}
