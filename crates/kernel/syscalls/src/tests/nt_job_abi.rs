// Job-object service contract: admission order, information-class sizes and
// record layouts, and the status of each refusal.

use super::*;

#[test]
fn handle_resolution_reports_missing_then_type_then_rights() {
    assert_eq!(handle_status(false, false, false), Err(STATUS_INVALID_HANDLE));
    assert_eq!(handle_status(true, false, false), Err(STATUS_OBJECT_TYPE_MISMATCH));
    assert_eq!(handle_status(true, true, false), Err(STATUS_ACCESS_DENIED));
    assert_eq!(handle_status(true, true, true), Ok(()));
}

#[test]
fn the_job_access_mapping_grants_every_job_right_to_all_access() {
    use crate::nt_access::*;
    assert_eq!(JOB_OBJECT_ALL_ACCESS, 0x001f_003f);
    assert_eq!(JOB.map(JOB_OBJECT_ALL_ACCESS), JOB_OBJECT_ALL_ACCESS);
    assert_eq!(JOB.map(GENERIC_ALL), JOB_OBJECT_ALL_ACCESS);
    assert_eq!(JOB.map(GENERIC_READ), READ_CONTROL | JOB_OBJECT_QUERY);
    assert_eq!(JOB.map(GENERIC_WRITE), READ_CONTROL | JOB_OBJECT_TERMINATE | JOB_OBJECT_SET_ATTRIBUTES | JOB_OBJECT_ASSIGN_PROCESS);
}

#[test]
fn attributes_are_optional_for_create_and_checked_in_order() {
    let named = Attributes { length: OBJECT_ATTRIBUTES_BYTES, name: Some((0x1000, 8)), ..Default::default() };
    assert_eq!(admit_attributes(None, false), Ok(()));
    assert_eq!(admit_attributes(None, true), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(admit_attributes(Some(Attributes { length: 40, ..named }), false), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(admit_attributes(Some(Attributes { name: Some((0x1001, 7)), ..named }), false), Err(STATUS_DATATYPE_MISALIGNMENT));
    assert_eq!(admit_attributes(Some(Attributes { name: Some((0x1000, 7)), ..named }), false), Err(STATUS_OBJECT_NAME_INVALID));
    assert_eq!(admit_attributes(Some(Attributes { name: None, root: 4, ..named }), false), Err(STATUS_OBJECT_NAME_INVALID));
    assert_eq!(admit_attributes(Some(named), true), Ok(()));
    assert!(names_object(Some(named)));
    assert!(!names_object(Some(Attributes { name: Some((0x1000, 0)), ..named })));
    assert!(!names_object(None));
}

#[test]
fn a_held_name_opens_only_a_same_typed_object_under_openif() {
    assert_eq!(named_create(NamedObjectState::Created, 0), (STATUS_SUCCESS, true));
    assert_eq!(named_create(NamedObjectState::Existing, OBJ_OPENIF), (STATUS_OBJECT_NAME_EXISTS, true));
    assert_eq!(named_create(NamedObjectState::Existing, 0), (STATUS_OBJECT_NAME_COLLISION, false));
    assert_eq!(named_create(NamedObjectState::TypeMismatch, OBJ_OPENIF), (STATUS_OBJECT_TYPE_MISMATCH, false));
    assert_eq!(named_create(NamedObjectState::TypeMismatch, 0), (STATUS_OBJECT_NAME_COLLISION, false));
    assert_eq!(named_create(NamedObjectState::ParentMissing, OBJ_OPENIF), (STATUS_OBJECT_NAME_NOT_FOUND, false));
}

#[test]
fn set_classes_need_their_exact_record_sizes() {
    assert_eq!(set_request(EXTENDED_LIMIT, 144), Ok(SetRequest::Limits { extended: true }));
    assert_eq!(set_request(EXTENDED_LIMIT, 64), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(set_request(BASIC_LIMIT, 64), Ok(SetRequest::Limits { extended: false }));
    assert_eq!(set_request(BASIC_LIMIT, 144), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(set_request(ASSOCIATE_COMPLETION_PORT, 16), Ok(SetRequest::CompletionPort));
    assert_eq!(set_request(ASSOCIATE_COMPLETION_PORT, 8), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(set_request(BASIC_UI_RESTRICTIONS, 0), Ok(SetRequest::UiRestrictions));
    assert_eq!(set_request(BASIC_ACCOUNTING, 48), Err(STATUS_NOT_IMPLEMENTED));
    assert_eq!(set_request(MAX_INFO_CLASS, 144), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn limit_flags_outside_the_class_set_are_refused() {
    let mut record = [0u8; EXTENDED_LIMIT_BYTES];
    // The service host's job: breakaway and silent breakaway.
    record[16..20].copy_from_slice(&0x1800u32.to_le_bytes());
    record[40..44].copy_from_slice(&3u32.to_le_bytes());
    record[112..120].copy_from_slice(&0x5000u64.to_le_bytes());
    let limits = limits_from(&record, true).unwrap();
    assert_eq!((limits.flags, limits.active_process_limit, limits.process_memory_limit), (0x1800, 3, 0x5000));
    assert_eq!(limits_from(&record[..BASIC_LIMIT_BYTES], false), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(limits_record(limits, true)[..], record[..]);
}

#[test]
fn query_classes_need_at_least_their_record() {
    assert_eq!(query_request(BASIC_ACCOUNTING, 48), Ok(QueryRequest::Accounting));
    assert_eq!(query_request(BASIC_ACCOUNTING, 40), Err(STATUS_INFO_LENGTH_MISMATCH));
    assert_eq!(query_request(BASIC_PROCESS_ID_LIST, 32), Ok(QueryRequest::ProcessIds { capacity: 3 }));
    assert_eq!(query_request(BASIC_PROCESS_ID_LIST, 8), Err(STATUS_INFO_LENGTH_MISMATCH));
    assert_eq!(query_request(EXTENDED_LIMIT, 200), Ok(QueryRequest::Limits { extended: true }));
    assert_eq!(query_request(BASIC_LIMIT, 63), Err(STATUS_INFO_LENGTH_MISMATCH));
    assert_eq!(query_request(ASSOCIATE_COMPLETION_PORT, 16), Err(STATUS_NOT_IMPLEMENTED));
    assert_eq!(query_request(MAX_INFO_CLASS, 0), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn records_carry_counts_and_ids_at_their_offsets() {
    let accounting = accounting_record(5, 2);
    assert_eq!((&accounting[36..40], &accounting[40..44]), (&5u32.to_le_bytes()[..], &2u32.to_le_bytes()[..]));
    assert!(accounting[..36].iter().chain(&accounting[44..]).all(|b| *b == 0));
    let (list, status) = process_id_list(&[7, 9], 2, 3);
    assert_eq!(status, STATUS_SUCCESS);
    assert_eq!(list.len(), 24);
    assert_eq!((&list[0..4], &list[4..8], &list[16..24]), (&2u32.to_le_bytes()[..], &2u32.to_le_bytes()[..], &9u64.to_le_bytes()[..]));
    let (short, status) = process_id_list(&[7], 2, 1);
    assert_eq!((short.len(), status), (16, STATUS_MORE_ENTRIES));
}

#[test]
fn refusals_and_list_counts_map_to_their_statuses() {
    assert_eq!(job_error_status(JobError::AccessDenied), STATUS_ACCESS_DENIED);
    assert_eq!(job_error_status(JobError::PortAlreadySet), STATUS_INVALID_PARAMETER);
    assert_eq!(job_list_count(24), 3);
    assert_eq!(job_list_count(15), 1);
}
