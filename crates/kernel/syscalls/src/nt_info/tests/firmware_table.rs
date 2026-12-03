use super::*;

const DATA: &[u8] = &[0, 2, 8, 0, 6, 0, 0, 0, 127, 4, 0, 1, 0, 0];

#[test]
fn a_buffer_shorter_than_the_header_is_a_length_mismatch_reporting_the_header() {
    assert_eq!(answer(15, RSMB, ACTION_GET, Some(DATA)), Answer { table_length: None, table: None, status: INFO_LENGTH_MISMATCH, reported: 16 });
}

#[test]
fn get_returns_the_raw_smbios_data_after_the_header() {
    let fits = answer(16 + DATA.len() as u32, RSMB, ACTION_GET, Some(DATA));
    assert_eq!(fits, Answer { table_length: Some(DATA.len() as u32), table: Some(DATA.to_vec()), status: SUCCESS, reported: 30 });
}

/// Too small: the table length is still filled and the full size reported,
/// so the caller can retry with the right buffer.
#[test]
fn a_short_get_fills_the_table_length_and_reports_the_size() {
    assert_eq!(answer(16, RSMB, ACTION_GET, Some(DATA)), Answer { table_length: Some(14), table: None, status: BUFFER_TOO_SMALL, reported: 30 });
}

#[test]
fn enumeration_lists_table_zero() {
    assert_eq!(answer(20, RSMB, ACTION_ENUMERATE, Some(DATA)), Answer { table_length: Some(4), table: Some(alloc::vec![0, 0, 0, 0]), status: SUCCESS, reported: 20 });
    assert_eq!(answer(16, RSMB, ACTION_ENUMERATE, Some(DATA)).status, BUFFER_TOO_SMALL);
}

#[test]
fn other_providers_actions_and_a_machine_without_tables_are_not_implemented() {
    assert_eq!(answer(64, 0x4143_5049, ACTION_GET, Some(DATA)), Answer { table_length: None, table: None, status: NOT_IMPLEMENTED, reported: 0 });
    assert_eq!(answer(64, RSMB, 2, Some(DATA)).status, NOT_IMPLEMENTED);
    assert_eq!(answer(64, RSMB, ACTION_GET, None).status, NOT_IMPLEMENTED);
}
