use super::*;




#[test]
fn exact_procedure_table_does_not_read_eighteenth_entry() {
    let mut reads = 0;
    assert!(validate_table(0x1000, CLIENT_PROCS_BYTES, |address| {
        reads += 1;
        address < 0x1088
    }));
    assert_eq!(reads, 17);
    let mut workers = 0;
    assert!(validate_table(0x2000, WORKERS_BYTES, |_| { workers += 1; true }));
    assert_eq!(workers, 11);
}

#[test]
fn table_probe_stops_at_fault_and_address_wrap() {
    let mut reads = 0;
    assert!(!validate_table(0x1000, CLIENT_PROCS_BYTES, |address| { reads += 1; address != 0x1010 }));
    assert_eq!(reads, 3);
    assert!(!validate_table(u64::MAX - 7, 16, |_| true));
}
