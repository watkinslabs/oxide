use super::*;
fn header() -> [u8; BYTES] {
    let mut bytes = [0u8; BYTES];
    bytes[..8].copy_from_slice(&0x1_4001_2340u64.to_le_bytes());
    bytes[8..16].copy_from_slice(&42u64.to_le_bytes());
    bytes[16..20].copy_from_slice(&0x30u32.to_le_bytes());
    bytes
}

#[test]
fn readiness_is_written_last_and_fault_leaves_hwnd_zero() {
    for failure in 0..5 {
        let mut bytes = [0u8; BYTES]; let mut calls = 0;
        let success = publish(0x10000, &header(), |address, input| {
            let call = calls; calls += 1;
            if call == failure { return false; }
            let start = (address - 0x10000) as usize;
            bytes[start..start + input.len()].copy_from_slice(input); true
        });
        assert_eq!(success, failure == 4);
        assert_eq!(u64::from_le_bytes(bytes[8..16].try_into().unwrap()), if success { 42 } else { 0 });
        if success { assert_eq!(bytes, header()); }
    }
}

#[test]
fn invalid_pointer_never_calls_transfer() {
    for pointer in [0, u64::MAX - 32] { assert!(!publish(pointer, &header(), |_, _| panic!("invalid range reached copy"))); }
}

#[test]
fn the_published_header_is_the_window_procedure_header() {
    assert_eq!(BYTES, crate::nt_window_winproc_contract::uapi::WIN_PROC_BYTES);
}
