use super::super::name::segment_file_name;
use super::super::IPC_PRIVATE;

#[test]
fn private_key_names_sysv_zero() {
    assert_eq!(segment_file_name(IPC_PRIVATE), "SYSV00000000");
}

#[test]
fn key_is_eight_lowercase_hex_digits() {
    assert_eq!(segment_file_name(0x2a), "SYSV0000002a");
    assert_eq!(segment_file_name(0x1234_abcd), "SYSV1234abcd");
}

#[test]
fn negative_key_renders_its_32_bit_pattern() {
    assert_eq!(segment_file_name(-1), "SYSVffffffff");
    assert_eq!(segment_file_name(i32::MIN), "SYSV80000000");
}
