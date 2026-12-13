use super::*;
use syscall::registry_name::NameStr;

fn record(length: u32, root: u64, attributes: u32) -> [u8; OBJECT_ATTRIBUTES_BYTES] {
    let mut bytes = [0u8; OBJECT_ATTRIBUTES_BYTES];
    bytes[0..4].copy_from_slice(&length.to_le_bytes()); bytes[8..16].copy_from_slice(&root.to_le_bytes());
    bytes[16..24].copy_from_slice(&0x1000u64.to_le_bytes()); bytes[24..28].copy_from_slice(&attributes.to_le_bytes());
    bytes
}

#[test]
fn the_record_needs_the_x64_length_and_names_root_name_and_attributes() {
    assert_eq!(key_attributes(&record(40, 0, 0)), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(key_attributes(&record(48, 7, 0x140)), Ok(KeyAttributes { root: 7, object_name: 0x1000, attributes: 0x140 }));
    assert_eq!(key_attributes(&record(56, 7, 0x140)), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn every_option_the_wrappers_pass_is_admitted() {
    for options in [0, 0x1, 0x2, 0x4, 0x8, 0xa, 0x5, 0xf] {
        assert_eq!(open_options(options, 0), options & registry_wire::REG_OPTION_OPEN_LINK);
        assert_eq!(create_options(options, 0x40 | 0x80), options);
    }
    assert_eq!(open_options(0, OBJ_OPENLINK), registry_wire::REG_OPTION_OPEN_LINK);
    assert_eq!(create_options(0, OBJ_OPENLINK), registry_wire::REG_OPTION_OPEN_LINK);
}

#[test]
fn a_name_starts_at_its_hive_or_below_its_root_key() {
    assert_eq!(key_start(0, NameStr::new(r"\Registry\Machine\System"), "S-1-5-21-0"), Ok(KeyStart::Hive { root: 0, name: "System".into() }));
    assert_eq!(key_start(9, NameStr::new(r"System\CurrentControlSet\Control\ComputerName\ActiveComputerName"), "S-1-5-21-0"),
        Ok(KeyStart::Below { handle: 9, name: r"System\CurrentControlSet\Control\ComputerName\ActiveComputerName".into() }));
    assert!(key_start(9, NameStr::new(r"\Registry\Machine"), "S-1-5-21-0").is_err());
}

/// KI-1645: kernelbase's per-element key walk (create_subkey/open_subkey)
/// passes a UNICODE_STRING whose MaximumLength is whatever the stack held,
/// often below Length; the name is still read by its Length.
#[test]
fn a_name_is_read_by_its_length_whatever_its_maximum() {
    assert_eq!(counted_name_bytes(34, 6, 0x1000, 1024), Some(34), "MaximumLength left unset");
    assert_eq!(counted_name_bytes(0, 0, 0, 1024), Some(0));
    assert_eq!(counted_name_bytes(3, 3, 0x1000, 1024), None, "half a code unit");
    assert_eq!(counted_name_bytes(4, 4, 0, 1024), None, "no buffer");
    assert_eq!(counted_name_bytes(2048, 2048, 0x1000, 1024), None, "over the bound");
}
