use super::*;

#[test]
fn each_client_write_is_observed_and_setter_changes_only_owned_field() {
    let mut bytes = abi::encode_dc_attr(0x10040, 2, 2, abi::DcText::default()).unwrap();
    let mut old = u32::from_le_bytes(bytes[abi::dc::BRUSH_COLOR..abi::dc::BRUSH_COLOR + 4].try_into().unwrap());
    for color in [0x00112233u32, 0x01000001, 0x10ff0002, 0x00abcdef] {
        let before = bytes;
        let (previous, encoded) = replacement(&bytes, color);
        assert_eq!(previous, old);
        bytes[abi::dc::BRUSH_COLOR..abi::dc::BRUSH_COLOR + 4].copy_from_slice(&encoded);
        assert_eq!(encoded, color.to_le_bytes());
        old = color;
        assert_eq!(&bytes[..abi::dc::BRUSH_COLOR], &before[..abi::dc::BRUSH_COLOR]);
        assert_eq!(&bytes[abi::dc::BRUSH_COLOR + 4..], &before[abi::dc::BRUSH_COLOR + 4..]);
    }
}
