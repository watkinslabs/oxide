use super::*;
use alloc::vec;

#[test]
fn exported_hive_reply_is_bounded_and_decoded_without_copying_a_claimed_tail() {
    let payload = b"OXHIVE\0\x01payload";
    let mut reply = vec![registry_wire::RESPONSE_BYTES];
    reply.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    reply.extend_from_slice(payload);
    assert!(matches!(decode_reply(&reply), Some(Reply::Bytes(bytes)) if bytes == payload));
    let mut malformed = reply.clone();
    malformed[1..5].copy_from_slice(&((payload.len() as u32) - 1).to_le_bytes());
    assert!(decode_reply(&malformed).is_none());
}

#[test]
fn reply_decoder_rejects_truncation_and_trailing_bytes() {
    let mut value = vec![registry_wire::RESPONSE_VALUE];
    value.extend_from_slice(&4u32.to_le_bytes());
    value.extend_from_slice(&8u32.to_le_bytes());
    value.extend_from_slice(b"data");
    assert!(decode_reply(&value).is_none());
    assert!(decode_reply(&[registry_wire::RESPONSE_SUCCESS, 0]).is_none());
}

#[test]
fn reply_decoder_rejects_oversized_and_invalid_key_lists() {
    let mut keys = vec![registry_wire::RESPONSE_KEYS];
    keys.extend_from_slice(&((1u32 << 20) + 1).to_le_bytes());
    assert!(decode_reply(&keys).is_none());
    let mut keys = vec![registry_wire::RESPONSE_KEYS];
    keys.extend_from_slice(&1u32.to_le_bytes());
    keys.extend_from_slice(&2u32.to_le_bytes());
    keys.extend_from_slice(b"x");
    assert!(decode_reply(&keys).is_none());
}

/// Open and create replies carry the rights the service granted; the old
/// grant-less shapes are refused rather than read as a handle.
#[test]
fn handle_replies_carry_the_granted_rights() {
    let mut handle = vec![registry_wire::RESPONSE_HANDLE];
    handle.extend_from_slice(&0x1234u64.to_le_bytes()); handle.extend_from_slice(&0x2_0019u32.to_le_bytes());
    assert_eq!(decode_reply(&handle), Some(Reply::Handle { handle: 0x1234, granted: 0x2_0019 }));
    assert!(decode_reply(&handle[..9]).is_none());
    let mut created = vec![registry_wire::RESPONSE_CREATED];
    created.extend_from_slice(&7u64.to_le_bytes()); created.push(1); created.extend_from_slice(&0xf_003fu32.to_le_bytes());
    assert_eq!(decode_reply(&created), Some(Reply::Created { handle: 7, created: true, granted: 0xf_003f }));
    created[9] = 2; assert!(decode_reply(&created).is_none());
}

#[test]
fn registry_frames_encode_lengths_handles_and_access_little_endian() {
    assert_eq!(frame_key(registry_wire::FLUSH, 0x0102_0304_0506_0708), [registry_wire::FLUSH, 8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!(frame_set(9, "Name", 4, &[1, 2]),
        [registry_wire::SET, 9, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, b'N', b'a', b'm', b'e', 4, 0, 0, 0, 2, 0, 0, 0, 1, 2]);
    assert_eq!(frame_open(1, None, "K", 0x2_0019), [registry_wire::OPEN, 1, 1, 0, 0, 0, b'K', 0x19, 0, 2, 0]);
    assert_eq!(frame_open(1, Some(5), "", 3), [registry_wire::OPEN_RELATIVE, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0]);
    assert_eq!(frame_create(0, None, "K", 1, 6, &[9], "C"), [registry_wire::CREATE, 0, 1, 0, 0, 0, b'K', 1, 0, 0, 0, 6, 0, 0, 0, 1, 0, 0, 0, 9, 1, 0, 0, 0, b'C']);
    assert_eq!(frame_set_security(2, 4, &[7]), [registry_wire::SET_SECURITY, 2, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, 7]);
    assert_eq!(frame_load_hive(0, Some(3), "", &[]), [registry_wire::LOAD_HIVE_RELATIVE, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
}
