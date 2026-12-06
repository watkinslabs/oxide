use super::*;
use syscall::registry_name::{Name, NameStr};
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
    assert_eq!(frame_set(9, NameStr::new("Name"), 4, &[1, 2]),
        [registry_wire::SET, 9, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, b'N', b'a', b'm', b'e', 4, 0, 0, 0, 2, 0, 0, 0, 1, 2]);
    assert_eq!(frame_open(1, None, NameStr::new("K"), 0x2_0019, 0), [registry_wire::OPEN, 1, 1, 0, 0, 0, b'K', 0x19, 0, 2, 0, 0, 0, 0, 0]);
    assert_eq!(frame_open(1, Some(5), NameStr::new(""), 3, registry_wire::REG_OPTION_OPEN_LINK), [registry_wire::OPEN_RELATIVE, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 8, 0, 0, 0]);
    assert_eq!(frame_create(0, None, NameStr::new("K"), 1, 6, &[9], NameStr::new("C")), [registry_wire::CREATE, 0, 1, 0, 0, 0, b'K', 1, 0, 0, 0, 6, 0, 0, 0, 1, 0, 0, 0, 9, 1, 0, 0, 0, b'C']);
    assert_eq!(frame_set_security(2, 4, &[7]), [registry_wire::SET_SECURITY, 2, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, 7]);
    assert_eq!(frame_load_hive(0, Some(3), NameStr::new(""), &[]), [registry_wire::LOAD_HIVE_RELATIVE, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
}

fn reparse(target: &str, rest: &str) -> Vec<u8> {
    let mut frame = alloc::vec![registry_wire::RESPONSE_REPARSE];
    for text in [target, rest] { frame.extend_from_slice(&(text.len() as u32).to_le_bytes()); frame.extend_from_slice(text.as_bytes()); }
    frame
}

#[test]
fn a_reparse_reply_decodes_and_restarts_at_the_target_then_the_rest() {
    let frame = reparse(r"\Registry\Machine\System\ControlSet001", "Control");
    assert_eq!(decode_reply(&frame), Some(Reply::Reparse { target: r"\Registry\Machine\System\ControlSet001".into(), rest: "Control".into() }));
    let mut asked = alloc::vec::Vec::new();
    let (reply, last) = resolve_reparse((syscall::registry_path::ROOT_CURRENT_USER, Name::from(r"Software\Link\Below")), "S-1-5-21-1000", |request| {
        asked.push(request.clone());
        Some(if request.1 == r"Software\Link\Below" { decode_reply(&frame).unwrap() } else { Reply::Handle { handle: 7, granted: 1 } })
    }, |_, root, name| Some((root, name))).unwrap();
    assert_eq!(reply, Reply::Handle { handle: 7, granted: 1 });
    assert_eq!(last, (syscall::registry_path::ROOT_MACHINE, Name::from(r"System\ControlSet001\Control")));
    assert_eq!(asked.len(), 2);
}

#[test]
fn a_reparse_loop_is_refused_after_the_bound_and_a_bad_target_is_not_found() {
    let looping = reparse(r"\Registry\Machine\Loop", "");
    let mut exchanges = 0;
    let refused = resolve_reparse((syscall::registry_path::ROOT_CURRENT_USER, Name::from("Loop")), "S-1-5-21-1000", |_| { exchanges += 1; decode_reply(&looping) }, |_, root, name| Some((root, name)));
    assert_eq!(refused.err(), Some(0xc000_000d));
    assert_eq!(exchanges, registry_wire::MAX_REPARSE + 1);
    let outside = reparse(r"\Nothing", "");
    assert_eq!(resolve_reparse((syscall::registry_path::ROOT_CURRENT_USER, Name::new()), "S-1-5-21-1000", |_| decode_reply(&outside), |_, root, name| Some((root, name))).err(), Some(0xc000_0034));
}

#[test]
fn a_request_carries_the_callers_token_around_its_frame() {
    let subject = ntsec::Subject::from_unix(1000, 1000, &[]).encode().unwrap();
    let inner = frame_key(registry_wire::CLOSE, 3);
    let enclosed = frame_as(&subject, &inner);
    assert_eq!(enclosed[0], registry_wire::AS_SUBJECT);
    assert_eq!(&enclosed[1..5], &(subject.len() as u32).to_le_bytes());
    assert_eq!(ntsec::Subject::decode(&enclosed[5..5 + subject.len()]), ntsec::Subject::decode(&subject));
    assert_eq!(&enclosed[5 + subject.len()..9 + subject.len()], &(inner.len() as u32).to_le_bytes());
    assert_eq!(&enclosed[9 + subject.len()..], inner.as_slice());
}

/// An enumeration through a deleted key reports the deletion, not a generic
/// failure; a lost exchange is the generic failure.
#[test]
fn enumeration_refusal_keeps_the_service_status() {
    const STATUS_KEY_DELETED: u64 = 0xc000_017c;
    const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
    const STATUS_UNSUCCESSFUL: u64 = 0xc000_0001;
    assert_eq!(keys_reply(Some(Reply::Failure(registry_wire::ERROR_DELETED))), Err(STATUS_KEY_DELETED));
    assert_eq!(values_reply(Some(Reply::Failure(registry_wire::ERROR_DELETED))), Err(STATUS_KEY_DELETED));
    assert_eq!(values_reply(Some(Reply::Failure(registry_wire::ERROR_ACCESS_DENIED))), Err(STATUS_ACCESS_DENIED));
    assert_eq!(keys_reply(None), Err(STATUS_UNSUCCESSFUL));
    assert_eq!(keys_reply(Some(Reply::Success)), Err(STATUS_UNSUCCESSFUL));
    assert_eq!(keys_reply(Some(Reply::Keys(vec![Name::from("a")]))), Ok(vec![Name::from("a")]));
}
