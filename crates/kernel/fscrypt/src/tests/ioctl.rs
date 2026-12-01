use syscall::errno::Errno;

use super::*;
use crate::ioctl::{arg, spec};

#[test]
fn common_owner_covers_every_fscrypt_command_number() {
    let commands = [SET_ENCRYPTION_POLICY, GET_ENCRYPTION_PWSALT, GET_ENCRYPTION_POLICY,
        GET_ENCRYPTION_POLICY_EX, ADD_ENCRYPTION_KEY, REMOVE_ENCRYPTION_KEY,
        REMOVE_ENCRYPTION_KEY_ALL_USERS, GET_ENCRYPTION_KEY_STATUS, GET_ENCRYPTION_NONCE];
    assert!(commands.into_iter().all(|command| spec::get(command).is_some()));
    assert_eq!(SET_ENCRYPTION_POLICY, 0x800c_6613);
    assert_eq!(GET_ENCRYPTION_NONCE, 0x8010_661b);
}

#[test]
fn add_key_shape_precedes_descriptor_permission() {
    let mut bytes = alloc::vec![0u8; ADD_KEY_ARG_SIZE as usize];
    arg::put_u32(&mut bytes, SPEC_TYPE, KEY_SPEC_TYPE_DESCRIPTOR).unwrap();
    arg::put_u32(&mut bytes, ADD_KEY_RESERVED, 1).unwrap();
    assert_eq!(arg::add_key(&bytes, false), Err(Errno::Einval));
    arg::put_u32(&mut bytes, ADD_KEY_RESERVED, 0).unwrap();
    assert_eq!(arg::add_key(&bytes, false), Err(Errno::Eacces));
}

#[test]
fn v2_policy_wire_round_trips_through_the_common_codec() {
    let policy = Policy { version: POLICY_V2, contents_mode: MODE_AES_256_XTS,
        filenames_mode: MODE_AES_256_CTS, flags: FLAGS_PAD_16, log2_data_unit_size: 12,
        key: KeyId::Identifier([0x5a; KEY_IDENTIFIER_SIZE]) };
    let bytes = encode_policy(&policy);
    assert_eq!(bytes.len(), POLICY_V2_SIZE as usize);
    assert_eq!(parse_policy(&bytes), Ok(policy));
    assert_eq!(encode_policy_v1(&policy), None);
}
