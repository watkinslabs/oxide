//! Decoded common fscrypt ioctl requests.

use alloc::vec::Vec;

use syscall::errno::Errno;

use super::arg::{self, AddKey, KeySpec};
use crate::uapi::*;

/// One decoded fscrypt ioctl request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    SetPolicy(Vec<u8>),
    GetPwsalt,
    GetPolicy,
    GetPolicyEx { capacity: u64 },
    AddKey { key: AddKey, raw: Vec<u8> },
    RemoveKey { spec: KeySpec, all_users: bool },
    GetKeyStatus { spec: KeySpec },
    GetNonce,
}

/// Decode already-copied caller bytes. # C: O(argument bytes)
pub fn decode(cmd: u32, payload: &[u8], raw: &[u8], cap_sys_admin: bool)
    -> Result<Request, Errno> {
    Ok(match cmd {
        SET_ENCRYPTION_POLICY => Request::SetPolicy(payload.to_vec()),
        GET_ENCRYPTION_PWSALT => Request::GetPwsalt,
        GET_ENCRYPTION_POLICY => Request::GetPolicy,
        GET_ENCRYPTION_POLICY_EX =>
            Request::GetPolicyEx { capacity: arg::u64_at(payload, POLICY_EX_SIZE_FIELD)? },
        ADD_ENCRYPTION_KEY => {
            let key = arg::add_key(payload, cap_sys_admin)?;
            if raw.len() != key.raw_size as usize { return Err(Errno::Efault); }
            Request::AddKey { key, raw: raw.to_vec() }
        }
        REMOVE_ENCRYPTION_KEY | REMOVE_ENCRYPTION_KEY_ALL_USERS => Request::RemoveKey {
            spec: arg::remove_key(payload, cap_sys_admin)?,
            all_users: cmd == REMOVE_ENCRYPTION_KEY_ALL_USERS,
        },
        GET_ENCRYPTION_KEY_STATUS =>
            Request::GetKeyStatus { spec: arg::key_status(payload)? },
        GET_ENCRYPTION_NONCE => Request::GetNonce,
        _ => return Err(Errno::Enotty),
    })
}
