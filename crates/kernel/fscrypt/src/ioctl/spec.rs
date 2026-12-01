//! Usercopy shape for the common fscrypt ioctl family.

use crate::uapi::*;

/// Fixed argument direction and length.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Payload { In(u32), Out(u32), InOut(u32) }

/// Caller memory following the fixed argument.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Indirect { None, Policy, RawKey }

/// Complete usercopy shape.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Spec { pub payload: Payload, pub indirect: Indirect }

/// Shape of a common fscrypt command, or `None` for another ioctl family. # C: O(1)
pub fn get(cmd: u32) -> Option<Spec> {
    let fixed = |payload| Spec { payload, indirect: Indirect::None };
    Some(match cmd {
        SET_ENCRYPTION_POLICY => Spec { payload: Payload::In(POLICY_V1_SIZE), indirect: Indirect::Policy },
        GET_ENCRYPTION_PWSALT => fixed(Payload::Out(PWSALT_SIZE)),
        GET_ENCRYPTION_POLICY => fixed(Payload::Out(POLICY_V1_SIZE)),
        GET_ENCRYPTION_POLICY_EX => fixed(Payload::InOut(POLICY_EX_ARG_SIZE)),
        ADD_ENCRYPTION_KEY => Spec { payload: Payload::InOut(ADD_KEY_ARG_SIZE), indirect: Indirect::RawKey },
        REMOVE_ENCRYPTION_KEY | REMOVE_ENCRYPTION_KEY_ALL_USERS =>
            fixed(Payload::InOut(REMOVE_KEY_ARG_SIZE)),
        GET_ENCRYPTION_KEY_STATUS => fixed(Payload::InOut(KEY_STATUS_ARG_SIZE)),
        GET_ENCRYPTION_NONCE => fixed(Payload::Out(FILE_NONCE_WIRE_SIZE)),
        _ => return None,
    })
}

/// Fixed argument byte length. # C: O(1)
pub fn payload_len(spec: Spec) -> usize {
    match spec.payload { Payload::In(n) | Payload::Out(n) | Payload::InOut(n) => n as usize }
}
