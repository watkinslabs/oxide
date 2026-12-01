#![cfg(target_os = "oxide-kernel")]

//! Usercopy shim for the common fscrypt ioctl owner.

use alloc::vec;
use alloc::vec::Vec;

use fscrypt::ioctl::spec::{self, Indirect, Payload};
use fscrypt::uapi::*;
use syscall::errno::Errno;

use crate::ioctl_user as user;
use crate::userbuf::{validate_user_buf_readable, validate_user_buf_writable};

pub(super) fn handle(cur: &sched::Task, file: &vfs::FileRef, req: u64, arg: u64) -> Option<i64> {
    let cmd = req as u32;
    let shape = spec::get(cmd)?;
    if !fscrypt_vfs::ioctl::claims(file) { return None; }
    if !fscrypt_vfs::ioctl::supported(file) { return Some(err(Errno::Eopnotsupp)); }
    let cap = cur.has_cap(sched::cap::SYS_ADMIN);
    if cmd == REMOVE_ENCRYPTION_KEY_ALL_USERS && !cap { return Some(err(Errno::Eacces)); }

    // Context lookup precedes importing the caller's capacity for this command.
    let policy_ex = if cmd == GET_ENCRYPTION_POLICY_EX {
        match fscrypt_vfs::ioctl::policy_ex_body(file) {
            Ok(body) => Some(body),
            Err(error) => return Some(vfs_err(error)),
        }
    } else { None };

    let mut payload = vec![0u8; spec::payload_len(shape)];
    if let Err(rv) = fetch(shape.payload, arg, &mut payload) { return Some(rv); }
    if cmd == SET_ENCRYPTION_POLICY && payload.first().copied() == Some(fscrypt::uapi::POLICY_V2) {
        payload.resize(POLICY_V2_SIZE as usize, 0);
        if let Err(rv) = readable(arg, payload.len())
            .and_then(|_| user::get_into(arg, &mut payload)) { return Some(rv); }
    }
    let raw = match fetch_raw(shape.indirect, arg, &payload) {
        Ok(raw) => raw,
        Err(rv) => return Some(rv),
    };
    let request = match fscrypt::ioctl::request::decode(cmd, &payload, &raw, cap) {
        Ok(request) => request,
        Err(error) => return Some(err(error)),
    };
    let reply = if let Some(body) = policy_ex {
        let capacity = match fscrypt::ioctl::arg::u64_at(&payload, POLICY_EX_SIZE_FIELD) {
            Ok(value) => value,
            Err(error) => return Some(err(error)),
        };
        match fscrypt_vfs::ioctl::policy_ex_reply(&body, capacity) {
            Ok(reply) => reply,
            Err(error) => return Some(vfs_err(error)),
        }
    } else {
        let cred = crate::pathresolve::current_cred();
        let caller = fscrypt_vfs::ioctl::Caller {
            cap_sys_admin: cap,
            cap_fowner: cur.has_cap(sched::cap::FOWNER),
            fsuid: cred.uid,
            owner_or_capable: vfs::inode::inode_owner_or_capable(
                &vfs::mount::idmap_for(file.mnt_id()), file.inode(), &cred),
        };
        match fscrypt_vfs::ioctl::execute(file, caller, request,
                                          &fs::keyring::FSCRYPT_PROVISIONING_KEYS,
                                          &fs::keyring::FSCRYPT_CLAIM_QUOTA) {
            Ok(reply) => reply,
            Err(error) => return Some(vfs_err(error)),
        }
    };
    if !reply.payload.is_empty() {
        if let Err(rv) = writable(arg, reply.payload.len())
            .and_then(|_| user::put_bytes(arg, &reply.payload)) { return Some(rv); }
    }
    Some(0)
}

fn fetch(kind: Payload, arg: u64, payload: &mut [u8]) -> Result<(), i64> {
    match kind {
        Payload::In(_) => readable(arg, payload.len()).and_then(|_| user::get_into(arg, payload)),
        Payload::Out(_) => writable(arg, payload.len()),
        Payload::InOut(_) => {
            readable(arg, payload.len())?;
            writable(arg, payload.len())?;
            user::get_into(arg, payload)
        }
    }
}

fn fetch_raw(kind: Indirect, arg: u64, payload: &[u8]) -> Result<Vec<u8>, i64> {
    if kind != Indirect::RawKey { return Ok(Vec::new()); }
    let size = fscrypt::ioctl::arg::u32_at(payload, ADD_KEY_RAW_SIZE)
        .map_err(err)? as usize;
    if size > MAX_HW_WRAPPED_KEY_SIZE { return Err(err(Errno::Einval)); }
    let mut raw = vec![0u8; size];
    if size != 0 {
        let at = arg.checked_add(ADD_KEY_RAW as u64).ok_or_else(|| err(Errno::Efault))?;
        readable(at, size)?;
        user::get_into(at, &mut raw)?;
    }
    Ok(raw)
}

fn readable(at: u64, len: usize) -> Result<(), i64> {
    validate_user_buf_readable(at, len as u64, 1)
}

fn writable(at: u64, len: usize) -> Result<(), i64> {
    validate_user_buf_writable(at, len as u64, 1)
}

fn err(error: Errno) -> i64 { -(error.as_i32() as i64) }
fn vfs_err(error: vfs::VfsError) -> i64 { -(error as i32 as i64) }
