//! Common fscrypt ioctl semantics over a filesystem's `s_cop` callbacks.

use alloc::vec::Vec;

use fscrypt::ioctl::arg::{self, KeySpec};
use fscrypt::ioctl::request::Request;
use fscrypt::uapi::*;
use vfs::{File, FileType, VfsError};

/// Caller facts consumed by the common permission ladder.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Caller {
    pub cap_sys_admin: bool,
    pub cap_fowner: bool,
    pub fsuid: u32,
    pub owner_or_capable: bool,
}

/// Bytes copied back over the ioctl argument.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reply { pub payload: Vec<u8> }

impl Reply {
    fn done() -> Self { Self { payload: Vec::new() } }
    fn payload(payload: Vec<u8>) -> Self { Self { payload } }
}

/// Whether the file's mounted format exposes the fscrypt ioctl family. # C: O(1)
pub fn supported(file: &File) -> bool {
    let Some(sb) = file.inode().i_sb() else { return false; };
    sb.fscrypt_operations().is_some_and(|ops| ops.enabled(&sb))
}

/// Whether this filesystem owns the fscrypt ioctl family, even when disabled. # C: O(1)
pub fn claims(file: &File) -> bool {
    file.inode().i_sb().is_some_and(|sb| sb.fscrypt_operations().is_some())
}

/// Read and encode a stored policy before GET_POLICY_EX imports capacity. # C: backend-dependent
pub fn policy_ex_body(file: &File) -> vfs::KResult<Vec<u8>> {
    let inode = file.inode();
    let sb = inode.i_sb().ok_or(VfsError::Enotty)?;
    let ops = sb.fscrypt_operations().ok_or(VfsError::Enotty)?;
    if !ops.enabled(&sb) { return Err(VfsError::Eopnotsupp); }
    Ok(fscrypt::ioctl::encode_policy(&read_context(ops.as_ref(), inode)?.policy))
}

/// Complete GET_POLICY_EX after userspace capacity has been imported. # C: O(policy bytes)
pub fn policy_ex_reply(body: &[u8], capacity: u64) -> vfs::KResult<Reply> {
    if body.len() as u64 > capacity { return Err(VfsError::Eoverflow); }
    let mut out = alloc::vec![0u8; POLICY_EX_SIZE_FIELD + 8 + body.len()];
    arg::put_u64(&mut out, POLICY_EX_SIZE_FIELD, body.len() as u64).map_err(errno_error)?;
    out[POLICY_EX_POLICY..POLICY_EX_POLICY + body.len()].copy_from_slice(body);
    Ok(Reply::payload(out))
}

/// Execute one already-decoded common request. # C: backend-dependent
pub fn execute(file: &File, caller: Caller, request: Request,
    provisioning: &dyn fscrypt::ProvisioningKeys, quota: &dyn fscrypt::ClaimQuota)
    -> vfs::KResult<Reply> {
    let inode = file.inode();
    let sb = inode.i_sb().ok_or(VfsError::Enotty)?;
    let ops = sb.fscrypt_operations().ok_or(VfsError::Enotty)?;
    if !ops.enabled(&sb) { return Err(VfsError::Eopnotsupp); }
    let keys = super::keyring(&sb).ok_or(VfsError::Eio)?;
    match request {
        Request::SetPolicy(bytes) => {
            let policy = fscrypt::ioctl::parse_policy(&bytes).map_err(crypt_error)?;
            if !caller.owner_or_capable { return Err(VfsError::Eacces); }
            let _write = file.mount_write_guard()?;
            let _lock = inode.inode_lock();
            match read_context(ops.as_ref(), inode) {
                Ok(held) => return if fscrypt::policy::equal(&held.policy, &policy) {
                    Ok(Reply::done())
                } else { Err(VfsError::Eexist) },
                Err(VfsError::Enodata) => {}
                Err(VfsError::Einval) | Err(VfsError::Enopkg) => return Err(VfsError::Eexist),
                Err(error) => return Err(error),
            }
            if inode.file_type() != FileType::Directory { return Err(VfsError::Enotdir); }
            if inode.i_flags() & vfs::inode::S_DEAD != 0 { return Err(VfsError::Enoent); }
            if !ops.empty_dir(inode)? { return Err(VfsError::Enotempty); }
            let inode_facts = inode_facts(inode);
            let raw_facts = ops.facts(inode)?;
            let fs_facts = fscrypt::FsFacts {
                max_file_bytes: raw_facts.max_file_bytes,
                blkbits: raw_facts.blkbits,
                max_name_len: raw_facts.max_name_len,
                stable_inodes: raw_facts.stable_inodes,
                inodes_32bit: raw_facts.inodes_32bit,
                subblock_data_units: raw_facts.subblock_data_units,
            };
            fscrypt::support::check(&policy, &inode_facts, &fs_facts).map_err(crypt_error)?;
            if policy.version == POLICY_V2 && !caller.cap_fowner
                && !keys.status_for(&policy.key, caller.fsuid).added_by_self {
                return Err(VfsError::Enokey);
            }
            let mut nonce = [0u8; FILE_NONCE_SIZE];
            crng::fill(&mut nonce);
            let context = fscrypt::Context { policy, nonce };
            let (raw, used) = fscrypt::policy::serialize(&context);
            ops.set_context(inode, &raw[..used])?;
            Ok(Reply::done())
        }
        Request::GetPwsalt => {
            if let Some(held) = ops.get_pwsalt(inode)? {
                return Ok(Reply::payload(held.to_vec()));
            }
            let _write = file.mount_write_guard()?;
            let mut fresh = [0u8; PWSALT_SIZE as usize];
            crng::fill(&mut fresh);
            Ok(Reply::payload(ops.set_pwsalt(inode, fresh)?.to_vec()))
        }
        Request::GetPolicy => {
            let context = read_context(ops.as_ref(), inode)?;
            let bytes = fscrypt::ioctl::encode_policy_v1(&context.policy)
                .ok_or(VfsError::Einval)?;
            Ok(Reply::payload(bytes))
        }
        Request::GetPolicyEx { capacity } => {
            policy_ex_reply(&fscrypt::ioctl::encode_policy(&read_context(ops.as_ref(), inode)?.policy),
                            capacity)
        }
        Request::AddKey { key, raw } => {
            let raw = if key.key_id == 0 { raw } else {
                provisioning.read(key.key_id, spec_type(&key.spec), key.flags)
                    .map_err(VfsError::from_posix_errno)?
            };
            let master = if key.flags & ADD_KEY_FLAG_HW_WRAPPED == 0 {
                fscrypt::MasterKey::new(&raw).map_err(crypt_error)?
            } else {
                let secret = ops.derive_sw_secret(inode, &raw)?;
                let secret: [u8; fscrypt::uapi::SW_SECRET_SIZE] = secret.try_into()
                    .map_err(|_| VfsError::Eio)?;
                fscrypt::MasterKey::new_hw_wrapped(&raw, &secret).map_err(crypt_error)?
            };
            let id = match key.spec {
                KeySpec::Descriptor(descriptor) => fscrypt::KeyId::Descriptor(descriptor),
                KeySpec::Identifier(_) => fscrypt::KeyId::Identifier(master.identifier()),
            };
            match id {
                fscrypt::KeyId::Descriptor(_) => { keys.add_descriptor(id, master); }
                fscrypt::KeyId::Identifier(_) => {
                    keys.add(id, master, caller.fsuid, quota)
                        .map_err(VfsError::from_posix_errno)?;
                }
            }
            let spec = spec_of(id);
            let mut out = alloc::vec![0u8; ADD_KEY_ARG_SIZE as usize];
            arg::put_key_spec(&mut out, ADD_KEY_SPECIFIER, &spec).map_err(errno_error)?;
            arg::put_u32(&mut out, ADD_KEY_RAW_SIZE, key.raw_size).map_err(errno_error)?;
            Ok(Reply::payload(out))
        }
        Request::RemoveKey { spec, all_users } => {
            if all_users && !caller.cap_sys_admin { return Err(VfsError::Eacces); }
            let id = id_of(spec);
            let removal = keys.remove_claim(&id, caller.fsuid, all_users)
                .map_err(|_| VfsError::Enokey)?;
            let mut flags = 0u32;
            if removal == fscrypt::Removal::OtherUsers {
                flags |= KEY_REMOVAL_STATUS_FLAG_OTHER_USERS;
            } else {
                let _ = sb.sync_filesystem();
                keys.evict_dentries(&id);
                keys.reap_removed(&id);
                if keys.files_busy(&id) { flags |= KEY_REMOVAL_STATUS_FLAG_FILES_BUSY; }
            }
            let mut out = alloc::vec![0u8; REMOVE_KEY_ARG_SIZE as usize];
            arg::put_key_spec(&mut out, REMOVE_KEY_SPECIFIER, &spec).map_err(errno_error)?;
            arg::put_u32(&mut out, REMOVE_KEY_REMOVAL_STATUS, flags).map_err(errno_error)?;
            Ok(Reply::payload(out))
        }
        Request::GetKeyStatus { spec } => {
            let status = keys.status_for(&id_of(spec), caller.fsuid);
            let mut out = alloc::vec![0u8; KEY_STATUS_ARG_SIZE as usize];
            arg::put_key_spec(&mut out, KEY_STATUS_SPECIFIER, &spec).map_err(errno_error)?;
            arg::put_u32(&mut out, KEY_STATUS_STATUS, match status.status {
                fscrypt::KeyStatus::Absent => KEY_STATUS_ABSENT,
                fscrypt::KeyStatus::Present => KEY_STATUS_PRESENT,
                fscrypt::KeyStatus::IncompletelyRemoved => KEY_STATUS_INCOMPLETELY_REMOVED,
            }).map_err(errno_error)?;
            if status.added_by_self {
                arg::put_u32(&mut out, KEY_STATUS_FLAGS, KEY_STATUS_FLAG_ADDED_BY_SELF)
                    .map_err(errno_error)?;
            }
            arg::put_u32(&mut out, KEY_STATUS_USER_COUNT, status.user_count)
                .map_err(errno_error)?;
            Ok(Reply::payload(out))
        }
        Request::GetNonce => Ok(Reply::payload(
            read_context(ops.as_ref(), inode)?.nonce.to_vec())),
    }
}

fn read_context(ops: &dyn vfs::FscryptOperations, inode: &vfs::Inode)
    -> vfs::KResult<fscrypt::Context> {
    fscrypt::policy::parse(&ops.get_context(inode)?).map_err(crypt_error)
}

fn inode_facts(inode: &vfs::Inode) -> fscrypt::InodeFacts {
    fscrypt::InodeFacts {
        is_dir: inode.file_type() == FileType::Directory,
        is_reg: inode.file_type() == FileType::Regular,
        is_symlink: inode.file_type() == FileType::Symlink,
        casefolded: inode.i_flags() & vfs::inode::S_CASEFOLD != 0,
    }
}

fn id_of(spec: KeySpec) -> fscrypt::KeyId {
    match spec {
        KeySpec::Descriptor(value) => fscrypt::KeyId::Descriptor(value),
        KeySpec::Identifier(value) => fscrypt::KeyId::Identifier(value),
    }
}

fn spec_of(id: fscrypt::KeyId) -> KeySpec {
    match id {
        fscrypt::KeyId::Descriptor(value) => KeySpec::Descriptor(value),
        fscrypt::KeyId::Identifier(value) => KeySpec::Identifier(value),
    }
}

fn spec_type(spec: &KeySpec) -> u32 {
    match spec {
        KeySpec::Descriptor(_) => KEY_SPEC_TYPE_DESCRIPTOR,
        KeySpec::Identifier(_) => KEY_SPEC_TYPE_IDENTIFIER,
    }
}

fn crypt_error(error: fscrypt::FscryptError) -> VfsError {
    VfsError::from_posix_errno(error.errno().as_i32())
}

fn errno_error(error: syscall::errno::Errno) -> VfsError {
    VfsError::from_posix_errno(error.as_i32())
}
