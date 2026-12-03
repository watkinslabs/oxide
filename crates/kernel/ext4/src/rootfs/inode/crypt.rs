//! Ext4 callbacks and immutable facts supplied to common fscrypt ownership.

use alloc::sync::Arc;
use alloc::vec::Vec;

use fscrypt::{Context, FsFacts, Info, InodeFacts};
use vfs::{FileType, Inode, KResult, VfsError};

use super::data::xattr_guard;

/// ext4 storage callbacks; common fscrypt owns policy, keys and ioctl behavior.
pub(crate) struct Ext4CryptOps;

impl vfs::FscryptOperations for Ext4CryptOps {
    fn enabled(&self, sb: &vfs::SuperBlock) -> bool {
        sb.fs_info_as::<crate::rootfs::RootfsState>().is_some_and(|st|
            st.mount.live_feature_incompat() & crate::superblock::INCOMPAT_ENCRYPT != 0)
    }

    fn get_context(&self, inode: &Inode) -> KResult<Vec<u8>> {
        let _xattrs = xattr_guard(inode).map_err(xattr_error)?;
        inode.simple_xattrs().ok_or(VfsError::Eopnotsupp)?
            .get(crate::xattr::ENCRYPTION_CONTEXT_KEY).ok_or(VfsError::Enodata)
    }

    fn set_context(&self, inode: &Inode, context: &[u8]) -> KResult<()> {
        let (st, ino) = owner(inode)?;
        if ino == 2 { return Err(VfsError::Eperm); }
        if inode.i_flags() & vfs::inode::S_DAX != 0 { return Err(VfsError::Eopnotsupp); }
        let mut raw = st.mount.read_inode(ino).map_err(|e| super::regular::fs_err(&st, e))?;
        st.mount.convert_inline_for_encryption(ino, &raw)
            .map_err(|e| super::regular::fs_err(&st, e))?;
        raw = st.mount.read_inode(ino).map_err(|e| super::regular::fs_err(&st, e))?;
        let mut loaded = xattr_guard(inode).map_err(xattr_error)?;
        let store = inode.simple_xattrs().ok_or(VfsError::Eopnotsupp)?;
        let mut entries = store.entries();
        if entries.iter().any(|(name, _)| name == crate::xattr::ENCRYPTION_CONTEXT_KEY) {
            return Err(VfsError::Eexist);
        }
        entries.push((alloc::string::String::from(crate::xattr::ENCRYPTION_CONTEXT_KEY),
                      context.to_vec()));
        let ctime = vfs::inode_times::current_time(inode, vfs::inode_times::realtime_now_ns());
        let flags = raw.i_flags | crate::inode::flags::EXT4_ENCRYPT_FL;
        let update = crate::xattr::XattrUpdate { mode: None, flags: Some(flags), ctime };
        if let Err(error) = st.mount.store_xattrs_with_update(ino, &entries, Some(update), || Ok(())) {
            *loaded = false;
            return Err(super::regular::fs_err(&st, error));
        }
        store.replace_all(&entries);
        super::meta::set_cached_raw_flags(inode, flags);
        inode.set_i_flags(inode.i_flags() | vfs::inode::S_ENCRYPTED);
        inode.set_times(None, None, ctime)?;
        forget(inode);
        Ok(())
    }

    fn empty_dir(&self, inode: &Inode) -> KResult<bool> {
        let (st, ino) = owner(inode)?;
        let raw = st.mount.read_inode(ino).map_err(|e| super::regular::fs_err(&st, e))?;
        Ok(super::rename::ext4_empty_dir(&st.mount, &raw))
    }

    fn facts(&self, inode: &Inode) -> KResult<vfs::FscryptFacts> {
        let (st, _) = owner(inode)?;
        let raw = fs_facts(&st);
        Ok(vfs::FscryptFacts { max_file_bytes: raw.max_file_bytes, blkbits: raw.blkbits,
            max_name_len: raw.max_name_len, stable_inodes: raw.stable_inodes,
            inodes_32bit: raw.inodes_32bit, subblock_data_units: raw.subblock_data_units })
    }

    fn get_pwsalt(&self, inode: &Inode) -> KResult<Option<[u8; 16]>> {
        let (st, _) = owner(inode)?;
        st.mount.encryption_pwsalt().map_err(|e| super::regular::fs_err(&st, e))
    }

    fn set_pwsalt(&self, inode: &Inode, fresh: [u8; 16]) -> KResult<[u8; 16]> {
        let (st, _) = owner(inode)?;
        st.mount.initialize_encryption_pwsalt(fresh)
            .map_err(|e| super::regular::fs_err(&st, e))
    }

    fn derive_sw_secret(&self, inode: &Inode, wrapped: &[u8]) -> KResult<Vec<u8>> {
        let (st, _) = owner(inode)?;
        if !st.mount.opts().inlinecrypt { return Err(VfsError::Eopnotsupp); }
        block::crypto::derive_sw_secret(st.mount.dev.as_ref(), wrapped)
            .map(|secret| secret.to_vec())
            .map_err(|error| VfsError::from_posix_errno(error as i32))
    }
}

/// Set up `i_crypt_info` without requiring the named key to be present.
/// # C: O(xattr I/O + log keys) on first resolution
pub(crate) fn setup(inode: &Inode) -> KResult<Option<Arc<Info>>> {
    if inode.i_flags() & vfs::inode::S_ENCRYPTED == 0 { return Ok(None); }
    if let Some(info) = inode.crypt_info_as::<Info>() { return Ok(Some(info)); }
    let (st, ino) = owner(inode)?;
    let _xattrs = xattr_guard(inode).map_err(xattr_error)?;
    let store = inode.simple_xattrs().ok_or(VfsError::Eopnotsupp)?;
    let bytes = store.get(crate::xattr::ENCRYPTION_CONTEXT_KEY).ok_or(VfsError::Enodata)?;
    let ctx = fscrypt::policy::parse(&bytes).map_err(crypt_error)?;
    let canonical = canonical(inode)?;
    let slot = fscrypt_vfs::inode_owner(&canonical);
    let keys = keyring(&st)?;
    keys.setup(&ctx.policy.key, &slot, |key| {
        Info::setup_inline(&ctx, &inode_facts(inode), &fs_facts(&st), key,
            &st.mount.sb.uuid, ino, &inline_crypto(&st))
    }).map_err(crypt_error)
}

/// Require plaintext access to an encrypted inode. # C: same as `setup`
pub(crate) fn require_key(inode: &Inode) -> KResult<Option<Arc<Info>>> {
    let info = setup(inode)?;
    if inode.i_flags() & vfs::inode::S_ENCRYPTED != 0 && info.is_none() {
        return Err(VfsError::Enokey);
    }
    Ok(info)
}

/// Read an inode's persisted policy without requiring its key. # C: xattr I/O
pub(crate) fn policy(inode: &Inode) -> KResult<Option<fscrypt::Policy>> {
    if inode.i_flags() & vfs::inode::S_ENCRYPTED == 0 { return Ok(None); }
    let _xattrs = xattr_guard(inode).map_err(xattr_error)?;
    let store = inode.simple_xattrs().ok_or(VfsError::Eopnotsupp)?;
    let bytes = store.get(crate::xattr::ENCRYPTION_CONTEXT_KEY).ok_or(VfsError::Enodata)?;
    Ok(Some(fscrypt::policy::parse(&bytes).map_err(crypt_error)?.policy))
}

/// Whether an existing child is permitted below this directory. # C: xattr I/O
pub(crate) fn permitted(parent: &Inode, child: &Inode) -> KResult<bool> {
    let parent_policy = policy(parent)?;
    if parent_policy.is_none() { return Ok(true); }
    let child_policy = policy(child)?;
    Ok(fscrypt::inherit::permitted(parent_policy.as_ref(), &inode_facts(child), child_policy.as_ref()))
}

/// Prepare the policy and fresh nonce inherited by an encryptable child.
/// # C: O(xattr I/O + log keys) on first parent resolution
pub(crate) struct PreparedNew {
    context: Context,
    info: fscrypt::PendingInfo,
}

impl PreparedNew {
    /// Context persisted by the filesystem before namespace publication. # C: O(1)
    pub(crate) fn context(&self) -> &Context { &self.context }
    /// Validate and return the complete encrypted symlink record length. # C: O(1)
    pub(crate) fn symlink_len(&self, target_len: usize, max_len: usize) -> KResult<usize> {
        fscrypt::symlink::encoded_len(&self.context.policy, target_len, max_len).map_err(crypt_error)
    }
    /// Transfer operation-local state to the filesystem transaction. # C: O(1)
    pub(crate) fn into_parts(self) -> (Context, fscrypt::PendingInfo) {
        (self.context, self.info)
    }
    /// Finalize the inode-number-dependent IV identity. # C: O(1)
    pub(crate) fn finish(self, ino: u32) -> fscrypt::ResolvedInfo { self.info.finish(ino) }
}

/// Prepare policy, key derivation and cipher state before journal admission.
/// # C: O(xattr I/O + key setup)
pub(crate) fn prepare_new(parent: &Inode, child: FileType) -> KResult<Option<PreparedNew>> {
    let (st, _) = owner(parent)?;
    let parent_info = require_key(parent)?;
    let dummy = st.opts().dummy_policy.map(|policy| policy.policy());
    if parent_info.is_none() && dummy.is_none() { return Ok(None); }
    let mut nonce = [0u8; fscrypt::uapi::FILE_NONCE_SIZE];
    crng::fill(&mut nonce);
    let facts = facts_for_type(child, false);
    let fs = fs_facts(&st);
    let Some(context) = fscrypt::inherit::context_for_new(parent_info.as_deref(), dummy.as_ref(),
        &facts, &fs, nonce).map_err(crypt_error)? else { return Ok(None); };
    let keys = keyring(&st)?;
    let info = keys.prepare(&context.policy.key, |key|
        Info::prepare_inline(&context, &facts, &fs, key, &st.mount.sb.uuid,
            &inline_crypto(&st)))
        .map_err(crypt_error)?.ok_or(VfsError::Enokey)?;
    Ok(Some(PreparedNew { context, info }))
}

/// Publish a prepared inode into the canonical `i_crypt_info` slot. # C: O(log keys)
pub(crate) fn publish_new(inode: &Arc<Inode>, info: fscrypt::ResolvedInfo) -> KResult<()> {
    let (st, _) = owner(inode)?;
    let slot = fscrypt_vfs::inode_owner(inode);
    keyring(&st)?.publish(info, &slot).map(|_| ()).ok_or(VfsError::Enokey)
}

/// Encrypt a new directory-entry name before journal admission. # C: O(name)
pub(crate) fn create_name(parent: &Inode, name: &[u8]) -> KResult<Vec<u8>> {
    if parent.i_flags() & vfs::inode::S_ENCRYPTED == 0 { return Ok(Vec::from(name)); }
    let info = require_key(parent)?.ok_or(VfsError::Enokey)?;
    info.encrypt_name(name).map_err(crypt_error)
}

/// Prepare a caller-visible name for lookup or removal. # C: O(name)
pub(crate) fn search_name(parent: &Inode, name: &[u8]) -> KResult<fscrypt::name::Search> {
    if parent.i_flags() & vfs::inode::S_ENCRYPTED == 0 {
        return Ok(fscrypt::name::Search::Exact(Vec::from(name)));
    }
    let info = setup(parent)?;
    fscrypt::name::setup(info.as_deref(), name, true).map_err(crypt_error)
}

/// Per-readdir view of the directory's canonical encryption information.
pub(crate) struct NamePresenter {
    encrypted: bool,
    info: Option<Arc<Info>>,
}

impl NamePresenter {
    /// Present one stored name to userspace. # C: O(name)
    pub(crate) fn present(&self, hash: u32, name: &[u8]) -> KResult<Vec<u8>> {
        if !self.encrypted { return Ok(Vec::from(name)); }
        fscrypt::name::present(self.info.as_deref(), hash, name).map_err(crypt_error)
    }
}

/// Resolve directory encryption once for one iteration. # C: setup cost once
pub(crate) fn presenter(parent: &Inode) -> KResult<NamePresenter> {
    let encrypted = parent.i_flags() & vfs::inode::S_ENCRYPTED != 0;
    let info = if encrypted { setup(parent)? } else { None };
    Ok(NamePresenter { encrypted, info })
}

/// Present one encrypted symlink record with or without its key. # C: setup + O(record)
pub(crate) fn present_symlink(inode: &Inode, stored: &[u8]) -> KResult<Vec<u8>> {
    let info = setup(inode)?;
    fscrypt::symlink::present(info.as_deref(), stored).map_err(crypt_error)
}

/// Detach this inode from its key and clear `i_crypt_info`. # C: O(keys + attached inodes)
pub(crate) fn forget(inode: &Inode) {
    fscrypt_vfs::forget_inode(inode);
}

fn keyring(st: &crate::rootfs::RootfsState) -> KResult<Arc<fscrypt::Keyring>> {
    let sb = st.i_sb().ok_or(VfsError::Eio)?;
    fscrypt_vfs::keyring(&sb).ok_or(VfsError::Eio)
}

/// Resolve regular-file crypto through the canonical inode cache. # C: key setup
pub(crate) fn regular_info(st: &crate::rootfs::RootfsState, ino: u32)
    -> KResult<Option<Arc<Info>>> {
    if let Some(inode) = st.i_sb().and_then(|sb| sb.ilookup(super::ids::ext4_wrap_ino(ino))) {
        return require_key(&inode);
    }
    let raw = st.mount.read_inode(ino).map_err(|_| VfsError::Eio)?;
    if raw.i_flags & crate::inode::flags::EXT4_ENCRYPT_FL == 0 { Ok(None) }
    else { Err(VfsError::Eio) }
}

fn canonical(inode: &Inode) -> KResult<Arc<Inode>> {
    inode.i_sb().and_then(|sb| sb.ilookup(inode.ino())).ok_or(VfsError::Eio)
}

fn owner(inode: &Inode) -> KResult<(Arc<crate::rootfs::RootfsState>, u32)> {
    super::data::ext4_state_of(inode).ok_or(VfsError::Exdev)
}

fn inode_facts(inode: &Inode) -> InodeFacts {
    facts_for_type(inode.file_type(), inode.i_flags() & vfs::inode::S_CASEFOLD != 0)
}

fn facts_for_type(ft: FileType, casefolded: bool) -> InodeFacts {
    InodeFacts {
        is_dir: ft == FileType::Directory,
        is_reg: ft == FileType::Regular,
        is_symlink: ft == FileType::Symlink,
        casefolded,
    }
}

fn fs_facts(st: &crate::rootfs::RootfsState) -> FsFacts {
    let bits = st.mount.sb.block_size.trailing_zeros() as u8;
    let extent_max = u64::from(u32::MAX) << bits;
    let sector_max = if st.mount.sb.has_huge_file() { u64::MAX }
        else { (u64::from(u32::MAX) >> (bits - 9)) << bits };
    FsFacts {
        max_file_bytes: extent_max.min(sector_max).min(i64::MAX as u64),
        blkbits: bits,
        max_name_len: crate::superblock::EXT4_NAME_LEN as usize,
        stable_inodes: st.mount.live_feature_compat() & crate::superblock::COMPAT_STABLE_INODES != 0,
        inodes_32bit: true,
        subblock_data_units: true,
    }
}

/// What this ext4 mount and its data device can serve through blk-crypto. # C: O(1)
fn inline_crypto(st: &crate::rootfs::RootfsState) -> fscrypt::inline::Inline<'_> {
    fscrypt::inline::Inline {
        enabled: st.mount.opts().inlinecrypt,
        profile: st.mount.dev.crypto_profile(),
    }
}

fn crypt_error(error: fscrypt::FscryptError) -> VfsError {
    VfsError::from_posix_errno(error.errno().as_i32())
}

fn xattr_error(error: vfs::xattr::XattrError) -> VfsError {
    match error {
        vfs::xattr::XattrError::NotFound => VfsError::Enodata,
        vfs::xattr::XattrError::NotSup => VfsError::Eopnotsupp,
        vfs::xattr::XattrError::Fs(error) => error,
        _ => VfsError::Eio,
    }
}

#[cfg(test)]
mod tests {
    use super::facts_for_type;
    use vfs::FileType;

    #[test]
    fn only_regular_directory_and_symlink_are_encryptable() {
        assert!(facts_for_type(FileType::Regular, false).is_reg);
        assert!(facts_for_type(FileType::Directory, true).casefolded);
        assert!(facts_for_type(FileType::Symlink, false).is_symlink);
        let special = facts_for_type(FileType::CharDev, false);
        assert!(!special.is_reg && !special.is_dir && !special.is_symlink);
    }
}
