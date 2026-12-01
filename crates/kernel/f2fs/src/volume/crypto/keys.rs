//! The master keys this mount has been given, and the facts an inode's key is
//! derived against.

use syscall::errno::Errno;

use sectors::SectorSource;

use crate::crypto::policy::{FsFacts, InodeFacts};
use crate::crypto;
#[cfg(test)]
use crate::crypto::{KeyId, MasterKey};
use crate::node::Inode;
use crate::uapi::{BLKSIZE, BLKSIZE_BITS};

use crate::volume::Volume;

impl<S: SectorSource> Volume<S> {
    /// The persisted password salt, absent while its field remains zero. # C: O(1)
    pub(crate) fn crypt_pwsalt(&self) -> Option<[u8; 16]> {
        let held = crate::sbwrite::edit::pw_salt(&self.sb_raw);
        if held == [0u8; 16] { None } else { Some(held) }
    }

    /// Persist the first password salt and return the durable winner. # C: O(1 block) per copy
    pub(crate) fn crypt_initialize_pwsalt(&mut self, fresh: [u8; 16])
        -> Result<[u8; 16], Errno> {
        if let Some(held) = self.crypt_pwsalt() { return Ok(held); }
        self.writable_or_err()?;
        if !crate::sbwrite::edit::set_pw_salt(&mut self.sb_raw, &fresh) {
            return self.crypt_pwsalt().ok_or(Errno::Eio);
        }
        let ro = !self.writable;
        if let Err(error) = crate::sbwrite::commit_super(&self.source, &mut self.sb_raw, false, ro,
                                                         &mut self.sbi) {
            let _ = crate::sbwrite::edit::set_pw_salt(&mut self.sb_raw, &[0u8; 16]);
            return Err(error);
        }
        self.adopt_super()?;
        Ok(fresh)
    }

    /// Install a test fixture key through the canonical mount keyring. # C: O(1)
    #[cfg(test)]
    pub(crate) fn add_encryption_key(&mut self, raw: &[u8]) -> Result<KeyId, Errno> {
        struct Token;
        impl fscrypt::ClaimToken for Token {}
        struct Quota;
        impl fscrypt::ClaimQuota for Quota {
            fn charge(&self, _: &[u8; fscrypt::uapi::KEY_IDENTIFIER_SIZE], _: u32)
                -> Result<alloc::boxed::Box<dyn fscrypt::ClaimToken>, i32> {
                Ok(alloc::boxed::Box::new(Token))
            }
        }
        let mk = MasterKey::new(raw).map_err(|e| e.errno())?;
        let id = KeyId::Identifier(mk.identifier());
        self.crypt_keyring()?.add(id, mk, 0, &Quota).map_err(|_| Errno::Edquot)?;
        Ok(id)
    }

    /// Remove a test fixture claim through the canonical mount keyring. # C: O(dirty pages)
    #[cfg(test)]
    pub(crate) fn remove_encryption_key(&mut self, id: &KeyId) -> bool {
        let _ = self.flush_all_data_pages();
        let held = self.crypt_keyring().is_ok_and(|keys|
            keys.remove_claim(id, 0, true).is_ok());
        held
    }

    /// What this volume can offer a policy.
    ///
    /// The file ceiling is the same arithmetic the index path uses, because it
    /// is what decides whether a data unit index fits beside an inode number
    /// in the policies that put both in one IV.
    /// # C: O(1)
    pub(crate) fn crypt_fs_facts(&self, inode: &Inode) -> FsFacts {
        FsFacts {
            max_file_bytes: crate::node::path::max_block(inode.addrs_per_inode())
                * BLKSIZE as u64,
            blkbits: BLKSIZE_BITS as u8,
            max_name_len: crate::uapi::NAME_LEN,
            stable_inodes: true,
            inodes_32bit: true,
            subblock_data_units: true,
        }
    }

    /// What the inode is, for the checks that depend on it. # C: O(1)
    pub(crate) fn crypt_inode_facts(&self, inode: &Inode) -> InodeFacts {
        let t = inode.mode & crate::mode::S_IFMT;
        InodeFacts {
            is_dir: t == crate::mode::S_IFDIR,
            is_reg: t == crate::mode::S_IFREG,
            is_symlink: t == crate::mode::S_IFLNK,
            casefolded: inode.casefolded(),
        }
    }

    /// What this mount will let the block layer do.
    ///
    /// Both halves come from outside the encryption code: whether the mount
    /// ASKED is a mount option, and what the device can do itself is the
    /// medium's business. Nothing here infers either, because turning inline
    /// encryption on by inference would change where a key lives on a mount
    /// that never requested it.
    /// # C: O(1)
    pub(crate) fn inline_crypto(&self) -> crypto::inline::Inline<'_> {
        crypto::inline::Inline {
            enabled: self.opts.inlinecrypt,
            profile: self.source.crypto_profile(),
        }
    }
}
