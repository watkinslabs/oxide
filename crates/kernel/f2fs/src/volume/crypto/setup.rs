//! Resolving an encrypted inode's key ONCE, at the operation that enters the
//! file, and handing the resolved record to everything below.
//!
//! Resolving a key is not cheap and it is not local: the policy is an attribute
//! on the inode, so it costs an attribute-area read, which costs a node read,
//! which takes a page lock that can BLOCK. Doing that at the point of use put
//! all of it underneath every partial block write in the filesystem — a write
//! already holding the state it is writing.
//!
//! The reference does none of it. Its key setup runs at the open (and at the
//! readdir, the lookup and the size change), and its contents en/decryption
//! then reads the inode's key with a RAW dereference guarded by a warning,
//! whose comment says in so many words that it may do so *because* the open
//! already did it. Its write path structurally cannot fetch a key: it asserts
//! one is present. `crypt_info_held` is that assertion, reporting `ENOKEY`
//! where the reference would warn and take the pointer.

use alloc::sync::Arc;
use alloc::vec::Vec;

use syscall::errno::Errno;

use sectors::SectorSource;

use crate::crypto::policy::Context;
use crate::crypto::{self, Info};
use crate::node::Inode;
use crate::uapi::XATTR_INDEX_ENCRYPTION;

use crate::volume::Volume;
use vfs::namei::RENAME_EXCHANGE;

impl<S: SectorSource> Volume<S> {
    /// Refuse an encrypted child whose policy does not belong in `parent`.
    /// This is the common admission point for open, link and rename: the
    /// policy is read from the raw xattr, so a missing key does not turn a
    /// tree-boundary check into an unrelated `ENOKEY`.
    /// # C: O(region bytes)
    pub(crate) fn crypt_check_permitted(&self, parent_ino: u32, child_ino: u32)
        -> Result<(), Errno> {
        self.crypt_check_permitted_with(parent_ino, child_ino, Errno::Eperm)
    }

    /// The link hook reports a cross-policy admission as `EXDEV`.
    /// # C: O(region bytes)
    pub(crate) fn crypt_check_link(&self, parent_ino: u32, child_ino: u32)
        -> Result<(), Errno> {
        self.crypt_check_permitted_with(parent_ino, child_ino, Errno::Exdev)
    }

    /// Link and rename use `EXDEV` for a policy boundary, while open uses
    /// `EPERM` for the same underlying inconsistent context.
    /// # C: O(region bytes)
    fn crypt_check_permitted_with(&self, parent_ino: u32, child_ino: u32, denied: Errno)
        -> Result<(), Errno> {
        let parent = self.read_inode(parent_ino)?;
        let child = self.read_inode(child_ino)?;
        let parent_ctx = self.crypt_context(&parent, parent_ino)?;
        let child_ctx = self.crypt_context(&child, child_ino)?;
        let parent_policy = parent_ctx.as_ref().map(|c| &c.policy);
        let child_policy = child_ctx.as_ref().map(|c| &c.policy);
        let facts = self.crypt_inode_facts(&child);
        if !crate::crypto::inherit::permitted(parent_policy, &facts, child_policy) {
            return Err(denied);
        }
        Ok(())
    }

    /// Check the policy boundary before a rename changes either directory.
    /// A replacement only admits the moved inode into the new directory; an
    /// exchange additionally admits the destination victim into the old one.
    /// # C: O(region bytes)
    pub(crate) fn crypt_check_rename(&self, from: u32, old: &[u8], to: u32,
                                     new: &[u8], flags: u32) -> Result<(), Errno> {
        let from_dir = self.read_inode(from)?;
        let to_dir = self.read_inode(to)?;
        let moved = self.lookup(&from_dir, from, old)?.ino;
        self.crypt_check_permitted_with(to, moved, Errno::Exdev)?;
        if flags & RENAME_EXCHANGE != 0 {
            let victim = self.lookup(&to_dir, to, new)?.ino;
            self.crypt_check_permitted_with(from, victim, Errno::Exdev)?;
        }
        Ok(())
    }
    /// A nonce for a newly encrypted inode.
    ///
    /// Linux requires fresh randomness, not a merely unique deterministic
    /// value: revealing one nonce must not reveal another.
    /// # C: O(1)
    pub(crate) fn fresh_nonce(&self, ino: u32) -> [u8; crypto::uapi::FILE_NONCE_SIZE] {
        let _ = ino;
        let mut n = [0u8; crypto::uapi::FILE_NONCE_SIZE];
        crng::fill(&mut n);
        n
    }

    /// Persist the context prepared for a new child, before its directory
    /// entry makes the inode reachable. This is the filesystem half of
    /// `fscrypt_set_context`: the policy decision stays in `crypto::inherit`,
    /// while this owner knows how the indexed attribute and inode flag reach
    /// the medium. # C: O(region bytes)
    pub(crate) fn crypt_store_new_context(&mut self, ino: u32, ctx: &Context)
        -> Result<(), Errno> {
        let inode = self.read_inode(ino)?;
        let (bytes, used) = crate::crypto::policy::serialize(ctx);
        let area = self.xattr_area(&inode, ino)?;
        let mut attrs = crate::xattr::list(&area).map_err(|_| Errno::Eio)?;
        attrs.push(crate::xattr::Attr {
            index: XATTR_INDEX_ENCRYPTION,
            name: crypto::uapi::XATTR_NAME.to_vec(),
            value: bytes[..used].to_vec(),
        });
        self.store_xattrs_with_update(ino, &attrs, None,
            Some(inode.flags | crate::flags::F2FS_ENCRYPT_FL), None)
    }

    /// The context an encrypted inode stores, or `None` if it is not
    /// encrypted.
    ///
    /// Reached only from the resolution below and from the policy ioctls, which
    /// are about the context itself. Nothing on a read or write path may call
    /// it: that is the defect this file exists to prevent.
    /// # C: O(region bytes)
    pub(crate) fn crypt_context(&self, inode: &Inode, ino: u32)
        -> Result<Option<Context>, Errno> {
        if !inode.encrypted() { return Ok(None); }
        let raw = self.crypt_context_raw(inode, ino)?.ok_or(Errno::Enodata)?;
        crypto::policy::parse(&raw).map(Some).map_err(|e| e.errno())
    }

    /// Raw stored context for common ioctl error ordering. # C: O(region bytes)
    pub(crate) fn crypt_context_raw(&self, inode: &Inode, ino: u32)
        -> Result<Option<Vec<u8>>, Errno> {
        let area = self.xattr_area(inode, ino)?;
        crate::xattr::get(&area, XATTR_INDEX_ENCRYPTION, crypto::uapi::XATTR_NAME)
            .map_err(|_| Errno::Eio)
    }

    /// Persist a context and the encrypted flag through one inode update. # C: O(region bytes)
    pub(crate) fn crypt_set_context(&mut self, ino: u32, raw: &[u8], now: (u64, u32))
        -> Result<(), Errno> {
        self.writable_or_err()?;
        self.dquot_initialize(ino)?;
        let inode = self.read_inode(ino)?;
        if ino == self.root_ino() && crate::features::has_lost_found(self.sb.feature) {
            return Err(Errno::Eperm);
        }
        let area = self.xattr_area(&inode, ino)?;
        let mut attrs = crate::xattr::list(&area).map_err(|_| Errno::Eio)?;
        if attrs.iter().any(|attr| attr.index == XATTR_INDEX_ENCRYPTION
            && attr.name == crypto::uapi::XATTR_NAME)
        { return Err(Errno::Eexist); }
        attrs.push(crate::xattr::Attr { index: XATTR_INDEX_ENCRYPTION,
            name: crypto::uapi::XATTR_NAME.to_vec(), value: raw.to_vec() });
        self.store_xattrs_with_update(ino, &attrs, None,
            Some(inode.flags | crate::flags::F2FS_ENCRYPT_FL), Some(now))?;
        self.crypt_forget(ino);
        Ok(())
    }

    /// Resolve the canonical VFS inode that owns `i_crypt_info`. # C: O(log inodes)
    fn crypt_owner(&self, ino: u32) -> Result<Arc<dyn crypto::InfoOwner>, Errno> {
        let sb = self.crypt_superblock()?;
        let inode = match sb.ilookup(u64::from(ino)) {
            Some(inode) => inode,
            #[cfg(test)]
            None => {
                let stored = self.read_inode(ino)?;
                let ft = crate::mode::file_type(stored.mode);
                let flags = if stored.encrypted() { vfs::inode::S_ENCRYPTED } else { 0 };
                let held = sb.iget(u64::from(ino), || vfs::InodeHold::adopt(vfs::InodeBuilder::new(
                    u64::from(ino), vfs::mk_mode(ft, crate::mode::perm(stored.mode)),
                    vfs::default_inode_ops(), vfs::default_file_ops(),
                ).sb(Arc::downgrade(&sb)).i_flags(flags).build()));
                let inode = held.inode().clone();
                self.crypt_test_inodes.borrow_mut().insert(ino, held);
                inode
            }
            #[cfg(not(test))]
            None => return Err(Errno::Eio),
        };
        Ok(fscrypt_vfs::inode_owner(&inode))
    }

    /// Resolve the sole superblock that owns all mounted fscrypt state. # C: O(1)
    fn crypt_superblock(&self) -> Result<Arc<vfs::superblock::SuperBlock>, Errno> {
        let sb = match self.vfs_sb.upgrade() {
            Some(sb) => sb,
            #[cfg(test)]
            None => self.crypt_test_superblock(),
            #[cfg(not(test))]
            None => return Err(Errno::Eio),
        };
        Ok(sb)
    }

    /// Resolve the sole keyring stored in `s_master_keys`. # C: O(1)
    pub(crate) fn crypt_keyring(&self) -> Result<Arc<crypto::Keyring>, Errno> {
        let sb = self.crypt_superblock()?;
        fscrypt_vfs::keyring(&sb).ok_or(Errno::Eio)
    }

    /// Build the real VFS ownership graph for raw-volume crypto tests. # C: O(1)
    #[cfg(test)]
    fn crypt_test_superblock(&self) -> Arc<vfs::superblock::SuperBlock> {
        if let Some(sb) = self.crypt_test_sb.borrow().as_ref() { return sb.clone(); }
        let ty: Arc<dyn vfs::FileSystemType> = vfs::fs::FsType::new(
            "f2fs-crypto-test", crate::uapi::F2FS_SUPER_MAGIC,
            vfs::fs::FsFlags::FS_REQUIRES_DEV,
            alloc::boxed::Box::new(|_, _, _, _, _, _| unreachable!("test volume already mounted")),
        );
        let ops = Arc::new(vfs::superblock::SimpleSuperOps {
            magic: crate::uapi::F2FS_SUPER_MAGIC,
            block_size: crate::uapi::BLKSIZE as u32,
            options: alloc::string::String::new(),
        });
        let sb = vfs::superblock::SuperBlock::new(ty, ops, crate::uapi::F2FS_SUPER_MAGIC,
            0xF2F5_C7A0, crate::uapi::BLKSIZE as u32,
            alloc::string::String::from("f2fs-crypto-test"), Arc::new(()));
        let keys = self.master_keys_handoff.as_ref().expect("test mount keyring handoff").clone();
        fscrypt_vfs::install_keyring(&sb, keys).expect("one test keyring owner");
        *self.crypt_test_sb.borrow_mut() = Some(sb.clone());
        sb
    }

    /// Read the medium and build this inode's key in its canonical slot.
    /// `Ok(None)` covers plaintext and absent-key inodes. # C: O(region bytes) once per inode
    #[inline(never)]
    fn crypt_resolve(&self, inode: &Inode, ino: u32) -> Result<Option<Arc<Info>>, Errno> {
        let Some(ctx) = self.crypt_context(inode, ino)? else { return Ok(None) };
        let owner = self.crypt_owner(ino)?;
        let facts = self.crypt_inode_facts(inode);
        let fs = self.crypt_fs_facts(inode);
        self.crypt_keyring()?.setup(&ctx.policy.key, &owner, |mk|
            Info::setup_inline(&ctx, &facts, &fs, mk, &self.sb.uuid, ino,
                               &self.inline_crypto())).map_err(|e| e.errno())
    }

    /// Establish this inode's key if it is not established already, WITHOUT
    /// requiring one to be available.
    ///
    /// What a listing and a lookup need: a locked directory still lists its
    /// entries as the encoded records a later lookup decodes back, so an absent
    /// key is an answer rather than a failure. Idempotent, and free once the
    /// record is in hand.
    /// # C: O(1) once resolved, O(region bytes) on the first touch
    pub(crate) fn crypt_setup_info(&self, inode: &Inode, ino: u32)
        -> Result<Option<Arc<Info>>, Errno> {
        if let Some(held) = self.crypt_owner(ino)?.get() { return Ok(Some(held)); }
        self.crypt_resolve(inode, ino)
    }

    /// The same, requiring the key to be there.
    ///
    /// What every operation that has to produce or consume this inode's
    /// PLAINTEXT does first — a read, a write, a truncation, a name being
    /// created. An encrypted inode whose key is absent is refused here, at the
    /// entry, so a caller hears `ENOKEY` before anything is changed rather than
    /// part way through.
    /// # C: O(1) once resolved, O(region bytes) on the first touch
    pub(crate) fn crypt_require_key(&self, inode: &Inode, ino: u32)
        -> Result<Option<Arc<Info>>, Errno> {
        let held = self.crypt_setup_info(inode, ino)?;
        if inode.encrypted() && held.is_none() { return Err(Errno::Enokey); }
        Ok(held)
    }

    /// What opening a file of this filesystem owes an encrypted inode.
    ///
    /// An encrypted file may be opened only with its key: there is no interface
    /// that serves the raw ciphertext, so a handle without the key is a handle
    /// that can do nothing with the bytes. Refusing at the open is what puts
    /// the key resolution on the one path that runs once per file, instead of
    /// on every block.
    /// # C: O(region bytes) once per inode
    pub(crate) fn crypt_file_open(&self, inode: &Inode, ino: u32) -> Result<(), Errno> {
        self.crypt_require_key(inode, ino).map(|_| ())
    }

    /// The record an earlier entry point resolved, WITHOUT going to the medium.
    ///
    /// The one accessor a read or write path may use. `Ok(None)` means the
    /// inode is not encrypted and there is nothing to apply; `ENOKEY` means it
    /// is encrypted and nobody resolved its key, which is a caller reaching
    /// these bytes without passing an entry point — the reference's warning
    /// case, reported instead of dereferenced.
    /// # C: O(log resolved inodes)
    pub(crate) fn crypt_info_held(&self, inode: &Inode, ino: u32)
        -> Result<Option<Arc<Info>>, Errno> {
        if !inode.encrypted() { return Ok(None); }
        self.crypt_owner(ino)?.get().ok_or(Errno::Enokey).map(Some)
    }

    /// Whether a record is in hand for `ino`, for a test asking whether an
    /// operation's entry point resolved one. # C: O(log resolved inodes)
    #[cfg(test)]
    pub(crate) fn crypt_is_held(&self, ino: u32) -> bool {
        self.crypt_owner(ino).ok().and_then(|owner| owner.get()).is_some()
    }

    /// Drop what is held for one inode, because the file behind the number has
    /// changed: it was freed, or it has just been given a policy.
    /// # C: O(log resolved inodes)
    pub(crate) fn crypt_forget(&self, ino: u32) {
        if let (Ok(owner), Ok(keys)) = (self.crypt_owner(ino), self.crypt_keyring()) {
            keys.forget(&owner);
        }
        #[cfg(test)]
        self.crypt_test_inodes.borrow_mut().remove(&ino);
    }
}
