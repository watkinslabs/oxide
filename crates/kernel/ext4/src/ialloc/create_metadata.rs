//! One pre-publication owner for a new inode's xattrs and managed flags.

use alloc::string::ToString;
use alloc::vec::Vec;

use crate::inode::Inode;
use crate::mount::budgets::CreditPlan;
use crate::mount::{Mount, MountError};

/// Metadata prepared before journal admission and stored before the name.
pub(crate) struct CreateMetadata {
    entries: Vec<(alloc::string::String, Vec<u8>)>,
    encrypted: bool,
}

impl CreateMetadata {
    /// Compose the complete xattr set in publication order. # C: O(ACL bytes)
    pub(crate) fn new(acl: Option<&crate::acl::Inherited>, crypt: Option<&fscrypt::Context>) -> Self {
        let mut entries = Vec::new();
        if let Some(ctx) = crypt {
            let (raw, used) = fscrypt::policy::serialize(ctx);
            entries.push((crate::xattr::ENCRYPTION_CONTEXT_KEY.to_string(), raw[..used].to_vec()));
        }
        if let Some(acl) = acl { acl.append_entries(&mut entries); }
        Self { entries, encrypted: crypt.is_some() }
    }

    /// No inherited records or encryption context. # C: O(1)
    pub(crate) fn empty() -> Self { Self { entries: Vec::new(), encrypted: false } }

    /// Reserve every xattr placement the complete set may consume. # C: O(entries)
    pub(crate) fn plan_storage(&self, mount: &Mount, plan: &mut CreditPlan<'_>)
        -> Result<(), MountError> {
        if self.entries.is_empty() { return Ok(()); }
        mount.plan_new_xattr_block(plan)?;
        if mount.live_feature_incompat() & crate::superblock::INCOMPAT_EA_INODE != 0 {
            for (_, value) in &self.entries { mount.plan_new_ea_value(plan, value.len())?; }
        }
        Ok(())
    }

    /// Persist all create-time metadata and its encryption flag atomically.
    /// # C: O(entries + xattr placement)
    pub(crate) fn store(&self, mount: &Mount, ino: u32, node: &mut Inode)
        -> Result<(), MountError> {
        if self.entries.is_empty() { return Ok(()); }
        let flags = self.encrypted.then_some(node.i_flags | crate::inode::flags::EXT4_ENCRYPT_FL);
        let update = crate::xattr::XattrUpdate { mode: None, flags, ctime: node.ctime };
        mount.store_xattrs_with_update(ino, &self.entries, Some(update), || Ok(()))?;
        if self.encrypted { node.i_flags |= crate::inode::flags::EXT4_ENCRYPT_FL; }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
    use sync::TaskList;

    use super::CreateMetadata;

    #[test]
    fn create_publishes_context_acl_and_flag_as_one_metadata_set() {
        const IMAGE: &[u8] = include_bytes!("../../tests/mini.img");
        const SECTOR: u32 = 512;
        let blocks = (IMAGE.len() / SECTOR as usize) as u64;
        let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, blocks);
        let mut write = BlockRequest { op: BlockOp::Write, start_block: 0,
            len_blocks: blocks as u32, buffer: IMAGE.to_vec(), ..Default::default() };
        disk.submit_sync(&mut write).unwrap();
        let mount = crate::Mount::open(disk as Arc<dyn BlockDevice>).unwrap();
        let acl = crate::acl::Inherited::test_access(alloc::vec![2, 0, 0, 0]);
        let ctx = fscrypt::Context {
            policy: fscrypt::Policy {
                version: fscrypt::uapi::POLICY_V2,
                contents_mode: fscrypt::uapi::MODE_AES_256_XTS,
                filenames_mode: fscrypt::uapi::MODE_AES_256_CTS,
                flags: fscrypt::uapi::FLAGS_PAD_4,
                log2_data_unit_size: 0,
                key: fscrypt::KeyId::Identifier([7; fscrypt::uapi::KEY_IDENTIFIER_SIZE]),
            },
            nonce: [9; fscrypt::uapi::FILE_NONCE_SIZE],
        };
        let metadata = CreateMetadata::new(Some(&acl), Some(&ctx));
        let (ino, node) = mount.create_file_inode_with_metadata(
            2, b"joined", 0o600, 0, 0, &metadata, || Ok(()), || Ok(())).unwrap();
        assert_ne!(node.i_flags & crate::inode::flags::EXT4_ENCRYPT_FL, 0);
        let stored = vfs::SimpleXattrs::new();
        mount.load_xattrs(ino, &stored).unwrap();
        assert_eq!(stored.get(vfs::posix_acl::XATTR_NAME_ACL_ACCESS), Some(alloc::vec![2, 0, 0, 0]));
        let raw = stored.get(crate::xattr::ENCRYPTION_CONTEXT_KEY).expect("encryption context");
        assert_eq!(fscrypt::policy::parse(&raw).unwrap(), ctx);
    }
}
