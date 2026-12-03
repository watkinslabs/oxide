use alloc::vec;
use alloc::vec::Vec;

use crate::dir;
use crate::inode::{self, I_BLOCK_LEN, S_IFLNK};
use crate::mount::{Mount, MountError};

/// New symlink state carried from the transaction to canonical VFS publication.
pub(crate) struct CreatedSymlink {
    pub(crate) ino: u32,
    pub(crate) node: inode::Inode,
    pub(crate) crypt: Option<fscrypt::ResolvedInfo>,
}

impl Mount {
    /// Create an unencrypted symlink for direct mount callers. # C: namespace + inode/data I/O
    pub fn create_symlink(&self, parent: u32, name: &[u8], target: &[u8], uid: u32, gid: u32)
        -> Result<u32, MountError> {
        let metadata = crate::ialloc::CreateMetadata::empty();
        let disk_len = target.len().checked_add(1)
            .ok_or(MountError::Inode(inode::InodeError::BadLen))?;
        self.create_symlink_inner(None, parent, name, target, disk_len, uid, gid,
            &metadata, None, || Ok(()), || Ok(())).map(|created| created.ino)
    }

    /// Create a VFS symlink with all state prepared before journal admission.
    /// # C: namespace + inode/data I/O
    pub(crate) fn create_symlink_with_metadata(&self, parent: u32, name: &[u8], target: &[u8],
        disk_len: usize, uid: u32, gid: u32, metadata: &crate::ialloc::CreateMetadata,
        crypt: Option<fscrypt::PendingInfo>, charge: impl FnOnce() -> Result<(), MountError>,
        cleanup: impl FnOnce() -> Result<(), MountError>) -> Result<CreatedSymlink, MountError> {
        self.create_symlink_inner(None, parent, name, target, disk_len, uid, gid,
            metadata, crypt, charge, cleanup)
    }

    /// Same operation using the caller's canonical locked parent image.
    /// # C: namespace + inode/data I/O
    pub(crate) fn create_symlink_with_metadata_parent(&self, parent: &inode::Inode,
        name: &[u8], target: &[u8], disk_len: usize, uid: u32, gid: u32,
        metadata: &crate::ialloc::CreateMetadata, crypt: Option<fscrypt::PendingInfo>,
        charge: impl FnOnce() -> Result<(), MountError>, cleanup: impl FnOnce() -> Result<(), MountError>)
        -> Result<CreatedSymlink, MountError> {
        self.create_symlink_inner(Some(parent), parent.ino, name, target, disk_len, uid, gid,
            metadata, crypt, charge, cleanup)
    }

    fn create_symlink_inner(&self, parent: Option<&inode::Inode>, parent_ino: u32, name: &[u8],
        target: &[u8], disk_len: usize, uid: u32, gid: u32,
        metadata: &crate::ialloc::CreateMetadata, crypt: Option<fscrypt::PendingInfo>,
        charge: impl FnOnce() -> Result<(), MountError>, cleanup: impl FnOnce() -> Result<(), MountError>)
        -> Result<CreatedSymlink, MountError> {
        let bs = self.sb.block_size as usize;
        if target.is_empty() || disk_len == 0 || disk_len > bs {
            return Err(MountError::Inode(inode::InodeError::BadLen));
        }
        self.create_op(|mount| match parent {
            Some(parent) => mount.create_credits_with_parent(parent, usize::from(disk_len > I_BLOCK_LEN), metadata),
            None => mount.create_credits(Some(parent_ino), usize::from(disk_len > I_BLOCK_LEN), metadata),
        }, |m| {
            let parent_group = (parent_ino - 1) / m.sb.inodes_per_group;
            m.with_new_inode_cleanup(parent_group, false, |new| {
                let ino = new.ino;
                let (mut node, _) = match parent {
                    Some(parent) => m.init_inode_with_parent_bytes(parent, ino,
                        S_IFLNK | 0o777, 1, uid, gid)?,
                    None => {
                        let parent = m.read_inode(parent_ino)?;
                        m.init_inode_with_parent_bytes(&parent, ino, S_IFLNK | 0o777, 1, uid, gid)?
                    }
                };
                new.initialized();
                metadata.store(m, ino, &mut node)?;
                let resolved = crypt.map(|pending| pending.finish(ino));
                let disk_link = match resolved.as_ref() {
                    Some(info) => fscrypt::symlink::encode_with_limit(info.info(), target, bs)
                        .map_err(MountError::Fscrypt)?,
                    None => {
                        let mut link = Vec::with_capacity(disk_len);
                        link.extend_from_slice(target);
                        link.push(0);
                        link
                    }
                };
                if disk_link.len() != disk_len {
                    return Err(MountError::Inode(inode::InodeError::BadLen));
                }
                let size = (disk_len - 1) as u64;
                if disk_len <= I_BLOCK_LEN {
                    // Create-time xattrs and their inode flag were published
                    // above. Compose the fast-link body into that current
                    // inode image; the allocation-time buffer predates those
                    // fields and would erase them on whole-inode writeback.
                    let (mut bytes, _) = m.read_inode_bytes(ino)?;
                    bytes[0x20..0x24].copy_from_slice(&(node.i_flags & !inode::EXT4_EXTENTS_FL).to_le_bytes());
                    bytes[0x28..0x28 + I_BLOCK_LEN].fill(0);
                    bytes[0x28..0x28 + disk_len].copy_from_slice(&disk_link);
                    bytes[0x04..0x08].copy_from_slice(&((size & 0xFFFF_FFFF) as u32).to_le_bytes());
                    bytes[0x6C..0x70].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
                    m.write_inode_bytes(ino, &bytes)?;
                } else {
                    let mut buf = vec![0u8; bs];
                    buf[..disk_len].copy_from_slice(&disk_link);
                    m.append_block(ino, &buf)?;
                    m.set_inode_size(ino, size)?;
                }
                let node = m.read_inode(ino)?;
                match parent {
                    Some(parent) => m.dir_link_in_transaction_with_inode(parent, name, ino, dir::DT_LNK)?,
                    None => m.dir_link_in_transaction(parent_ino, name, ino, dir::DT_LNK)?,
                }
                new.published();
                Ok(CreatedSymlink { ino, node, crypt: resolved })
            }, charge, cleanup)
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
    use sync::TaskList;

    fn mount() -> crate::Mount {
        const IMAGE: &[u8] = include_bytes!("../../../tests/mini.img");
        const SECTOR: u32 = 512;
        let blocks = (IMAGE.len() / SECTOR as usize) as u64;
        let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, blocks);
        let mut write = BlockRequest { op: BlockOp::Write, start_block: 0,
            len_blocks: blocks as u32, buffer: IMAGE.to_vec(), ..Default::default() };
        disk.submit_sync(&mut write).unwrap();
        crate::Mount::open(disk as Arc<dyn BlockDevice>).unwrap()
    }

    #[test]
    fn symlink_storage_class_counts_the_terminator() {
        let mount = mount();
        let short = mount.create_symlink(2, b"short-link", &[b'a'; 59], 0, 0).unwrap();
        let boundary = mount.create_symlink(2, b"boundary-link", &[b'b'; 60], 0, 0).unwrap();
        assert!(mount.read_inode(short).unwrap().fast_symlink);
        assert!(!mount.read_inode(boundary).unwrap().fast_symlink);
    }
}
